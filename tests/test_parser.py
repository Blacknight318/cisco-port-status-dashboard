import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import ANY, patch, sentinel

from cryptography.fernet import Fernet
import paramiko

from app import (
    CiscoLegacyTransport,
    Device,
    category_for,
    command_sequence,
    credential_attempts,
    enable_secret_from_env,
    enter_enable_mode,
    main,
    open_shell_with_fallback,
    remember_credential_preference,
    parse_descriptions,
    parse_interface_status,
    parse_link_events,
    parse_mac_address_table,
    parse_power_inline,
    DEPLOYMENT_LABEL,
    RESPONSE_SECURITY_HEADERS,
    valid_interface_name,
    app as dashboard_app,
)

STATUS_OUTPUT = '''\
Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   Office-PC          connected    20         a-full  a-100 10/100/1000BaseTX
Gi1/0/2                      notconnect   20           auto   auto 10/100/1000BaseTX
Gi1/0/3                      disabled     1            auto   auto 10/100/1000BaseTX
Gi1/0/4   Camera             err-disabled 30           auto   auto 10/100/1000BaseTX
'''
DESCRIPTION_OUTPUT = '''\
Interface                      Status         Protocol Description
Gi1/0/1                        up             up       Room 104 PC
Gi1/0/2                        down           down     Spare desk jack
'''
MAC_TABLE_OUTPUT = '''\
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  20    0011.2233.4455    DYNAMIC     Gi1/0/1
  20    00aa.bbcc.ddee    DYNAMIC     Gi1/0/1
  30    00ff.eedd.ccbb    STATIC      Gi1/0/4
  99    0000.0000.0001    STATIC      CPU
'''
LOG_OUTPUT = '''\
*Nov 25 10:30:11.741: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/47, changed state to down
*Nov 25 10:30:13.020: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/47, changed state to down
*Nov 25 10:31:02.401: %LINK-3-UPDOWN: Interface Gi1/0/47, changed state to up
'''
POWER_OUTPUT = '''\
Interface Admin  Oper       Power   Device              Class Max
Gi1/0/1  auto   on         6.3     Ieee PD             3     30.0
Gi1/0/2  auto   off        0.0     n/a                 n/a   30.0
Gi1/0/3  never  off        0.0     n/a                 n/a   30.0
'''


class ParserTests(unittest.TestCase):
    def test_public_api_schema_is_disabled_and_response_headers_are_defined(self):
        self.assertIsNone(dashboard_app.openapi_url)
        self.assertEqual(RESPONSE_SECURITY_HEADERS["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", RESPONSE_SECURITY_HEADERS["Content-Security-Policy"])
        self.assertEqual(RESPONSE_SECURITY_HEADERS["Cross-Origin-Opener-Policy"], "same-origin")
        self.assertEqual(RESPONSE_SECURITY_HEADERS["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(RESPONSE_SECURITY_HEADERS["X-Content-Type-Options"], "nosniff")

    def test_deployment_label_is_bounded_non_sensitive_presentation_text(self):
        self.assertIsInstance(DEPLOYMENT_LABEL, str)
        self.assertLessEqual(len(DEPLOYMENT_LABEL), 80)

    def test_interface_status_mapping(self):
        ports = parse_interface_status(STATUS_OUTPUT)
        self.assertEqual([p.category for p in ports], ["active", "disconnected", "disabled", "error"])
        self.assertEqual(ports[3].status, "err-disabled")

    def test_descriptions_and_mac_addresses(self):
        self.assertEqual(parse_descriptions(DESCRIPTION_OUTPUT)["Gi1/0/1"], "Room 104 PC")
        macs = parse_mac_address_table(MAC_TABLE_OUTPUT)
        self.assertEqual([entry.mac for entry in macs["Gi1/0/1"]], ["0011.2233.4455", "00aa.bbcc.ddee"])
        self.assertNotIn("CPU", macs)

    def test_link_events(self):
        events = parse_link_events(LOG_OUTPUT)
        self.assertEqual(len(events["Gi1/0/47"]), 3)
        self.assertEqual(events["Gi1/0/47"][1].source, "LINEPROTO")

    def test_power_inline(self):
        power = parse_power_inline(POWER_OUTPUT)
        self.assertEqual(power["Gi1/0/1"].watts, 6.3)
        self.assertEqual(power["Gi1/0/1"].oper, "on")
        self.assertEqual(power["Gi1/0/3"].admin, "never")

    def test_fixed_maintenance_commands_only(self):
        self.assertEqual(command_sequence("Gi1/0/7", "bounce_port"), ("configure terminal", "interface Gi1/0/7", "shutdown", "no shutdown"))
        self.assertEqual(command_sequence("Gi1/0/7", "bounce_poe"), ("configure terminal", "interface Gi1/0/7", "power inline never", "power inline auto"))
        with self.assertRaises(Exception):
            command_sequence("Gi1/0/7;reload", "bounce_port")

    def test_interface_name_validation_is_linear_and_length_bounded(self):
        self.assertTrue(valid_interface_name("Gi1/0/7"))
        self.assertFalse(valid_interface_name("Gi1/0/7;reload"))
        self.assertFalse(valid_interface_name("A0" + "0" * 1000))
        self.assertFalse(valid_interface_name("Ｇi1/0/7"))

    def test_main_accepts_explicit_listener_host_and_port(self):
        with patch.dict(os.environ, {"CISCO_DASHBOARD_HOST": "0.0.0.0", "CISCO_DASHBOARD_PORT": "9876"}, clear=False), patch("app.uvicorn.run") as run:
            main()
        run.assert_called_once_with(ANY, host="0.0.0.0", port=9876)

    def test_credential_attempts_remember_last_successful_credential(self):
        key = Fernet.generate_key()
        primary = Fernet(key).encrypt(json.dumps({"username": "radius-user", "password": "radius-pass"}).encode()).decode()
        secondary = Fernet(key).encrypt(json.dumps({"username": "local-user", "password": "local-pass"}).encode()).decode()
        environment = {"CREDENTIALS_ENCRYPTION_KEY": key.decode(), "CISCO_PRIMARY_CREDENTIAL": primary, "CISCO_SECONDARY_CREDENTIAL": secondary}
        with tempfile.TemporaryDirectory() as directory, patch("app.CREDENTIAL_PREFERENCES", Path(directory) / "credential_preferences.json"), patch.dict(os.environ, environment, clear=False):
            device = Device(name="Test", host="192.0.2.10")
            self.assertEqual(credential_attempts(device), [(0, "radius-user", "radius-pass"), (1, "local-user", "local-pass")])
            remember_credential_preference(device, 1)
            self.assertEqual(credential_attempts(device), [(1, "local-user", "local-pass"), (0, "radius-user", "radius-pass")])

    def test_enable_secret_is_encrypted_and_decrypted_separately(self):
        key = Fernet.generate_key()
        token = Fernet(key).encrypt(json.dumps({"secret": "enable-secret"}).encode()).decode()
        with patch.dict(os.environ, {"CREDENTIALS_ENCRYPTION_KEY": key.decode(), "CISCO_ENABLE_SECRET": token}, clear=False):
            self.assertEqual(enable_secret_from_env(), "enable-secret")

    def test_enable_mode_submits_secret_only_after_password_prompt(self):
        channel = mock.Mock()
        with patch("app.read_until_enable_prompt", return_value="Switch>\nPassword:"), patch("app.read_until_prompt", return_value="Switch#"):
            enter_enable_mode(channel, "enable-secret")
        self.assertEqual(channel.send.call_args_list, [mock.call(b"enable\n"), mock.call(b"enable-secret\n")])

    def test_secondary_credential_is_used_only_after_authentication_failure(self):
        device = Device(name="Test", host="192.0.2.10")
        with patch("app.enable_secret_from_env", return_value="enable-secret"), patch("app.credential_attempts", return_value=[(0, "radius", "one"), (1, "local", "two")]), patch("app.open_shell", side_effect=[paramiko.AuthenticationException(), sentinel.shell]) as open_shell, patch("app.remember_credential_preference") as remember:
            self.assertIs(open_shell_with_fallback(device), sentinel.shell)
            self.assertEqual(open_shell.call_args_list[0].args, (device, "radius", "one", "enable-secret"))
            self.assertEqual(open_shell.call_args_list[1].args, (device, "local", "two", "enable-secret"))
            remember.assert_called_once_with(device, 1)

    def test_unknown_status(self):
        self.assertEqual(category_for("sfpInact"), "unknown")

    def test_legacy_cisco_kex_is_available_but_group1_is_not(self):
        left, right = socket.socketpair()
        try:
            transport = CiscoLegacyTransport(left)
            self.assertIn("diffie-hellman-group14-sha1", transport.get_security_options().kex)
            self.assertNotIn("diffie-hellman-group1-sha1", transport.get_security_options().kex)
            transport.close()
        finally:
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
