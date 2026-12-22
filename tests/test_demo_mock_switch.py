import threading
import time
import unittest

import paramiko

import app
from demo.mock_switch import DEMO_ENABLE_SECRET, DEMO_PASSWORD, DEMO_USERNAME, MockSwitch


def read_until(channel: paramiko.Channel, marker: str, timeout: float = 5) -> str:
    deadline = time.monotonic() + timeout
    text = ""
    while time.monotonic() < deadline:
        if channel.recv_ready():
            text += channel.recv(65535).decode("utf-8", errors="replace")
            if marker in text:
                return text
        else:
            time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {marker!r}; received {text!r}")


class DemoMockSwitchTests(unittest.TestCase):
    def test_non_default_port_uses_openssh_known_host_format(self):
        self.assertEqual(app.host_key_name("demo-switch", 22), "demo-switch")
        self.assertEqual(app.host_key_name("demo-switch", 2222), "[demo-switch]:2222")

    def setUp(self):
        self.switch = MockSwitch("127.0.0.1", 0, paramiko.RSAKey.generate(1024))
        self.switch.start()
        self.thread = threading.Thread(target=self.switch.serve_forever, daemon=True)
        self.thread.start()
        self.client = paramiko.SSHClient()
        self.client.get_host_keys().add(
            f"[127.0.0.1]:{self.switch.port}",
            self.switch.host_key.get_name(),
            self.switch.host_key,
        )
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.client.connect("127.0.0.1", port=self.switch.port, username=DEMO_USERNAME, password=DEMO_PASSWORD, look_for_keys=False, allow_agent=False)
        self.channel = self.client.invoke_shell()
        read_until(self.channel, "DemoSwitch> ")

    def tearDown(self):
        self.client.close()
        self.switch.stop()

    def command(self, value: str, prompt: str = "# ") -> str:
        self.channel.send((value + "\n").encode())
        return read_until(self.channel, prompt)

    def enable(self):
        self.channel.send(b"enable\n")
        read_until(self.channel, "Password:")
        self.channel.send((DEMO_ENABLE_SECRET + "\n").encode())
        read_until(self.channel, "DemoSwitch# ")

    def test_show_commands_and_simulated_port_action(self):
        self.enable()
        self.command("terminal length 0")
        status = self.command("show interfaces status")
        self.assertIn("Gi1/0/3  Lobby camera", status)
        self.assertIn("connected", status)
        self.assertIn("Native vlan", self.command("show interfaces trunk"))
        self.assertIn("Gi1/0/1    on", self.command("show interfaces trunk"))
        self.assertIn("00aa.11bb.3303", self.command("show mac address-table"))
        self.assertIn("%LINK-3-UPDOWN", self.command("show logging | include %LINK-|%LINEPROTO-"))
        self.assertIn("IP Camera", self.command("show power inline"))

        self.command("configure terminal", "(config)# ")
        self.command("interface Gi1/0/3", "(config-if)# ")
        self.command("shutdown", "(config-if)# ")
        self.command("end")
        disabled = self.command("show interfaces status")
        self.assertIn("Gi1/0/3  Lobby camera        disabled", disabled)


if __name__ == "__main__":
    unittest.main()
