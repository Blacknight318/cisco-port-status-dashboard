import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load_script(name: str):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


credentials = load_script("setup_credentials.py")
devices = load_script("enroll_device.py")
admin = load_script("dashboard_admin.py")


class SetupHelperTests(unittest.TestCase):
    def test_key_file_is_private_and_reusable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key.env"
            key = credentials.Fernet.generate_key()
            credentials.write_private_text(path, f"CREDENTIALS_ENCRYPTION_KEY={key.decode()}\n")
            self.assertEqual(credentials.read_key(path), key)
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_enable_secret_payload_is_encrypted(self):
        key = credentials.Fernet.generate_key()
        with mock.patch.object(credentials.getpass, "getpass", side_effect=["enable-secret", "enable-secret"]):
            token = credentials.enable_secret_payload(credentials.Fernet(key))
        self.assertEqual(
            credentials.json.loads(credentials.Fernet(key).decrypt(token.encode()).decode()),
            {"secret": "enable-secret"},
        )

    def test_inventory_load_and_private_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "devices.json"
            inventory = {"devices": [{"name": "FM_Gate_20A", "host": "10.10.254.227"}]}
            devices.write_private_json(path, inventory)
            self.assertEqual(devices.load_inventory(path), inventory)
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_device_tcp_verification(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            thread = threading.Thread(target=lambda: server.accept()[0].close(), daemon=True)
            thread.start()
            self.assertEqual(devices.verify_ssh_endpoint("127.0.0.1", port), ["127.0.0.1"])
            thread.join(timeout=1)
        finally:
            server.close()

    def test_device_enrollment_offers_confirmation_paste_and_multiple_devices(self):
        with tempfile.TemporaryDirectory() as directory:
            inventory_path = Path(directory) / "devices.json"
            known_hosts_path = Path(directory) / "known_hosts"
            first_key = mock.Mock()
            first_key.get_name.return_value = "ssh-rsa"
            second_key = mock.Mock()
            second_key.get_name.return_value = "ecdsa-sha2-nistp256"
            host_keys = mock.Mock()
            host_keys.save.side_effect = lambda path: Path(path).touch()
            with (
                mock.patch.object(devices, "INVENTORY_FILE", inventory_path),
                mock.patch.object(devices, "KNOWN_HOSTS", known_hosts_path),
                mock.patch.object(devices, "verify_ssh_endpoint", side_effect=[["10.10.254.12"], ["10.10.254.13"]]),
                mock.patch.object(
                    devices,
                    "observe_host_key",
                    side_effect=[(first_key, "SHA256:first"), (second_key, "SHA256:second")],
                ),
                mock.patch.object(devices.paramiko, "HostKeys", return_value=host_keys),
                mock.patch(
                    "builtins.input",
                    side_effect=[
                        "McCoys", "10.10.254.12", "y", "1", "y", "y",
                        "Library", "10.10.254.13", "y", "2", "SHA256:second", "n",
                    ],
                ),
            ):
                devices.main()
            self.assertEqual(
                devices.load_inventory(inventory_path),
                {"devices": [
                    {"name": "McCoys", "host": "10.10.254.12"},
                    {"name": "Library", "host": "10.10.254.13"},
                ]},
            )
            self.assertEqual(
                host_keys.add.call_args_list,
                [
                    mock.call("10.10.254.12", "ssh-rsa", first_key),
                    mock.call("10.10.254.13", "ecdsa-sha2-nistp256", second_key),
                ],
            )
            self.assertEqual(host_keys.save.call_count, 2)
    def test_dashboard_admin_routes_subcommands_without_expanding_privilege(self):
        with (
            mock.patch.object(admin.setup_credentials, "main") as setup,
            mock.patch.object(admin.enroll_device, "main") as enroll_device,
            mock.patch.object(admin.enroll_host_key, "main") as enroll_host_key,
            mock.patch.object(admin.encrypt_credential, "main") as encrypt_credential,
        ):
            admin.main(["setup-credentials"])
            admin.main(["enroll-device"])
            admin.main(["enroll-host-key", "DCO-DIST", "--accept", "SHA256:trusted"])
            admin.main(["encrypt-credential", "--enable-secret"])
        setup.assert_called_once_with()
        enroll_device.assert_called_once_with()
        enroll_host_key.assert_called_once_with(["DCO-DIST", "--accept", "SHA256:trusted"])
        encrypt_credential.assert_called_once_with(["--enable-secret"])


if __name__ == "__main__":
    unittest.main()
