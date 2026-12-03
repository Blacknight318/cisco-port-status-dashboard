import importlib.util
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest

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


class SetupHelperTests(unittest.TestCase):
    def test_key_file_is_private_and_reusable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "key.env"
            key = credentials.Fernet.generate_key()
            credentials.write_private_text(path, f"CREDENTIALS_ENCRYPTION_KEY={key.decode()}\n")
            self.assertEqual(credentials.read_key(path), key)
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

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


if __name__ == "__main__":
    unittest.main()
