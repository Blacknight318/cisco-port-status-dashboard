#!/usr/bin/env python3
"""Seed isolated synthetic dashboard state for the public mock-switch demo."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

from cryptography.fernet import Fernet
import paramiko

from demo.mock_switch import DEMO_ENABLE_SECRET, DEMO_PASSWORD, DEMO_USERNAME

def write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def wait_for_host_key(path: Path, timeout: int) -> paramiko.RSAKey:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return paramiko.RSAKey(filename=str(path))
        time.sleep(0.2)
    raise SystemExit(f"Timed out waiting for demo switch host key at {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed synthetic state for the dashboard demo")
    parser.add_argument("--dashboard-state", type=Path, default=Path("/demo-dashboard-state"))
    parser.add_argument("--switch-state", type=Path, default=Path("/demo-switch-state"))
    parser.add_argument("--host", default="demo-switch")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    host_key = wait_for_host_key(args.switch_state / "ssh_host_rsa_key", args.timeout)
    state = args.dashboard_state
    fernet_key = Fernet.generate_key().decode()
    fernet = Fernet(fernet_key.encode())
    primary = fernet.encrypt(json.dumps({"username": DEMO_USERNAME, "password": DEMO_PASSWORD}).encode()).decode()
    secondary = fernet.encrypt(json.dumps({"username": "demo-secondary", "password": "not-used"}).encode()).decode()
    enable = fernet.encrypt(json.dumps({"secret": DEMO_ENABLE_SECRET}).encode()).decode()

    write_private(state / ".env", "# Synthetic public-demo credential blobs only.\n" f"CISCO_PRIMARY_CREDENTIAL={primary}\nCISCO_SECONDARY_CREDENTIAL={secondary}\nCISCO_ENABLE_SECRET={enable}\n")
    write_private(state / "credentials-encryption-key.env", f"CREDENTIALS_ENCRYPTION_KEY={fernet_key}\n")
    write_private(state / "devices.json", json.dumps({"devices": [{"name": "DEMO-SWITCH", "host": args.host, "port": 2222}]}, indent=2) + "\n")

    host_keys = paramiko.HostKeys()
    host_keys.add(f"[{args.host}]:2222", host_key.get_name(), host_key)
    host_keys.save(str(state / "known_hosts"))
    (state / "known_hosts").chmod(0o600)
    print("Seeded isolated synthetic demo state.", flush=True)


if __name__ == "__main__":
    main()
