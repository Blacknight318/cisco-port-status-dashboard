#!/usr/bin/env python3
"""Print and, only with an exact fingerprint, enroll a managed switch key."""
from __future__ import annotations

import argparse
import socket

import paramiko

from app import CiscoLegacyTransport, KNOWN_HOSTS, device_named, fingerprint

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("device", help="Name from devices.json")
    parser.add_argument("--accept", metavar="SHA256_FINGERPRINT", help="Exact trusted fingerprint to enroll")
    args = parser.parse_args(argv)
    device = device_named(args.device)
    raw = socket.create_connection((device.host, 22), timeout=10)
    transport = CiscoLegacyTransport(raw)
    try:
        transport.start_client(timeout=10)
        key = transport.get_remote_server_key()
        observed = fingerprint(key)
    finally:
        transport.close()

    print(f"{device.name} ({device.host}): {observed}")
    if args.accept != observed:
        raise SystemExit("Fingerprint not enrolled. Compare it with a trusted source, then rerun with --accept EXACT_FINGERPRINT.")
    host_keys = paramiko.HostKeys()
    if KNOWN_HOSTS.exists():
        host_keys.load(str(KNOWN_HOSTS))
    host_keys.add(device.host, key.get_name(), key)
    host_keys.save(str(KNOWN_HOSTS))
    KNOWN_HOSTS.chmod(0o600)
    print("Host key enrolled.")


if __name__ == "__main__":
    main()
