#!/usr/bin/env python3
"""Interactively add one verified managed switch to devices.json without secrets."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import tempfile

import paramiko

from app import CiscoLegacyTransport, KNOWN_HOSTS, fingerprint

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]
INVENTORY_FILE = APP_DIR / "devices.json"


def observe_host_key(host: str):
    """Read the current SSH server key without authenticating or changing the switch."""
    raw = socket.create_connection((host, 22), timeout=10)
    transport = CiscoLegacyTransport(raw)
    try:
        transport.start_client(timeout=10)
        key = transport.get_remote_server_key()
        return key, fingerprint(key)
    finally:
        transport.close()


def enroll_host_key(host: str, key) -> None:
    """Persist an already observed and explicitly accepted SSH server key locally."""
    host_keys = paramiko.HostKeys()
    if KNOWN_HOSTS.exists():
        host_keys.load(str(KNOWN_HOSTS))
    host_keys.add(host, key.get_name(), key)
    host_keys.save(str(KNOWN_HOSTS))
    KNOWN_HOSTS.chmod(0o600)


def write_private_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        if temporary.exists():
            temporary.unlink()


def load_inventory(path: Path) -> dict:
    if not path.exists():
        return {"devices": []}
    try:
        inventory = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read {path}: {exc}") from exc
    devices = inventory.get("devices")
    if not isinstance(devices, list):
        raise ValueError("devices.json must contain a devices array")
    for device in devices:
        if not isinstance(device, dict) or not isinstance(device.get("name"), str) or not isinstance(device.get("host"), str):
            raise ValueError("Each existing device must have string name and host values")
    return inventory


def verify_ssh_endpoint(host: str, port: int = 22) -> list[str]:
    try:
        addresses = sorted({str(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        raise ValueError(f"DNS/address lookup failed for {host}: {exc}") from exc
    errors: list[str] = []
    for address in addresses:
        try:
            with socket.create_connection((address, port), timeout=5):
                return addresses
        except OSError as exc:
            errors.append(f"{address}: {exc}")
    raise ValueError("TCP/22 could not be reached (" + "; ".join(errors) + ")")


def enroll_one_device() -> bool:
    name = input("Managed device name: ").strip()
    if not 1 <= len(name) <= 80 or any(character.isspace() or ord(character) < 32 for character in name):
        print("Device was not added: name must be 1-80 visible, non-space characters.")
        return False
    host = input("Management IP address or hostname: ").strip()
    if not 1 <= len(host) <= 253 or any(character.isspace() or character in "/\\" for character in host):
        print("Device was not added: enter a valid management IP address or hostname.")
        return False

    try:
        inventory = load_inventory(INVENTORY_FILE)
        reachable_addresses = verify_ssh_endpoint(host)
        host_key, observed_fingerprint = observe_host_key(host)
    except (OSError, ValueError, paramiko.SSHException) as exc:
        print(f"Device was not added: {exc}")
        return False

    devices = inventory["devices"]
    if any(device["name"] == name for device in devices):
        print(f"Device was not added: {name!r} already exists.")
        return False
    if any(device["host"] == host for device in devices):
        print(f"Device was not added: {host!r} already exists.")
        return False

    print(f"Verified TCP/22 reachability for {host}: {', '.join(reachable_addresses)}")
    print(f"Observed SSH host-key fingerprint for {name} ({host}): {observed_fingerprint}")
    confirmation = input(f"Add {name} ({host}) to {INVENTORY_FILE.name}? [y/N]: ").strip().lower()
    if confirmation not in {"y", "yes"}:
        print("No changes made.")
        return False
    devices.append({"name": name, "host": host})
    write_private_json(INVENTORY_FILE, inventory)
    print(f"Added {name} to {INVENTORY_FILE}.")

    choice = input(
        "Host-key enrollment: [1] confirm independently verified fingerprint, "
        "[2] paste exact fingerprint, [S] skip [1/2/S]: "
    ).strip().lower()
    if choice in {"1", "confirm", "confirmation"}:
        accepted = input(
            "I independently verified the displayed fingerprint and want to pin it locally. Continue? [y/N]: "
        ).strip().lower()
        if accepted in {"y", "yes"}:
            enroll_host_key(host, host_key)
            print("Host key enrolled locally.")
        else:
            print("Host key not enrolled.")
    elif choice in {"2", "paste"}:
        accepted = input("Paste the independently verified fingerprint: ").strip()
        if accepted == observed_fingerprint:
            enroll_host_key(host, host_key)
            print("Host key enrolled locally.")
        else:
            print("Host key not enrolled: pasted fingerprint does not match the observed key.")
    else:
        print("Host key not enrolled. Run enroll_host_key later after verifying the fingerprint.")
    return True


def main() -> None:
    while True:
        enroll_one_device()
        more = input("Add another device? [y/N]: ").strip().lower()
        if more not in {"y", "yes"}:
            break


if __name__ == "__main__":
    main()

