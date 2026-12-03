#!/usr/bin/env python3
"""Interactively add one verified managed switch to devices.json without secrets."""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import tempfile

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]
INVENTORY_FILE = APP_DIR / "devices.json"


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


def main() -> None:
    name = input("Managed device name: ").strip()
    host = input("Management IP address or hostname: ").strip()
    if not 1 <= len(name) <= 80 or any(character.isspace() or ord(character) < 32 for character in name):
        raise SystemExit("Device name must be 1-80 visible, non-space characters.")
    if not 1 <= len(host) <= 253 or any(character.isspace() or character in "/\\" for character in host):
        raise SystemExit("Enter a valid management IP address or hostname.")

    try:
        inventory = load_inventory(INVENTORY_FILE)
        reachable_addresses = verify_ssh_endpoint(host)
    except ValueError as exc:
        raise SystemExit(f"Device was not added: {exc}") from exc

    devices = inventory["devices"]
    if any(device["name"] == name for device in devices):
        raise SystemExit(f"Device was not added: {name!r} already exists.")
    if any(device["host"] == host for device in devices):
        raise SystemExit(f"Device was not added: {host!r} already exists.")

    print(f"Verified TCP/22 reachability for {host}: {', '.join(reachable_addresses)}")
    confirmation = input(f"Add {name} ({host}) to {INVENTORY_FILE.name}? [y/N]: ").strip().lower()
    if confirmation not in {"y", "yes"}:
        raise SystemExit("No changes made.")
    devices.append({"name": name, "host": host})
    write_private_json(INVENTORY_FILE, inventory)
    print(f"Added {name} to {INVENTORY_FILE}. SSH host-key enrollment remains a separate local trust step.")


if __name__ == "__main__":
    main()
