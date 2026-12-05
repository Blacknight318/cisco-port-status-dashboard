#!/usr/bin/env python3
"""Interactively create or reuse a Fernet key and encrypt dashboard credentials."""
from __future__ import annotations

import getpass
import json
import os
from pathlib import Path
import sys
import tempfile

from cryptography.fernet import Fernet

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[1]
DEFAULT_KEY_FILE = Path.home() / ".config" / "cisco-port-status-dashboard" / "credentials-encryption-key.env"
ENV_FILE = APP_DIR / ".env"


def write_private_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        if temporary.exists():
            temporary.unlink()


def read_key(path: Path) -> bytes | None:
    if not path.exists():
        return None
    path.chmod(0o600)
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("CREDENTIALS_ENCRYPTION_KEY="):
            key = line.partition("=")[2].strip().encode()
            Fernet(key)  # Validate before allowing reuse.
            return key
    raise ValueError(f"{path} does not contain CREDENTIALS_ENCRYPTION_KEY")


def credential_payload(label: str, fernet: Fernet) -> str:
    username = input(f"{label} username: ").strip()
    if not username:
        raise ValueError(f"{label} username cannot be empty")
    password = getpass.getpass(f"{label} password: ")
    confirmation = getpass.getpass(f"Confirm {label.lower()} password: ")
    if not password:
        raise ValueError(f"{label} password cannot be empty")
    if password != confirmation:
        raise ValueError(f"{label} passwords did not match")
    return fernet.encrypt(json.dumps({"username": username, "password": password}).encode()).decode()


def enable_secret_payload(fernet: Fernet) -> str:
    secret = getpass.getpass("Enable secret: ")
    confirmation = getpass.getpass("Confirm enable secret: ")
    if not secret:
        raise ValueError("Enable secret cannot be empty")
    if "\n" in secret or "\r" in secret:
        raise ValueError("Enable secret cannot contain newlines")
    if secret != confirmation:
        raise ValueError("Enable secrets did not match")
    return fernet.encrypt(json.dumps({"secret": secret}).encode()).decode()


def main() -> None:
    suggested = str(DEFAULT_KEY_FILE)
    answer = input(f"Separate Fernet key file [{suggested}]: ").strip()
    key_file = Path(answer or suggested).expanduser().resolve()
    if key_file == ENV_FILE.resolve():
        raise SystemExit("The Fernet key file must be separate from .env.")

    try:
        key = read_key(key_file)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Cannot use key file: {exc}") from exc
    if key is None:
        key = Fernet.generate_key()
        write_private_text(key_file, f"CREDENTIALS_ENCRYPTION_KEY={key.decode()}\n")
        print(f"Created separate key file: {key_file}")
    else:
        print(f"Reusing existing key file: {key_file}")

    fernet = Fernet(key)
    try:
        primary = credential_payload("Primary credential", fernet)
        secondary = credential_payload("Secondary credential", fernet)
        enable_secret = enable_secret_payload(fernet)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    write_private_text(
        ENV_FILE,
        "# Encrypted credential blobs only. The Fernet key is stored separately.\n"
        f"CISCO_PRIMARY_CREDENTIAL={primary}\n"
        f"CISCO_SECONDARY_CREDENTIAL={secondary}\n"
        f"CISCO_ENABLE_SECRET={enable_secret}\n",
    )
    print(f"Wrote encrypted primary, secondary, and enable credentials to: {ENV_FILE}")
    print("Before starting the dashboard, load the separate key file into the process environment.")


if __name__ == "__main__":
    main()
