#!/usr/bin/env python3
"""Encrypt one Cisco login credential or enable secret for the dashboard .env file."""
import argparse
import getpass
import json
import os
from cryptography.fernet import Fernet

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    credential_kind = parser.add_mutually_exclusive_group(required=True)
    credential_kind.add_argument("--username", help="Cisco SSH username")
    credential_kind.add_argument("--enable-secret", action="store_true", help="Encrypt a Cisco privileged EXEC enable secret")
    args = parser.parse_args(argv)
    key = os.environ.get("CREDENTIALS_ENCRYPTION_KEY")
    if not key:
        raise SystemExit("Set CREDENTIALS_ENCRYPTION_KEY in the shell or secret manager first.")
    if args.enable_secret:
        secret = getpass.getpass("Cisco enable secret: ")
        if not secret or "\n" in secret or "\r" in secret:
            raise SystemExit("Enable secret must be non-empty and cannot contain newlines.")
        print(Fernet(key.encode()).encrypt(json.dumps({"secret": secret}).encode()).decode())
    else:
        password = getpass.getpass("Cisco password: ")
        if not password:
            raise SystemExit("Password cannot be empty.")
        print(Fernet(key.encode()).encrypt(json.dumps({"username": args.username, "password": password}).encode()).decode())


if __name__ == "__main__":
    main()
