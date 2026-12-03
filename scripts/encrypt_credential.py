#!/usr/bin/env python3
"""Encrypt one Cisco username/password payload for the dashboard .env file."""
import argparse
import getpass
import json
import os
from cryptography.fernet import Fernet

parser = argparse.ArgumentParser()
parser.add_argument("--username", required=True)
args = parser.parse_args()
key = os.environ.get("CREDENTIALS_ENCRYPTION_KEY")
if not key:
    raise SystemExit("Set CREDENTIALS_ENCRYPTION_KEY in the shell or secret manager first.")
password = getpass.getpass("Cisco password: ")
if not password:
    raise SystemExit("Password cannot be empty.")
print(Fernet(key.encode()).encrypt(json.dumps({"username": args.username, "password": password}).encode()).decode())
