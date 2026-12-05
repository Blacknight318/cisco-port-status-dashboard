#!/usr/bin/env python3
"""One packaged entry point for dashboard setup and host-key administration."""
from __future__ import annotations

import argparse

from scripts import encrypt_credential, enroll_device, enroll_host_key, setup_credentials


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Cisco Port Status Dashboard administrative helper",
        epilog="Commands preserve the existing local-only credential and host-key safeguards.",
    )
    parser.add_argument(
        "command",
        choices=("setup-credentials", "enroll-device", "enroll-host-key", "encrypt-credential"),
        help="Administrative action to run",
    )
    parser.add_argument("arguments", nargs=argparse.REMAINDER, help="Arguments for enroll-host-key or encrypt-credential")
    args = parser.parse_args(argv)

    if args.command == "setup-credentials":
        if args.arguments:
            parser.error("setup-credentials does not accept arguments")
        setup_credentials.main()
    elif args.command == "enroll-device":
        if args.arguments:
            parser.error("enroll-device does not accept arguments")
        enroll_device.main()
    elif args.command == "enroll-host-key":
        enroll_host_key.main(args.arguments)
    else:
        encrypt_credential.main(args.arguments)


if __name__ == "__main__":
    main()
