#!/usr/bin/env python3
"""Build a safe, native PyInstaller release directory for the dashboard."""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
BUILD = ROOT / "build"
RELEASES = ROOT / "release"
APP_NAME = "cisco-port-status-dashboard"
HELPERS = {
    "encrypt_credential": ROOT / "scripts" / "encrypt_credential.py",
    "enroll_host_key": ROOT / "scripts" / "enroll_host_key.py",
    "setup_credentials": ROOT / "scripts" / "setup_credentials.py",
    "enroll_device": ROOT / "scripts" / "enroll_device.py",
}
SAFE_FILES = {
    "README.md": "README.md",
    ".env": ".env.example",
    "devices.json": "devices.json.example",
}
FORBIDDEN_NAMES = {"known_hosts"}


def run(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def exe_name(name: str) -> str:
    return f"{name}.exe" if os.name == "nt" else name


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True, help="Release version without a leading v")
    args = parser.parse_args()
    version = args.version.removeprefix("v")
    separator = ";" if os.name == "nt" else ":"

    shutil.rmtree(DIST, ignore_errors=True)
    shutil.rmtree(BUILD, ignore_errors=True)
    stage = RELEASES / f"{APP_NAME}-{version}-{platform.system().lower()}-x64"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)

    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir", "--name", APP_NAME,
        "--add-data", f"static{separator}static", "app.py")
    shutil.copytree(DIST / APP_NAME, stage, dirs_exist_ok=True)

    # Helpers are one-file executables at the release root. The enrollment helper
    # also receives static assets because it imports app.py to reuse host-key code.
    for name, source in HELPERS.items():
        command = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--name", name]
        if name == "enroll_host_key":
            command.extend(["--add-data", f"static{separator}static"])
        command.append(str(source.relative_to(ROOT)))
        run(*command)
        shutil.copy2(DIST / exe_name(name), stage / exe_name(name))

    for destination, source in SAFE_FILES.items():
        shutil.copy2(ROOT / source, stage / destination)
    launcher = "start-dashboard.ps1" if os.name == "nt" else "start-dashboard.sh"
    shutil.copy2(ROOT / "packaging" / launcher, stage / launcher)
    if os.name != "nt":
        (stage / APP_NAME).chmod(0o755)
        (stage / "start-dashboard.sh").chmod(0o755)
        for helper in HELPERS:
            (stage / helper).chmod(0o755)

    forbidden = [path for path in stage.rglob("*") if path.name in FORBIDDEN_NAMES]
    if forbidden:
        raise SystemExit(f"Refusing to package local state or secrets: {forbidden}")
    print(stage)


if __name__ == "__main__":
    main()
