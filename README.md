# Cisco Port Status Dashboard — v0.6 development branch

A local dashboard for a defined set of Cisco IOS/IOS-XE switches. It collects per-port status, descriptions, MAC addresses, retained link events, and active Power over Ethernet draw.

## Features

- Managed-device dropdown driven by `devices.json`; the browser cannot submit an arbitrary host.
- Each tile shows active PoE delivery when `show power inline` reports an enabled port drawing more than `0 W`.
- After a successful device selection, the dashboard automatically refreshes status every 60 seconds. It skips a refresh already in progress and pauses while a maintenance action is running.
- Fixed-command, confirmed maintenance actions per port:
  - **Bounce port:** `shutdown` → wait 30 seconds → `no shutdown`
  - **Bounce PoE:** `power inline never` → wait 30 seconds → `power inline auto`
- A per-device lock allows only one maintenance action at a time.
- SSH host-key verification remains mandatory. Unknown or changed keys are rejected.
- Credentials stay server-side. The browser receives neither passwords nor decrypted credential data.

## Important operational effect

Both maintenance controls intentionally interrupt service for at least 30 seconds. A port bounce disconnects the Ethernet link; a PoE bounce removes power from the attached powered device. Use either only after identifying the attached device and confirming the intended interface.

The PoE restore command is deliberately `power inline auto`, as selected for this project. Do not use this dashboard on a port that requires a different persistent PoE mode without first changing the implementation and testing it on that IOS version.

## Security model

- The service binds to `127.0.0.1` by default.
- Only device names in local `devices.json` are accepted.
- Interface input is validated and commands are fixed in code; the browser cannot submit an arbitrary IOS command.
- `known_hosts` is enforced with Paramiko `RejectPolicy`; never bypass a changed host key.
- `.env` contains **encrypted Fernet credential blobs only** and is ignored by Git.
- `CREDENTIALS_ENCRYPTION_KEY` is supplied separately through a process environment or secret manager. Do not place it in `.env`, the inventory, Git, or a browser form.
- The configured switch account must have the privilege required for the listed `show` commands and interface configuration actions. Use an account scoped to these devices if the platform supports it.

A single click confirms a maintenance action, per the chosen operating model. It is not a substitute for access control: keep this dashboard on a trusted management host/network.

## Requirements

- Python 3.11 or later
- Network reachability from the dashboard host to each switch on TCP/22
- Standard IOS/IOS-XE `show power inline` output
- A switch account allowed to run:
  - `show interfaces status`
  - `show interfaces description`
  - `show mac address-table`
  - `show logging | include %LINK-|%LINEPROTO-`
  - `show power inline`
  - the fixed interface actions documented above

## Configure a managed device

1. Copy the examples without committing the resulting files:

   ```sh
   cp devices.json.example devices.json
   cp .env.example .env
   chmod 600 devices.json .env
   ```

2. Edit `devices.json` with each device name and management IP/hostname. Every device uses the same primary and secondary credential entries by default; this supports RADIUS-backed logins with a local fallback.

3. Generate and protect a Fernet key outside this repository. For an interactive shell example:

   ```sh
   export CREDENTIALS_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
   ```

   In production, inject the same key through a systemd `EnvironmentFile` with restricted permissions or a Docker secret; do not save it beside `.env`.

4. Encrypt both switch credential payloads and paste the resulting tokens into `.env` as `CISCO_PRIMARY_CREDENTIAL` and `CISCO_SECONDARY_CREDENTIAL`. All managed switches try the primary credential first; the secondary credential is attempted only after an SSH authentication rejection (for example, when that switch cannot reach RADIUS):

   ```sh
   python scripts/encrypt_credential.py --username radius-dashboard-admin
   python scripts/encrypt_credential.py --username local-fallback-admin
   ```

5. Enroll and independently verify each switch SSH host key before first use. The current branch requires controlled enrollment and will otherwise reject the host:

   ```sh
   python scripts/enroll_host_key.py DCO-DIST
   # Compare the printed SHA256 fingerprint to a trusted console/inventory value.
   python scripts/enroll_host_key.py DCO-DIST --accept SHA256:EXACT_TRUSTED_VALUE
   ```

## Run

```sh
chmod +x run.sh
export CREDENTIALS_ENCRYPTION_KEY='...injected separately...'
./run.sh
```

Open <http://127.0.0.1:8787>. The service binds to loopback by default. To deliberately expose it to the trusted LAN, set `CISCO_DASHBOARD_HOST=0.0.0.0` before starting; this dashboard has no web authentication, so restrict TCP/8787 at the host firewall to approved management subnets and never expose it to the Internet.

```sh
export CISCO_DASHBOARD_HOST=0.0.0.0
./run.sh
```

## Native release packages

Tagged releases include a Windows x64 ZIP and a Linux x64 tarball. Each package contains the dashboard executable, bundled Python runtime and dependencies, `_internal/`, `static/`, the credential and host-key helper executables, a ready-to-edit `devices.json`, a ready-to-edit `.env`, and a platform launcher. Python is not required on the target system.

The package's `.env` and `devices.json` are generated from safe templates at build time. They contain no real management IPs, credentials, encrypted credential tokens, Fernet key, or `known_hosts` data. Keep the Fernet key separate from `.env`.

1. Extract the archive to a protected management-host directory.
2. Edit `devices.json` with your named switches.
3. Set `CREDENTIALS_ENCRYPTION_KEY` in the protected process environment, generate the primary and secondary encrypted credential blobs, and add them to `.env`.
4. Enroll each switch host key with the packaged `enroll_host_key` helper.
5. Start with `start-dashboard.sh` on Linux or `start-dashboard.ps1` on Windows.

Release archives include a `.sha256` checksum file. Verify it before use. Windows releases are unsigned initially, so SmartScreen/Defender may request operator confirmation.

## Test

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The tests cover IOS status parsing, MAC/link-event mapping, active PoE parsing, fixed maintenance command construction, credential fallback ordering, runtime paths, and legacy Cisco SSH key-exchange compatibility. They do not perform actions against a switch.

## Current limitations

- This branch supports standard IOS/IOS-XE output, not every Cisco platform or custom command format.
- It does not persist an audit log yet.
- It does not support an enable password; the configured switch account must land in a privilege level able to execute the required commands.
- It deliberately does not offer arbitrary command entry, configuration editing, or arbitrary host entry.
