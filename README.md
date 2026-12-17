# Cisco Port Status Dashboard — v0.10.5

A local dashboard for a defined set of Cisco IOS/IOS-XE switches. It collects per-port status, descriptions, MAC addresses, retained link events, and active Power over Ethernet draw.

The current release is **v0.10.5**. The public synthetic demonstration is available at <https://cisco-demo.saltyoldgeek.com/>; it is isolated from real network devices and must never be used as a production switch-management endpoint.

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
- Web access fails closed by default. Configure separate bcrypt-hashed `viewer` and `maintainer` identities through protected process environment variables. Viewers may collect status; only maintainers may request maintenance actions.
- Maintenance requests require HTTP Basic authentication and the dashboard's same-origin AJAX header. The action confirmation is an additional safety acknowledgement, not authorization.
- Each maintenance action receives a persistent operation ID and records non-secret lifecycle/audit events in local mode-`600` `operations.sqlite3`. If a connected action fails after disruption, the dashboard attempts the fixed restoration command and records whether manual recovery is required.
- Only device names in local `devices.json` are accepted.
- Interface input is validated and commands are fixed in code; the browser cannot submit an arbitrary IOS command.
- `known_hosts` is enforced with Paramiko `RejectPolicy`; never bypass a changed host key.
- Paramiko is intentionally held at 3.5.1 while the dashboard supports legacy Cisco devices that require `diffie-hellman-group14-sha1` key exchange. This is a temporary compatibility hold, not approval to accept changed host keys or to enable obsolete group1 key exchange. The Paramiko 5.x upgrade must be validated against each managed switch before this hold is removed.
- `.env` contains **encrypted Fernet credential blobs only**—primary login, secondary login, and the enable secret—and is ignored by Git.
- `credential_preferences.json` is local mode-`600` state that records only which login blob last worked for each device; it contains no usernames, passwords, enable secrets, or Fernet key.
- `CREDENTIALS_ENCRYPTION_KEY` is supplied separately through a process environment or secret manager. Do not place it in `.env`, the inventory, Git, or a browser form.
- The configured switch account must have the privilege required for the listed `show` commands and interface configuration actions. Use an account scoped to these devices if the platform supports it.

Generate bcrypt hashes on the protected dashboard host, never in Git or `.env`:

```sh
python -c "import bcrypt, getpass; print(bcrypt.hashpw(getpass.getpass().encode(), bcrypt.gensalt()).decode())"
```

Set `CISCO_DASHBOARD_VIEWER_USERNAME`, `CISCO_DASHBOARD_VIEWER_PASSWORD_HASH`, `CISCO_DASHBOARD_MAINTAINER_USERNAME`, and `CISCO_DASHBOARD_MAINTAINER_PASSWORD_HASH` in the service environment. Keep the dashboard loopback-bound behind an authenticated TLS reverse proxy where remote access is needed.

## Requirements

- Python 3.11 or later
- Install the fully pinned runtime closure with `python -m pip install --no-deps -r requirements.txt`; do not let pip resolve additional packages during normal installation.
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

1. For a guided source setup, run `setup_credentials.py` from the repository root. It creates/reuses a separate mode-`600` Fernet-key environment file, prompts for both username/password sets and the Cisco enable secret without echoing any secret, then writes encrypted primary, secondary, and enable-secret blobs into local `.env`. After the first successful SSH login for a device, the dashboard records only which login blob worked in a local mode-`600` preference file and tries that one first on later connections:

   ```sh
   python scripts/setup_credentials.py
   ```

   Keep the key file separate from `.env`. Before starting, load the selected key file into the process environment, for example:

   ```sh
   set -a; . ~/.config/cisco-port-status-dashboard/credentials-encryption-key.env; set +a
   ```

2. Run `enroll_device` to add named devices. For each device it validates the existing inventory, resolves the management host, tests TCP/22 reachability, displays the existing SSH host-key fingerprint, asks for confirmation, and writes `devices.json` atomically with mode `600`. You may then either confirm that you independently verified the displayed fingerprint, paste that exact fingerprint, or defer the local host-key pin. After each device, it asks whether to add another:

   ```sh
   python scripts/enroll_device.py
   ```

3. If host-key enrollment was deferred during device enrollment, independently verify the displayed fingerprint and use the standalone helper before first use:

   ```sh
   ./enroll_host_key DCO-DIST
   # Compare the printed SHA256 fingerprint to a trusted console/inventory value.
   ./enroll_host_key DCO-DIST --accept SHA256:EXACT_TRUSTED_VALUE
   ```

## Run

```sh
chmod +x run.sh
export CREDENTIALS_ENCRYPTION_KEY='...injected separately...'
./run.sh
```

Open <http://127.0.0.1:8787>. The service binds to loopback by default. For remote access, keep it loopback-bound and place a TLS reverse proxy with its own authentication boundary in front of it. Do not expose it directly to the Internet.

## Container deployment

The container uses ordinary Docker bridge networking. It publishes only to loopback by default and originates switch SSH connections through the deployment host's normal network path. Provide the required viewer and maintainer identity environment values before starting it; do not expose TCP/8787 directly to the Internet.

All mutable dashboard state is kept outside the image in `./state`, including the encrypted credential `.env`, separate Fernet-key file, `devices.json`, `known_hosts`, and non-secret credential preference state. The image runs as UID/GID `10001`; prepare the state directory before setup on Linux:

```sh
mkdir -p state
sudo chown 10001:10001 state
chmod 700 state
# Prefer an immutable container version tag. GHCR image tags omit the release
# tag's leading `v`, so release v0.10.5 is image tag 0.10.5.
export CISCO_DASHBOARD_IMAGE_TAG=0.10.5
docker compose pull
```

Configure credentials interactively. At the separate-key-file prompt, accept `/state/credentials-encryption-key.env` (the Compose default). This writes only encrypted credential blobs to `state/.env`; do not put the Fernet key in that file, Git, image layers, or a browser form.

```sh
docker compose run --rm -it dashboard python -m scripts.dashboard_admin setup-credentials
```

Add managed devices and verify/pin their host keys from the same state volume. These commands do not permit arbitrary IOS commands or bypass host-key verification:

```sh
docker compose run --rm -it dashboard python -m scripts.dashboard_admin enroll-device
docker compose run --rm -it dashboard python -m scripts.dashboard_admin enroll-host-key DCO-DIST
# Compare the printed fingerprint with a trusted source, then run:
docker compose run --rm -it dashboard python -m scripts.dashboard_admin enroll-host-key DCO-DIST --accept SHA256:EXACT_TRUSTED_VALUE
```

Load the separate Fernet key and access-control values into the Compose process environment, then start the dashboard. `CISCO_DASHBOARD_BIND` defaults to `127.0.0.1`; leave it loopback-only unless an authenticated TLS reverse proxy is deployed.

```sh
set -a; . ./state/credentials-encryption-key.env; set +a
export CISCO_DASHBOARD_BIND=127.0.0.1
docker compose up -d
docker compose ps
curl --fail http://127.0.0.1:8787/health
```

The normal container entrypoint refuses to start the dashboard without `CREDENTIALS_ENCRYPTION_KEY`. The interactive setup and enrollment commands remain usable before the key exists.

The Compose service is non-root, read-only, drops all Linux capabilities, enables `no-new-privileges`, and supplies only a bounded `/tmp` plus the `./state:/state` persistent mount. It does not mount the Docker socket, host SSH keys, switch credentials from the host, or host networking. To stop it, run `docker compose down`; preserve `./state` if the configured devices and trusted host keys should remain available.

## Synthetic demo stack

`docker-compose.demo.yml` starts an isolated dashboard and a synthetic Cisco IOS SSH service for evaluation. The mock recognizes only the dashboard's fixed command set: enable mode, `terminal length 0`, the five supported `show` commands, and the fixed port/PoE maintenance sequences. It returns synthetic interface, MAC, event, and PoE data. Port and PoE actions change simulated in-memory state only; no command reaches a real switch.

```sh
docker compose -f docker-compose.demo.yml up --build -d
curl --fail http://127.0.0.1:8788/health
curl --fail --request POST http://127.0.0.1:8788/api/connect/DEMO-SWITCH
```

The demo port cards include expandable, read-only **MAC addresses** and **Link events** sections. They distinguish no observed entries from an unavailable switch response.

Maintenance controls are disabled by default. For a temporary, controlled client presentation, enable them only after restricting the site with Cloudflare Access or another authenticated edge control:

```sh
export DEMO_MAINTENANCE_ENABLED=true
docker compose -f docker-compose.demo.yml up --build -d
```

This exposes the bounce controls to every visitor who can reach the demo because the synthetic stack intentionally has no dashboard login. Actions affect only the mock-switch state, never real infrastructure. Remove the environment variable and recreate `dashboard-demo` after the presentation to restore read-only behavior.

The stack uses two Docker-managed persistent volumes: one for the dashboard's synthetic inventory, host key pin, encrypted credential blobs, and runtime Fernet key; another for the mock's stable host key. The bootstrap container creates those values. The mock SSH service joins only the internal `demo-private` network and does not publish TCP/22. The dashboard also joins a separate edge bridge solely so Docker can publish its loopback-only `127.0.0.1:8788` listener; it retains access to the mock through `demo-private`. For public hosting, keep the mock private, put only the dashboard behind an HTTPS reverse proxy, add rate limiting, and prominently label the site as a simulation. Do not export the demo volumes or reuse their synthetic material in production.

The dashboard sends a restrictive same-origin Content Security Policy, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, a strict referrer policy, and a permissions policy. Public OpenAPI, Swagger, and ReDoc endpoints are disabled. Keep the public `/api/` rate limit at the proxy/CDN layer because the demo intentionally has no web login and its collection endpoint initiates a simulated SSH session.

The interface includes a switch-port favicon and a quiet `Cisco Port Status Dashboard · © 2026` footer. An optional `CISCO_DASHBOARD_DEPLOYMENT_LABEL` environment value displays a clearly bounded header badge. The public demo sets it to `SIMULATION — SYNTHETIC DATA`; leave it unset for normal internal deployments.

### Public-demo deployment and updates

Keep `dashboard-demo` loopback-bound on the host and expose it only through an HTTPS proxy or Cloudflare Tunnel. The mock SSH service must remain solely on `demo-private`; do not publish TCP/2222 or connect the mock to `demo-edge`.

For the included Compose topology, a cloudflared container that needs to reach the dashboard must join the Compose-created `app_demo-edge` network and use `http://dashboard-demo:8787` as its origin. Do not use `127.0.0.1:8788` as an origin from inside the cloudflared container, because that loopback address refers to cloudflared itself.

To update an existing demo installation without deleting its synthetic state:

```sh
cd /opt/cisco-demo/app
git status --short
git fetch --tags origin
git checkout --detach <release-tag>
docker compose -f docker-compose.demo.yml config -q
docker compose -f docker-compose.demo.yml up --build -d --remove-orphans
```

Do not use `docker compose down -v` during an ordinary update; it deletes the persisted synthetic dashboard and mock-switch state. Verify the local origin and public proxy after an update:

```sh
curl --fail http://127.0.0.1:8788/health
curl --fail --silent --dump-header - --output /dev/null \
  https://cisco-demo.saltyoldgeek.com/health \
  | grep -Ei '^(cross-origin-opener-policy|cross-origin-resource-policy|strict-transport-security):'
test "$(curl --silent --output /dev/null --write-out '%{http_code}' \
  https://cisco-demo.saltyoldgeek.com/openapi.json)" = "404"
```

To reset simulation state, stop the stack and remove the two demo volumes:

```sh
docker compose -f docker-compose.demo.yml down
docker compose -f docker-compose.demo.yml down -v
```

## Native release packages

Tagged releases include a Windows x64 ZIP and a Linux x64 tarball. Each package contains the dashboard executable, bundled Python runtime and dependencies, `_internal/`, `static/`, one `dashboard-admin` helper executable, a ready-to-edit `devices.json`, a ready-to-edit `.env`, and a platform launcher. Python is not required on the target system.

The package's `.env` and `devices.json` are generated from safe templates at build time. They contain no real management IPs, credentials, encrypted credential tokens, Fernet key, or `known_hosts` data. Keep the Fernet key separate from `.env`.

1. Extract the archive to a protected management-host directory.
2. Edit `devices.json` with your named switches.
3. Run `./dashboard-admin setup-credentials` for a guided setup: it creates/reuses a Fernet key in a separate protected key file, prompts for primary and secondary usernames/passwords plus the Cisco enable secret without echoing secret input, and writes the encrypted blobs to `.env`. Before starting, load that separate key file into the process environment. The dashboard creates a local mode-`600` `credential_preferences.json` file after successful connections, containing only per-device primary/secondary preference—not credentials or secrets.
4. Run `./dashboard-admin enroll-device` to interactively add one or more named switches to `devices.json`. For each device it validates the inventory, resolves the host, checks TCP/22 reachability, displays the observed host-key fingerprint, and writes the file atomically with mode `600`. Choose either a single independent-verification confirmation, exact-fingerprint paste, or deferred host-key enrollment; it asks whether to continue with another device after each entry.
5. If the host key was deferred, enroll it with `./dashboard-admin enroll-host-key DCO-DIST --accept SHA256:EXACT_TRUSTED_VALUE` after independently verifying the fingerprint.
6. Start with `start-dashboard.sh` on Linux or `start-dashboard.ps1` on Windows.

Release archives include a `.sha256` checksum file. Verify it before use. Windows releases are unsigned initially, so SmartScreen/Defender may request operator confirmation.

## Test

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The tests cover IOS status parsing, MAC/link-event mapping, active PoE parsing, fixed maintenance command construction, credential fallback ordering, runtime paths, and legacy Cisco SSH key-exchange compatibility. They do not perform actions against a switch.

## Current limitations

- This branch supports standard IOS/IOS-XE output, not every Cisco platform or custom command format.
- It does not persist an audit log yet.
- It requires an encrypted Cisco enable secret and enters privileged EXEC before collecting status or performing the fixed maintenance actions.
- It deliberately does not offer arbitrary command entry, configuration editing, or arbitrary host entry.
