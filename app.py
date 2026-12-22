"""Managed Cisco port dashboard with constrained maintenance actions."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, cast

import paramiko
import uvicorn
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
import bcrypt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

SOURCE_DIR = Path(__file__).resolve().parent


def bundle_dir() -> Path:
    """Directory containing immutable packaged assets or source assets."""
    return Path(getattr(sys, "_MEIPASS", SOURCE_DIR))


def application_dir() -> Path:
    """Directory for local configuration and known_hosts, never PyInstaller temp data."""
    configured_state_dir = os.getenv("CISCO_DASHBOARD_STATE_DIR")
    if configured_state_dir:
        return Path(configured_state_dir).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return SOURCE_DIR


BUNDLE_DIR = bundle_dir()
APP_DIR = application_dir()
KNOWN_HOSTS = APP_DIR / "known_hosts"
CREDENTIAL_PREFERENCES = APP_DIR / "credential_preferences.json"
OPERATIONS_DB = APP_DIR / "operations.sqlite3"
CREDENTIAL_PREFERENCES_LOCK = threading.Lock()
def valid_interface_name(value: str) -> bool:
    """Validate IOS interface tokens without a backtracking regular expression."""
    if not 2 <= len(value) <= 64 or not (value[0].isascii() and value[0].isalpha()):
        return False
    has_digit = False
    for character in value:
        if character.isascii() and character.isdigit():
            has_digit = True
        elif not (character.isascii() and (character.isalpha() or character in "-/.")):
            return False
    return has_digit


PROMPT_RE = re.compile(r"^[^\r\n]+[>#]\s*$")
PRIVILEGED_PROMPT_RE = re.compile(r"^[^\r\n]+#\s*$")
READ_COMMANDS = ("show interfaces status", "show interfaces description", "show interfaces trunk", "show mac address-table", "show logging | include %LINK-|%LINEPROTO-", "show power inline")
DEVICE_LOCKS: dict[str, threading.Lock] = {}
DEVICE_LOCKS_GUARD = threading.Lock()
AUTH = HTTPBasic(auto_error=False)
RESPONSE_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
}
DEPLOYMENT_LABEL = os.getenv("CISCO_DASHBOARD_DEPLOYMENT_LABEL", "").strip()[:80]
AUTH_REQUIRED = os.getenv("CISCO_DASHBOARD_AUTH_REQUIRED", "true").lower() not in {"0", "false", "no"}
MAINTENANCE_ENABLED = os.getenv("CISCO_DASHBOARD_MAINTENANCE_ENABLED", "true").lower() not in {"0", "false", "no"}
load_dotenv(APP_DIR / ".env")  # encrypted blobs only; key is injected separately

app = FastAPI(title="Cisco Port Status Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BUNDLE_DIR / "static"), name="static")


@app.middleware("http")
async def add_response_security_headers(request, call_next):
    response = await call_next(request)
    for name, value in RESPONSE_SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


def configured_identity(role: str) -> tuple[str, bytes] | None:
    """Load one Basic-auth identity from the protected process environment."""
    username = os.getenv(f"CISCO_DASHBOARD_{role.upper()}_USERNAME", "")
    password_hash = os.getenv(f"CISCO_DASHBOARD_{role.upper()}_PASSWORD_HASH", "")
    if not username and not password_hash:
        return None
    if not username or not password_hash:
        raise HTTPException(503, "Dashboard access control is incompletely configured.")
    return username, password_hash.encode()


def authenticated_role(credentials: HTTPBasicCredentials | None = Depends(AUTH)) -> str:
    """Fail closed unless a configured viewer or maintainer authenticates."""
    if not AUTH_REQUIRED:
        return "maintainer:local" if MAINTENANCE_ENABLED else "viewer:local"
    if credentials is None:
        raise HTTPException(401, "Authentication is required.", headers={"WWW-Authenticate": "Basic realm=dashboard"})
    for role in ("maintainer", "viewer"):
        identity = configured_identity(role)
        if identity is None:
            continue
        username, password_hash = identity
        if secrets.compare_digest(credentials.username, username) and bcrypt.checkpw(credentials.password.encode(), password_hash):
            return f"{role}:{username}"
    raise HTTPException(401, "Invalid dashboard credentials.", headers={"WWW-Authenticate": "Basic realm=dashboard"})


def require_maintainer(request: Request, role: str = Depends(authenticated_role)) -> str:
    """Require a maintainer identity and an AJAX-only anti-CSRF request header."""
    if not role.startswith("maintainer:") or not MAINTENANCE_ENABLED:
        raise HTTPException(403, "Maintenance access is not authorized.")
    if request.headers.get("X-Requested-With") != "CiscoPortStatusDashboard":
        raise HTTPException(403, "Maintenance request origin could not be verified.")
    return role.split(":", 1)[1]


class Device(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=22, ge=1, le=65535)
    primary_credential_env: str = Field(default="CISCO_PRIMARY_CREDENTIAL", pattern=r"^[A-Z][A-Z0-9_]*$")
    secondary_credential_env: str = Field(default="CISCO_SECONDARY_CREDENTIAL", pattern=r"^[A-Z][A-Z0-9_]*$")


class Inventory(BaseModel):
    devices: list[Device]


class PoEStatus(BaseModel):
    admin: str
    oper: str
    watts: float


class MacAddress(BaseModel):
    mac: str
    vlan: str
    entry_type: str


class LinkEvent(BaseModel):
    timestamp: str
    source: Literal["LINK", "LINEPROTO"]
    state: Literal["up", "down"]


class Port(BaseModel):
    interface: str
    name: str = ""
    status: str
    category: Literal["active", "disconnected", "disabled", "error", "unknown"]
    vlan: str = ""
    native_vlan: str = ""
    duplex: str = ""
    speed: str = ""
    media_type: str = ""
    description: str = ""
    poe: PoEStatus | None = None
    mac_addresses: list[MacAddress] = Field(default_factory=list)
    link_events: list[LinkEvent] = Field(default_factory=list)


class ActionRequest(BaseModel):
    device: str = Field(min_length=1, max_length=80)
    interface: str = Field(min_length=2, max_length=64)
    action: Literal["bounce_port", "bounce_poe"]
    confirmed: bool


class CiscoLegacyTransport(paramiko.Transport):
    """Permit legacy group14 SHA-1 but refuse obsolete group1."""
    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        security = self.get_security_options()
        kex = [item for item in security.kex if item != "diffie-hellman-group1-sha1"]
        if "diffie-hellman-group14-sha1" not in kex:
            kex.append("diffie-hellman-group14-sha1")
        security.kex = tuple(kex)


def canonical_interface(interface: str) -> str:
    match = re.match(r"(?P<prefix>[A-Za-z-]+)(?P<suffix>[\d/.]+)$", interface.strip().rstrip(","))
    if not match:
        return interface.strip().rstrip(",")
    names = {"gigabitethernet": "Gi", "gig": "Gi", "gi": "Gi", "fastethernet": "Fa", "fa": "Fa", "tengigabitethernet": "Te", "te": "Te", "port-channel": "Po", "po": "Po"}
    return names.get(match.group("prefix").lower(), match.group("prefix")) + match.group("suffix")


def category_for(status: str) -> Literal["active", "disconnected", "disabled", "error", "unknown"]:
    return cast(Literal["active", "disconnected", "disabled", "error", "unknown"], {"connected": "active", "notconnect": "disconnected", "disabled": "disabled", "err-disabled": "error", "errdisable": "error"}.get(status.lower(), "unknown"))


def inventory() -> Inventory:
    try:
        result = Inventory.model_validate_json((APP_DIR / "devices.json").read_text())
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "Device inventory is missing or invalid.") from exc
    if len({item.name for item in result.devices}) != len(result.devices):
        raise HTTPException(503, "Device inventory has duplicate names.")
    return result


def device_named(name: str) -> Device:
    for device in inventory().devices:
        if device.name == name:
            return device
    raise HTTPException(404, "Unknown managed device.")


def credential_from_env(env_name: str) -> tuple[str, str]:
    token, key = os.getenv(env_name), os.getenv("CREDENTIALS_ENCRYPTION_KEY")
    if not token or not key:
        raise HTTPException(503, "Dashboard credentials are not configured.")
    try:
        payload = json.loads(Fernet(key.encode()).decrypt(token.encode()).decode())
        username, password = payload["username"], payload["password"]
        if not isinstance(username, str) or not username or not isinstance(password, str) or not password:
            raise ValueError
        return username, password
    except (InvalidToken, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise HTTPException(503, "Dashboard credentials could not be decrypted.") from exc


def enable_secret_from_env() -> str:
    token, key = os.getenv("CISCO_ENABLE_SECRET"), os.getenv("CREDENTIALS_ENCRYPTION_KEY")
    if not token or not key:
        raise HTTPException(503, "Dashboard enable secret is not configured.")
    try:
        payload = json.loads(Fernet(key.encode()).decrypt(token.encode()).decode())
        secret = payload["secret"]
        if not isinstance(secret, str) or not secret or "\n" in secret or "\r" in secret:
            raise ValueError
        return secret
    except (InvalidToken, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise HTTPException(503, "Dashboard enable secret could not be decrypted.") from exc


def load_credential_preferences() -> dict[str, int]:
    try:
        data = json.loads(CREDENTIAL_PREFERENCES.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {name: index for name, index in data.items() if isinstance(name, str) and index in {0, 1}}


def remember_credential_preference(device: Device, index: int) -> None:
    if index not in {0, 1}:
        raise ValueError("Credential index must be primary (0) or secondary (1).")
    with CREDENTIAL_PREFERENCES_LOCK:
        preferences = load_credential_preferences()
        if preferences.get(device.name) == index:
            return
        preferences[device.name] = index
        CREDENTIAL_PREFERENCES.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(prefix=".credential_preferences.", dir=CREDENTIAL_PREFERENCES.parent)
        temporary = Path(temporary_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(preferences, handle, sort_keys=True)
                handle.write("\n")
            os.replace(temporary, CREDENTIAL_PREFERENCES)
            CREDENTIAL_PREFERENCES.chmod(0o600)
        finally:
            if temporary.exists():
                temporary.unlink()


def credential_attempts(device: Device) -> list[tuple[int, str, str]]:
    """Try the last successful credential first, then the other only on auth failure."""
    credentials = [
        credential_from_env(device.primary_credential_env),
        credential_from_env(device.secondary_credential_env),
    ]
    preferred = load_credential_preferences().get(device.name, 0)
    order = (preferred, 1 - preferred)
    return [(index, *credentials[index]) for index in order]


def fingerprint(key: paramiko.PKey) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def host_key_name(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def require_trusted_host(host: str, port: int) -> None:
    if not KNOWN_HOSTS.exists() or host_key_name(host, port) not in paramiko.HostKeys(str(KNOWN_HOSTS)):
        raise HTTPException(409, "SSH host key is not trusted. Add it through the controlled host-key enrollment procedure before using this device.")


def read_until_prompt(channel: paramiko.Channel, timeout: float = 25) -> str:
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(65535)
            if not chunk:
                raise EOFError("Switch closed the SSH shell channel")
            chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8", errors="replace").replace("\r", "")
            if prompt_at_end(text):
                return text
        else:
            time.sleep(0.1)
    raise TimeoutError("Timed out waiting for the Cisco SSH prompt")


def read_until_enable_prompt(channel: paramiko.Channel, timeout: float = 15) -> str:
    """Wait for an enable password prompt or an already-privileged shell prompt."""
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(65535)
            if not chunk:
                raise EOFError("Switch closed the SSH shell channel")
            chunks.append(chunk)
            text = b"".join(chunks).decode("utf-8", errors="replace").replace("\r", "")
            if "Password:" in text or privileged_prompt_at_end(text):
                return text
        else:
            time.sleep(0.1)
    raise TimeoutError("Timed out waiting for the Cisco enable prompt")


def prompt_at_end(text: str) -> bool:
    """Accept only a complete shell prompt in the final nonempty response line."""
    lines = [line for line in text.split("\n") if line]
    return bool(lines and PROMPT_RE.fullmatch(lines[-1]))


def privileged_prompt_at_end(text: str) -> bool:
    lines = [line for line in text.split("\n") if line]
    return bool(lines and PRIVILEGED_PROMPT_RE.fullmatch(lines[-1]))


def enter_enable_mode(channel: paramiko.Channel, enable_secret: str) -> None:
    channel.send(b"enable\n")
    response = read_until_enable_prompt(channel)
    if privileged_prompt_at_end(response):
        return
    channel.send((enable_secret + "\n").encode())
    response = read_until_prompt(channel)
    if not privileged_prompt_at_end(response):
        raise PermissionError("Cisco enable secret was rejected")


def open_shell(device: Device, username: str, password: str, enable_secret: str) -> tuple[paramiko.SSHClient, paramiko.Channel]:
    require_trusted_host(device.host, device.port)
    client = paramiko.SSHClient()
    client.load_host_keys(str(KNOWN_HOSTS))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(hostname=device.host, port=device.port, username=username, password=password, timeout=10, banner_timeout=10, auth_timeout=10, look_for_keys=False, allow_agent=False, transport_factory=CiscoLegacyTransport)
    try:
        channel = client.invoke_shell(width=200, height=1000)
        read_until_prompt(channel)
        enter_enable_mode(channel, enable_secret)
        channel.send(b"terminal length 0\n")
        read_until_prompt(channel)
        return client, channel
    except Exception:
        client.close()
        raise


def open_shell_with_fallback(device: Device) -> tuple[paramiko.SSHClient, paramiko.Channel]:
    """Try the last successful credential first; only auth rejection triggers fallback."""
    enable_secret = enable_secret_from_env()
    for index, username, password in credential_attempts(device):
        try:
            shell = open_shell(device, username, password, enable_secret)
        except paramiko.AuthenticationException:
            continue
        remember_credential_preference(device, index)
        return shell
    raise paramiko.AuthenticationException("Both primary and secondary credentials were rejected")


def command(channel: paramiko.Channel, value: str, timeout: float = 25) -> str:
    channel.send(value + "\n")
    return read_until_prompt(channel, timeout)


def parse_interface_status(output: str) -> list[Port]:
    result: list[Port] = []
    for line in output.splitlines():
        match = re.match(r"^(?P<interface>\S+)\s*(?P<before>.*?)\s+(?P<status>connected|notconnect|disabled|err-disabled|errdisable)\b(?P<after>.*)$", line.strip(), re.I)
        if match and valid_interface_name(match.group("interface")):
            after, status = match.group("after").split(), match.group("status").lower()
            result.append(Port(interface=match.group("interface"), name=match.group("before").strip(), status="err-disabled" if status == "errdisable" else status, category=category_for(status), vlan=after[0] if len(after) > 0 else "", duplex=after[1] if len(after) > 1 else "", speed=after[2] if len(after) > 2 else "", media_type=" ".join(after[3:])))
            continue
        # IOS keeps the columns after Name aligned. Preserve unfamiliar states
        # instead of silently dropping ports such as sfpInact.
        fields = line.split()
        if len(fields) == 6 and valid_interface_name(fields[0]):
            interface, status, vlan, duplex, speed, media = fields
            result.append(Port(interface=interface, status=status, category=category_for(status), vlan=vlan, duplex=duplex, speed=speed, media_type=media))
            continue
        unknown = re.match(r"^(?P<interface>\S+)\s+(?P<name>.*?)\s{2,}(?P<status>\S+)\s+(?P<vlan>\S+)\s+(?P<duplex>\S+)\s+(?P<speed>\S+)\s*(?P<media>.*)$", line.strip())
        if unknown and valid_interface_name(unknown.group("interface")):
            status = unknown.group("status")
            result.append(Port(interface=unknown.group("interface"), name=unknown.group("name").strip(), status=status, category=category_for(status), vlan=unknown.group("vlan"), duplex=unknown.group("duplex"), speed=unknown.group("speed"), media_type=unknown.group("media").strip()))
    return result


def parse_descriptions(output: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in output.splitlines():
        parts = re.split(r"\s{2,}", line.strip(), maxsplit=3)
        if len(parts) >= 4 and valid_interface_name(parts[0]):
            result[canonical_interface(parts[0])] = parts[3].strip()
    return result


def parse_trunk_native_vlans(output: str) -> dict[str, str]:
    """Return native VLANs from the IOS ``show interfaces trunk`` summary."""
    result: dict[str, str] = {}
    pattern = re.compile(
        r"^\s*(?P<interface>\S+)\s+\S+\s+\S+\s+trunking\s+(?P<native_vlan>\S+)\s*$",
        re.I,
    )
    for line in output.splitlines():
        match = pattern.match(line)
        if match and valid_interface_name(match.group("interface")):
            result[canonical_interface(match.group("interface"))] = match.group("native_vlan")
    return result


def parse_mac_address_table(output: str) -> dict[str, list[MacAddress]]:
    result: dict[str, list[MacAddress]] = {}
    pattern = re.compile(r"^\s*(?P<vlan>\S+)\s+(?P<mac>(?:[0-9A-Fa-f]{4}[.:]){2}[0-9A-Fa-f]{4})\s+(?P<kind>\S+)\s+(?P<interfaces>\S+)\s*$")
    for line in output.splitlines():
        match = pattern.match(line)
        if match:
            entry = MacAddress(mac=match.group("mac").lower(), vlan=match.group("vlan"), entry_type=match.group("kind").lower())
            for interface in match.group("interfaces").split(","):
                interface = canonical_interface(interface)
                if interface.lower() not in {"cpu", "router"}:
                    result.setdefault(interface, []).append(entry)
    return result


def parse_link_events(output: str) -> dict[str, list[LinkEvent]]:
    result: dict[str, list[LinkEvent]] = {}
    pattern = re.compile(r"^(?P<time>.*?)%(?P<source>LINK|LINEPROTO)-\d+-UPDOWN:.*?\bInterface\s+(?P<interface>[^,\s]+),\s+changed state to\s+(?P<state>up|down)\b", re.I)
    for line in output.splitlines():
        match = pattern.search(line)
        if match:
            result.setdefault(canonical_interface(match.group("interface")), []).append(LinkEvent(timestamp=match.group("time").strip().rstrip(":"), source=match.group("source").upper(), state=match.group("state").lower()))
    return result


def parse_power_inline(output: str) -> dict[str, PoEStatus]:
    result: dict[str, PoEStatus] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 4 and valid_interface_name(fields[0]):
            try:
                watts = float(fields[3])
            except ValueError:
                watts = 0.0
            result[canonical_interface(fields[0])] = PoEStatus(admin=fields[1].lower(), oper=fields[2].lower(), watts=watts)
    return result


def section_valid(output: str, marker: str) -> bool:
    """Separate a valid empty IOS table from a rejected or truncated command."""
    lowered = output.lower()
    return marker.lower() in lowered and "% invalid input" not in lowered and "% incomplete command" not in lowered and "% ambiguous command" not in lowered


def command_sequence(interface: str, action: str) -> tuple[str, str, str, str]:
    if not valid_interface_name(interface):
        raise HTTPException(400, "Invalid interface name.")
    if action == "bounce_port":
        return "configure terminal", f"interface {interface}", "shutdown", "no shutdown"
    return "configure terminal", f"interface {interface}", "power inline never", "power inline auto"


def operation_db() -> sqlite3.Connection:
    """Open the local append-only maintenance audit database with safe permissions."""
    APP_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(OPERATIONS_DB)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE IF NOT EXISTS operations (operation_id TEXT PRIMARY KEY, actor TEXT NOT NULL, device TEXT NOT NULL, interface TEXT NOT NULL, action TEXT NOT NULL, phase TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, detail TEXT NOT NULL)")
    connection.execute("CREATE TABLE IF NOT EXISTS operation_events (id INTEGER PRIMARY KEY, operation_id TEXT NOT NULL, phase TEXT NOT NULL, created_at TEXT NOT NULL, detail TEXT NOT NULL)")
    OPERATIONS_DB.chmod(0o600)
    return connection


def record_operation(operation_id: str, actor: str, device: str, interface: str, action_name: str, phase: str, detail: str = "") -> None:
    """Persist non-secret maintenance lifecycle transitions before side effects."""
    now = datetime.now(timezone.utc).isoformat()
    connection = operation_db()
    try:
        connection.execute("INSERT INTO operations(operation_id, actor, device, interface, action, phase, created_at, updated_at, detail) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(operation_id) DO UPDATE SET phase=excluded.phase, updated_at=excluded.updated_at, detail=excluded.detail", (operation_id, actor, device, interface, action_name, phase, now, now, detail[:500]))
        connection.execute("INSERT INTO operation_events(operation_id, phase, created_at, detail) VALUES(?, ?, ?, ?)", (operation_id, phase, now, detail[:500]))
        connection.commit()
    finally:
        connection.close()


INTERRUPTED_OPERATION_PHASES = ("disruption_intent_recorded", "restore_pending", "recovery_running", "outcome_unknown")


def reconcile_interrupted_operations() -> int:
    """Flag post-crash operations for manual verification without replaying IOS changes."""
    connection = operation_db()
    now = datetime.now(timezone.utc).isoformat()
    try:
        rows = connection.execute(
            "SELECT operation_id FROM operations WHERE phase IN (?, ?, ?, ?)",
            INTERRUPTED_OPERATION_PHASES,
        ).fetchall()
        for (operation_id,) in rows:
            detail = "Dashboard restarted before restoration was verified. Do not retry automatically; verify the switch interface state and restore it manually if required."
            connection.execute("UPDATE operations SET phase=?, updated_at=?, detail=? WHERE operation_id=?", ("recovery_required", now, detail, operation_id))
            connection.execute("INSERT INTO operation_events(operation_id, phase, created_at, detail) VALUES(?, ?, ?, ?)", (operation_id, "recovery_required", now, detail))
        connection.commit()
        return len(rows)
    finally:
        connection.close()


def recent_operations(limit: int = 25) -> list[dict[str, str]]:
    """Return a bounded, non-secret audit view for authorized maintainers."""
    connection = operation_db()
    try:
        rows = connection.execute(
            "SELECT operation_id, actor, device, interface, action, phase, created_at, updated_at, detail FROM operations ORDER BY updated_at DESC LIMIT ?", (limit,)
        ).fetchall()
        fields = ("operation_id", "actor", "device", "interface", "action", "phase", "created_at", "updated_at", "detail")
        return [dict(zip(fields, row, strict=True)) for row in rows]
    finally:
        connection.close()


def checked_command(channel: paramiko.Channel, value: str) -> str:
    output = command(channel, value)
    if "% Invalid input" in output or "% Incomplete command" in output or "% Ambiguous command" in output:
        raise PermissionError(f"Switch rejected required command: {value}")
    return output


def locked(device: Device) -> threading.Lock:
    with DEVICE_LOCKS_GUARD:
        return DEVICE_LOCKS.setdefault(device.name, threading.Lock())


@app.on_event("startup")
def reconcile_operations_at_startup() -> None:
    """Make interrupted maintenance visible after a process restart."""
    reconcile_interrupted_operations()


@app.get("/")
def root(_: str = Depends(authenticated_role)) -> FileResponse:
    return FileResponse(BUNDLE_DIR / "static" / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/devices")
def devices(_: str = Depends(authenticated_role)) -> dict:
    return {"devices": [{"name": item.name} for item in inventory().devices]}


@app.get("/api/ui")
def ui_config(role: str = Depends(authenticated_role)) -> dict:
    """Return non-sensitive deployment presentation configuration."""
    return {"deployment_label": DEPLOYMENT_LABEL, "can_maintain": role.startswith("maintainer:") and MAINTENANCE_ENABLED}


@app.get("/api/operations")
def operations(_: str = Depends(require_maintainer)) -> dict:
    return {"operations": recent_operations()}


@app.post("/api/connect/{device_name}")
def connect(device_name: str, _: str = Depends(authenticated_role)) -> dict:
    device = device_named(device_name)
    try:
        client, channel = open_shell_with_fallback(device)
        try:
            output = {item: command(channel, item) for item in READ_COMMANDS}
        finally:
            client.close()
    except HTTPException:
        raise
    except (paramiko.AuthenticationException, paramiko.SSHException, OSError, EOFError, TimeoutError, PermissionError) as exc:
        raise HTTPException(502, "SSH collection failed. Verify host-key enrollment, credentials, privilege, and connectivity.") from exc
    sections = {"interfaces": section_valid(output[READ_COMMANDS[0]], "Status"), "descriptions": section_valid(output[READ_COMMANDS[1]], "Protocol"), "trunks": section_valid(output[READ_COMMANDS[2]], "Native vlan"), "mac_addresses": section_valid(output[READ_COMMANDS[3]], "Mac Address Table"), "link_events": "% invalid input" not in output[READ_COMMANDS[4]].lower(), "poe": section_valid(output[READ_COMMANDS[5]], "Power")}
    if not sections["interfaces"]:
        raise HTTPException(502, "Switch returned an invalid interface-status response.")
    ports = parse_interface_status(output[READ_COMMANDS[0]])
    desc = parse_descriptions(output[READ_COMMANDS[1]]) if sections["descriptions"] else {}
    trunks = parse_trunk_native_vlans(output[READ_COMMANDS[2]]) if sections["trunks"] else {}
    macs = parse_mac_address_table(output[READ_COMMANDS[3]]) if sections["mac_addresses"] else {}
    events = parse_link_events(output[READ_COMMANDS[4]]) if sections["link_events"] else {}
    poe = parse_power_inline(output[READ_COMMANDS[5]]) if sections["poe"] else {}
    for port in ports:
        key = canonical_interface(port.interface)
        port.description, port.native_vlan, port.mac_addresses, port.link_events = desc.get(key, ""), trunks.get(key, ""), macs.get(key, []), events.get(key, [])
        power = poe.get(key)
        port.poe = power if power and power.admin not in {"never", "off", "disabled"} and power.watts > 0 else None
    counts = {category: sum(item.category == category for item in ports) for category in ("active", "disconnected", "disabled", "error", "unknown")}
    return {"device": device.name, "host": device.host, "refreshed_at": datetime.now(timezone.utc).isoformat(), "sections": sections, "counts": counts, "ports": [item.model_dump() for item in ports]}


@app.post("/api/actions")
def action(request: ActionRequest, actor: str = Depends(require_maintainer)) -> dict:
    if not request.confirmed:
        raise HTTPException(400, "Confirmation is required.")
    device = device_named(request.device)
    lock = locked(device)
    if not lock.acquire(blocking=False):
        raise HTTPException(409, "Another maintenance action is in progress on this device.")
    operation_id = str(uuid.uuid4())
    client = None
    channel = None
    on = None
    disruption_sent = False
    restored = False
    try:
        before, interface, off, on = command_sequence(request.interface, request.action)
        record_operation(operation_id, actor, device.name, request.interface, request.action, "connecting")
        client, channel = open_shell_with_fallback(device)
        checked_command(channel, before)
        checked_command(channel, interface)
        record_operation(operation_id, actor, device.name, request.interface, request.action, "disruption_intent_recorded")
        checked_command(channel, off)
        disruption_sent = True
        record_operation(operation_id, actor, device.name, request.interface, request.action, "restore_pending")
        time.sleep(30)
        checked_command(channel, on)
        restored = True
        checked_command(channel, "end")
        record_operation(operation_id, actor, device.name, request.interface, request.action, "restored")
    except HTTPException:
        record_operation(operation_id, actor, device.name, request.interface, request.action, "failed_before_disruption" if not disruption_sent else "outcome_unknown", "HTTP validation failed")
        raise
    except (paramiko.AuthenticationException, paramiko.SSHException, OSError, EOFError, TimeoutError, PermissionError) as exc:
        record_operation(operation_id, actor, device.name, request.interface, request.action, "failed_before_disruption" if not disruption_sent else "recovery_required", type(exc).__name__)
        raise HTTPException(502, "Maintenance action failed. Verify host-key enrollment, credentials, privilege, and IOS support.") from exc
    finally:
        if client and channel and on and disruption_sent and not restored:
            try:
                record_operation(operation_id, actor, device.name, request.interface, request.action, "recovery_running")
                checked_command(channel, on)
                record_operation(operation_id, actor, device.name, request.interface, request.action, "recovery_succeeded")
            except (paramiko.SSHException, OSError, EOFError, TimeoutError, PermissionError):
                record_operation(operation_id, actor, device.name, request.interface, request.action, "recovery_failed", "Manual recovery required: verify switch interface state.")
        if client:
            client.close()
        lock.release()
    kind = "Port bounce" if request.action == "bounce_port" else "PoE bounce"
    return {"operation_id": operation_id, "device": device.name, "interface": request.interface, "action": request.action, "completed_at": datetime.now(timezone.utc).isoformat(), "message": f"{kind} completed for {request.interface} on {device.name}."}


def main() -> None:
    """Entrypoint for the packaged native executable."""
    host = os.getenv("CISCO_DASHBOARD_HOST", "127.0.0.1")
    port = int(os.getenv("CISCO_DASHBOARD_PORT", "8787"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()