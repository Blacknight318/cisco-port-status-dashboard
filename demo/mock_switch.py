#!/usr/bin/env python3
"""Minimal synthetic Cisco IOS SSH server for dashboard demonstrations only."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import socket
import threading

import paramiko
from paramiko.common import AUTH_FAILED, AUTH_SUCCESSFUL, OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED, OPEN_SUCCEEDED

DEMO_USERNAME = "demo"
DEMO_PASSWORD = "demo-password"
DEMO_ENABLE_SECRET = "demo-enable"
PROMPT = "DemoSwitch"


class DemoState:
    """In-memory simulated interface state; no command reaches a real device."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.disabled: set[str] = set()
        self.poe_disabled: set[str] = set()

    def status(self) -> str:
        with self._lock:
            port_three = "disabled" if "Gi1/0/3" in self.disabled else "connected"
            return "\n".join((
                "Port      Name               Status       Vlan       Duplex  Speed Type",
                "Gi1/0/1  Uplink to router   connected    trunk      a-full  a-1000 10/100/1000BaseTX",
                "Gi1/0/2  Finance workstation notconnect   20         auto    auto   10/100/1000BaseTX",
                f"Gi1/0/3  Lobby camera        {port_three:<12} 30         a-full  a-100  10/100/1000BaseTX",
                "Gi1/0/4  Spare desk          disabled     40         auto    auto   10/100/1000BaseTX",
                "Gi1/0/5  Access point       err-disabled 50         auto    auto   10/100/1000BaseTX",
            ))

    def descriptions(self) -> str:
        return "\n".join((
            "Interface                      Status         Protocol Description",
            "Gi1/0/1                        up             up       Uplink to distribution router",
            "Gi1/0/2                        down           down     Finance workstation",
            "Gi1/0/3                        up             up       Lobby camera",
            "Gi1/0/4                        administratively down down Spare desk",
            "Gi1/0/5                        down           down     Access point needs review",
        ))

    @staticmethod
    def trunks() -> str:
        return "\n".join((
            "Port        Mode             Encapsulation  Status        Native vlan",
            "Gi1/0/1    on               802.1q         trunking      10",
            "",
            "Port        Vlans allowed on trunk",
            "Gi1/0/1    10,20,30,40,50",
        ))

    @staticmethod
    def mac_table() -> str:
        return "\n".join((
            "          Mac Address Table",
            "Vlan    Mac Address       Type        Ports",
            "----    -----------       --------    -----",
            "  20    00aa.11bb.2202    DYNAMIC     Gi1/0/2",
            "  30    00aa.11bb.3303    DYNAMIC     Gi1/0/3",
            "  50    00aa.11bb.5505    DYNAMIC     Gi1/0/5",
        ))

    @staticmethod
    def link_events() -> str:
        return "\n".join((
            "Dec 08 10:00:01: %LINK-3-UPDOWN: Interface Gi1/0/3, changed state to up",
            "Dec 08 09:42:17: %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi1/0/2, changed state to down",
            "Dec 08 09:40:01: %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to up",
        ))

    def power_inline(self) -> str:
        with self._lock:
            camera_watts = "0.0" if "Gi1/0/3" in self.poe_disabled else "7.0"
            camera_oper = "off" if "Gi1/0/3" in self.poe_disabled else "on"
            return "\n".join((
                "Interface Admin  Oper       Power   Device              Class Max",
                "Gi1/0/1  auto   off        0.0     n/a                 n/a   30.0",
                "Gi1/0/2  auto   off        0.0     n/a                 n/a   30.0",
                f"Gi1/0/3  auto   {camera_oper:<10} {camera_watts:<5}  IP Camera           3     15.4",
                "Gi1/0/4  auto   off        0.0     n/a                 n/a   30.0",
                "Gi1/0/5  auto   on         12.4    Wireless AP         4     30.0",
            ))

    def set_port(self, interface: str, enabled: bool) -> None:
        with self._lock:
            (self.disabled.discard if enabled else self.disabled.add)(interface)

    def set_poe(self, interface: str, enabled: bool) -> None:
        with self._lock:
            (self.poe_disabled.discard if enabled else self.poe_disabled.add)(interface)


class DemoServer(paramiko.ServerInterface):
    def __init__(self) -> None:
        self.shell_ready = threading.Event()

    def check_auth_password(self, username: str, password: str) -> int:
        if username == DEMO_USERNAME and password == DEMO_PASSWORD:
            return AUTH_SUCCESSFUL
        return AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return OPEN_SUCCEEDED if kind == "session" else OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
        return True

    def check_channel_shell_request(self, channel) -> bool:
        self.shell_ready.set()
        return True


def load_or_create_host_key(path: Path) -> paramiko.RSAKey:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    path.chmod(0o600)
    return key


def _prompt(privileged: bool, config: bool = False, interface: bool = False) -> str:
    if interface:
        return f"{PROMPT}(config-if)# "
    if config:
        return f"{PROMPT}(config)# "
    return f"{PROMPT}# " if privileged else f"{PROMPT}> "


def send(channel: paramiko.Channel, text: str) -> None:
    channel.send(text.encode())


def serve_channel(channel: paramiko.Channel, state: DemoState) -> None:
    privileged = config = False
    current_interface = ""
    waiting_enable = False
    send(channel, "\r\n" + _prompt(False))
    buffer = ""
    while True:
        data = channel.recv(4096)
        if not data:
            return
        buffer += data.decode("utf-8", errors="replace")
        while "\n" in buffer or "\r" in buffer:
            split_at = min(index for index in (buffer.find("\n"), buffer.find("\r")) if index >= 0)
            command, buffer = buffer[:split_at].strip(), buffer[split_at + 1 :]
            if not command:
                continue
            if waiting_enable:
                waiting_enable = False
                if command == DEMO_ENABLE_SECRET:
                    privileged = True
                    send(channel, "\r\n" + _prompt(True))
                else:
                    send(channel, "\r\n% Access denied\r\n" + _prompt(False))
                continue
            if command == "enable":
                send(channel, "\r\nPassword: ")
                waiting_enable = True
                continue
            if command in {"exit", "logout", "quit"}:
                channel.close()
                return
            output = ""
            if command == "terminal length 0":
                pass
            elif command == "show interfaces status":
                output = state.status()
            elif command == "show interfaces description":
                output = state.descriptions()
            elif command == "show interfaces trunk":
                output = state.trunks()
            elif command == "show mac address-table":
                output = state.mac_table()
            elif command == "show logging | include %LINK-|%LINEPROTO-":
                output = state.link_events()
            elif command == "show power inline":
                output = state.power_inline()
            elif command == "configure terminal" and privileged:
                config = True
            elif command.startswith("interface ") and config:
                current_interface = command.split(maxsplit=1)[1]
            elif command == "shutdown" and current_interface:
                state.set_port(current_interface, enabled=False)
            elif command == "no shutdown" and current_interface:
                state.set_port(current_interface, enabled=True)
            elif command == "power inline never" and current_interface:
                state.set_poe(current_interface, enabled=False)
            elif command == "power inline auto" and current_interface:
                state.set_poe(current_interface, enabled=True)
            elif command == "end":
                config = False
                current_interface = ""
            else:
                output = "% Invalid input detected at '^' marker."
            if output:
                send(channel, "\r\n" + output + "\r\n")
            send(channel, _prompt(privileged, config, bool(current_interface)))


class MockSwitch:
    def __init__(self, host: str, port: int, host_key: paramiko.RSAKey) -> None:
        self.host, self.port, self.host_key = host, port, host_key
        self.state = DemoState()
        self._socket: socket.socket | None = None
        self._stopped = threading.Event()

    def start(self) -> int:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind((self.host, self.port))
        self._socket.listen(20)
        self.port = self._socket.getsockname()[1]
        return self.port

    def serve_forever(self) -> None:
        if self._socket is None:
            self.start()
        assert self._socket is not None
        while not self._stopped.is_set():
            try:
                client, _ = self._socket.accept()
            except OSError:
                break
            threading.Thread(target=self._serve_client, args=(client,), daemon=True).start()

    def _serve_client(self, client: socket.socket) -> None:
        transport = paramiko.Transport(client)
        transport.add_server_key(self.host_key)
        server = DemoServer()
        try:
            transport.start_server(server=server)
            channel = transport.accept(10)
            if channel is not None and server.shell_ready.wait(10):
                serve_channel(channel, self.state)
        finally:
            transport.close()

    def stop(self) -> None:
        self._stopped.set()
        if self._socket:
            self._socket.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Synthetic Cisco IOS SSH demo switch")
    parser.add_argument("--host", default=os.getenv("DEMO_SWITCH_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("DEMO_SWITCH_PORT", "2222")))
    parser.add_argument("--host-key", type=Path, default=Path(os.getenv("DEMO_SWITCH_HOST_KEY", "/switch-state/ssh_host_rsa_key")))
    args = parser.parse_args()
    switch = MockSwitch(args.host, args.port, load_or_create_host_key(args.host_key))
    switch.start()
    print(f"Synthetic demo switch listening on {args.host}:{switch.port}", flush=True)
    switch.serve_forever()


if __name__ == "__main__":
    main()
