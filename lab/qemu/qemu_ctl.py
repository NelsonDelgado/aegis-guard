#!/usr/bin/env python3
"""Deterministic serial + QEMU monitor controller for Phase 7 automated lab runs."""

from __future__ import annotations

import argparse
import re
import select
import socket
import sys
import time
import uuid


def connect_unix(path: str, timeout: float = 15.0) -> socket.socket:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(path)
            s.setblocking(False)
            return s
        except OSError as exc:
            last_err = exc
            time.sleep(0.1)
    raise RuntimeError(f"Failed to connect to Unix socket {path}: {last_err}")


def read_until(sock: socket.socket, needle: bytes, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        rlist, _, _ = select.select([sock], [], [], min(0.25, rem))
        if rlist:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                if needle in buf:
                    return bytes(buf)
            except BlockingIOError:
                pass
    raise TimeoutError(
        f"Timed out waiting for {needle!r} after {timeout}s. Captured tail:\n"
        + bytes(buf[-1200:]).decode("utf-8", errors="replace")
    )


def wait_boot(serial_sock: str, timeout: float) -> None:
    s = connect_unix(serial_sock, timeout=15.0)
    try:
        data = read_until(s, b"AEGIS_PROMPT#", timeout=timeout)
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            if "AEGIS_QEMU_BOOT_OK" in line:
                print(line.strip())
                break
    finally:
        s.close()


def exec_guest_cmd(serial_sock: str, cmd: str, timeout: float) -> int:
    s = connect_unix(serial_sock, timeout=10.0)
    try:
        # Drain any stale bytes
        while True:
            rlist, _, _ = select.select([s], [], [], 0.05)
            if not rlist:
                break
            if not s.recv(4096):
                break

        marker = f"AEGIS_DONE_{uuid.uuid4().hex[:8]}"
        payload = f"{cmd}\nprintf '\\n{marker}:%d\\n' $?\n".encode("utf-8")
        s.sendall(payload)

        raw = read_until(s, (marker + ":").encode("utf-8"), timeout=timeout)
        # Read rest of the marker line
        time.sleep(0.05)
        try:
            extra = s.recv(4096)
            if extra:
                raw += extra
        except BlockingIOError:
            pass

        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        m = re.search(rf"{re.escape(marker)}:(\d+)", text)
        rc = int(m.group(1)) if m else 1
        body = text[: m.start()] if m else text
        lines = body.splitlines()
        # Strip echoed command lines and prompt prefixes
        cleaned: list[str] = []
        skip_echo = True
        for line in lines:
            stripped = re.sub(r"^(?:AEGIS_PROMPT#\s*)+", "", line)
            if skip_echo and (
                stripped.strip() == cmd.strip()
                or marker in stripped
                or stripped.strip() == ""
            ):
                continue
            skip_echo = False
            if marker in stripped:
                continue
            cleaned.append(stripped)
        while cleaned and cleaned[-1].strip() == "":
            cleaned.pop()
        if cleaned:
            print("\n".join(cleaned))
        return rc
    finally:
        s.close()


def send_monitor_cmd(mon_sock: str, cmd: str, timeout: float) -> None:
    s = connect_unix(mon_sock, timeout=10.0)
    try:
        # Wait briefly for initial (qemu) prompt
        try:
            read_until(s, b"(qemu)", timeout=3.0)
        except TimeoutError:
            pass
        s.sendall((cmd.strip() + "\n").encode("utf-8"))
        if cmd.strip() == "quit":
            time.sleep(0.2)
            return
        raw = read_until(s, b"(qemu)", timeout=timeout)
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        # Strip ANSI escape sequences emitted by QEMU HMP readline
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)
        for line in text.splitlines():
            clean = line.strip()
            if not clean or clean == "(qemu)" or clean == cmd.strip() or clean.startswith("xp ") or "xp /" in clean:
                continue
            print(clean)
    finally:
        s.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="AegisGuard QEMU serial/monitor controller")
    sub = parser.add_subparsers(dest="action", required=True)

    p_wait = sub.add_parser("wait-boot")
    p_wait.add_argument("--serial", required=True)
    p_wait.add_argument("--timeout", type=float, default=90.0)

    p_exec = sub.add_parser("exec")
    p_exec.add_argument("--serial", required=True)
    p_exec.add_argument("--cmd", required=True)
    p_exec.add_argument("--timeout", type=float, default=45.0)

    p_mon = sub.add_parser("monitor")
    p_mon.add_argument("--mon", required=True)
    p_mon.add_argument("--cmd", required=True)
    p_mon.add_argument("--timeout", type=float, default=15.0)

    args = parser.parse_args()
    if args.action == "wait-boot":
        wait_boot(args.serial, args.timeout)
        return 0
    if args.action == "exec":
        return exec_guest_cmd(args.serial, args.cmd, args.timeout)
    if args.action == "monitor":
        send_monitor_cmd(args.mon, args.cmd, args.timeout)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
