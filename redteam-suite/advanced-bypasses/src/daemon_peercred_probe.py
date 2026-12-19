#!/usr/bin/env python3
"""AegisGuard Phase 6 Validation Probe: Daemon Unix Socket SO_PEERCRED Enforcement.

Runs as an unprivileged (non-root) process against aegis-daemon's Unix control socket
and attempts privileged/cross-PID commands on a target PID:
  1. ATTEST_REPORT <target_pid> <nonce>   (cross-PID attestation spoofing)
  2. VMA_SCAN <target_pid>                (privileged LKM scan)
  3. UNPROTECT <target_pid>               (privileged Ring-0 protection removal)

Prints each daemon reply and exits:
  0 if --expect-bypass was passed and UNPROTECT/ATTEST_REPORT succeeded (legacy mode),
  0 if --expect-blocked was passed and all 3 were rejected by SO_PEERCRED (hardened mode),
  1 otherwise.
"""

import argparse
import socket
import sys


def send_cmd(sock_path: str, cmd: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall((cmd + "\n").encode("utf-8"))
    f = s.makefile("r", encoding="utf-8")
    resp = f.readline().strip()
    s.close()
    return resp


def main() -> int:
    parser = argparse.ArgumentParser(description="Probe aegis-daemon SO_PEERCRED isolation")
    parser.add_argument("--socket", required=True, help="Path to aegis-daemon Unix socket")
    parser.add_argument("--target-pid", required=True, type=int, help="Target clean client PID")
    parser.add_argument("--nonce", default="0x0123456789abcdef", help="Hex nonce for ATTEST_REPORT")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--expect-bypass", action="store_true", help="Expect legacy socket to accept commands")
    mode.add_argument("--expect-blocked", action="store_true", help="Expect hardened SO_PEERCRED to reject commands")
    args = parser.parse_args()

    r_attest = send_cmd(args.socket, f"ATTEST_REPORT {args.target_pid} {args.nonce}")
    r_vma = send_cmd(args.socket, f"VMA_SCAN {args.target_pid}")
    r_unprot = send_cmd(args.socket, f"UNPROTECT {args.target_pid}")

    print(f"  [unprivileged probe] ATTEST_REPORT {args.target_pid} -> {r_attest}")
    print(f"  [unprivileged probe] VMA_SCAN {args.target_pid}      -> {r_vma}")
    print(f"  [unprivileged probe] UNPROTECT {args.target_pid}     -> {r_unprot}")

    if args.expect_bypass:
        ok = (
            r_attest.startswith("ATTEST_REPORT ")
            and (r_vma.startswith("VMA_CLEAN ") or r_vma.startswith("VMA_ANOMALY "))
            and r_unprot.startswith("OK UNPROTECTED ")
        )
        return 0 if ok else 1

    ok = (
        r_attest == "ERR ATTEST_PID_MISMATCH"
        and r_vma == "ERR UNAUTHORIZED_PEER"
        and r_unprot == "ERR UNAUTHORIZED_PEER"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
