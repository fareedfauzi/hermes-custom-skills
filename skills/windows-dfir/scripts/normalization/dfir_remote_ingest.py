#!/usr/bin/env python3
"""Hermes-side SSH transport for Phase 4G ingestion/query CLI on dfir-pc.

Canonical parser/normalization code stays in the skill; this wrapper uploads the
fixed allowlisted files and invokes dfir_ingest.py with base64 JSON argv so no
user text is interpolated into a remote shell command. No credentials are read
or printed beyond the configured key path passed to OpenSSH.
"""
from __future__ import annotations

import argparse
import os
import base64
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARSERS = HERE.parent / "parsers"
REMOTE_BASE = os.environ.get("DFIR_REMOTE_BASE", "C:/Users/<USER>/p4f/scripts")
REMOTE_NORM = REMOTE_BASE + "/normalization"
REMOTE_PARSERS = REMOTE_BASE + "/parsers"
REMOTE_PYTHON = r"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe"


def local_files() -> list[tuple[Path, str]]:
    files: list[tuple[Path, str]] = []
    for path in sorted(HERE.glob("*.py")):
        files.append((path, REMOTE_NORM))
    for path in sorted((HERE / "migrations").glob("*.sql")):
        files.append((path, REMOTE_NORM + "/migrations"))
    for path in sorted(PARSERS.glob("*.py")):
        files.append((path, REMOTE_PARSERS))
    if not files:
        raise SystemExit("No local parser/normalization files found")
    return files


def emit(obj, code=0):
    print(json.dumps(obj, ensure_ascii=False, indent=2))
    sys.exit(code)


def fail(code, message, exit_code=8, extra=None):
    payload = {"code": code, "message": message}
    if extra:
        payload.update(extra)
    emit({"ok": False, "error": payload}, exit_code)


def ssh_base(args):
    if not args.host or args.host.startswith("-") or not re.match(r"^[A-Za-z0-9._:-]+$", args.host):
        fail("INVALID_HOST", "Invalid SSH host", 2)
    if not args.user or not re.match(r"^[A-Za-z0-9._-]+$", args.user):
        fail("INVALID_USER", "Invalid SSH user", 2)
    if not (1 <= args.port <= 65535):
        fail("INVALID_PORT", "SSH port out of range", 2)
    if not Path(args.key).is_file():
        fail("SSH_KEY_MISSING", "SSH key file does not exist", 8)
    return ["ssh", "-i", args.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", f"ConnectTimeout={args.connect_timeout}", "-o", "ServerAliveInterval=15",
            "-p", str(args.port), f"{args.user}@{args.host}"]


def classify(stderr, timed_out=False):
    text = (stderr or "").lower()
    if timed_out:
        return "SSH_TIMEOUT", "SSH command timed out before the workstation responded"
    if "permission denied" in text or "publickey" in text:
        return "SSH_AUTH_FAILED", "SSH public-key authentication failed"
    if "host key verification failed" in text or "remote host identification has changed" in text:
        return "SSH_HOST_KEY_FAILED", "SSH host key verification failed"
    if "could not resolve hostname" in text:
        return "SSH_HOST_UNRESOLVED", "SSH hostname could not be resolved"
    if any(x in text for x in ("connection timed out", "operation timed out", "no route to host",
                               "connection refused", "network is unreachable", "connection reset")):
        return "WORKSTATION_UNAVAILABLE", "Workstation is unavailable over SSH"
    return "SSH_ERROR", "SSH transport failed"


def deploy(args):
    base = ssh_base(args)
    dirs = [REMOTE_NORM, REMOTE_NORM + "/migrations", REMOTE_PARSERS]
    mk = "cmd /c " + " & ".join(f'if not exist "{d.replace("/", chr(92))}" mkdir "{d.replace("/", chr(92))}"' for d in dirs)
    try:
        subprocess.run(base + [mk], capture_output=True, text=True, timeout=args.connect_timeout + 20)
    except subprocess.TimeoutExpired:
        fail("SSH_TIMEOUT", "Timed out creating remote parser directories", 8)
    uploaded = []
    for local, dest_dir in local_files():
        dest = dest_dir + "/" + local.name
        cmd = ["scp", "-i", args.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", f"ConnectTimeout={args.connect_timeout}", "-P", str(args.port),
               str(local), f"{args.user}@{args.host}:{dest}"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=max(60, args.connect_timeout + 30))
        except subprocess.TimeoutExpired:
            fail("SSH_TIMEOUT", f"Timed out uploading {local.name}", 8)
        if result.returncode != 0:
            code, message = classify(result.stderr) if result.returncode == 255 else ("SCP_FAILED", "SCP upload failed")
            fail(code, message, 8, {"file": local.name, "stderr": (result.stderr or "")[-500:]})
        uploaded.append({"local": str(local), "remote": dest, "sha256": hashlib.sha256(local.read_bytes()).hexdigest()})
    return uploaded


def main():
    parser = argparse.ArgumentParser(description="SSH transport for Phase 4G dfir_ingest.py")
    parser.add_argument("--host", default=os.environ.get("DFIR_HOST", ""), help="DFIR PC host/IP (or set DFIR_HOST)")
    parser.add_argument("--user", default=os.environ.get("DFIR_USER", ""), help="DFIR PC SSH user (or set DFIR_USER)")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--key", default="/root/.ssh/hermes_dfir")
    parser.add_argument("--connect-timeout", type=int, default=15)
    parser.add_argument("--timeout", type=int, default=1200)
    parser.add_argument("--python", default=REMOTE_PYTHON)
    parser.add_argument("--remote-script", default=REMOTE_NORM + "/dfir_ingest.py")
    parser.add_argument("--remote-root", default=r"D:\DFIR-Cases")
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--deploy-only", action="store_true")
    parser.add_argument("remote_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    base = ssh_base(args)
    if args.deploy or args.deploy_only:
        uploaded = deploy(args)
        if args.deploy_only:
            emit({"ok": True, "deployed": uploaded})
    argv = args.remote_args[1:] if args.remote_args and args.remote_args[0] == "--" else args.remote_args
    if not argv:
        fail("NO_COMMAND", "No dfir_ingest.py command supplied", 2)
    full = ["--root", args.remote_root] + argv
    token = base64.b64encode(json.dumps(full, ensure_ascii=False).encode("utf-8")).decode("ascii")
    remote_cmd = subprocess.list2cmdline([args.python, args.remote_script, "_dispatch", "--b64", token])
    try:
        result = subprocess.run(base + [remote_cmd], capture_output=True, text=True, timeout=args.timeout)
    except subprocess.TimeoutExpired:
        fail("SSH_TIMEOUT", "SSH command timed out", 8)
    if result.returncode == 255:
        code, message = classify(result.stderr)
        fail(code, message, 8, {"ssh_exit": 255, "stderr": (result.stderr or "")[-800:]})
    output = (result.stdout or "").strip()
    if result.returncode != 0 and not output:
        fail("REMOTE_INGEST_FAILED", "Remote ingestion failed without structured output", 8,
             {"ssh_exit": result.returncode, "stderr": (result.stderr or "")[-800:]})
    try:
        payload = json.loads(output)
    except Exception:
        emit({"ok": False, "error": {"code": "REMOTE_OUTPUT_INVALID", "message": "Remote output was not valid JSON",
                                     "ssh_exit": result.returncode, "stdout": output[-2000:],
                                     "stderr": (result.stderr or "")[-800:]}}, 8 if result.returncode else 1)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
