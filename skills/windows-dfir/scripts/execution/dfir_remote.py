#!/usr/bin/env python3
"""dfir_remote.py — Hermes-side SSH transport for dfir_exec.py (dfir-pc).

Canonical runner lives on Hermes; this wrapper deploys it to the Windows
workstation and invokes it over OpenSSH. Arguments are serialized as base64
JSON so no user-supplied value is interpolated into a remote shell string.

No credential contents are read, printed, copied or embedded; only the key
path is passed to ssh.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL_ROOT = HERE.parents[1]
LOCAL_FILES = [HERE / "dfir_exec.py", HERE / "adapters.py", HERE / "tool_catalog.json", HERE / "manual_only_tools.json",
               HERE / "manual_tools.py", HERE / "manual_tools_manifest.json", HERE / "manual_tools_rollback.json",
               HERE / "memprocfs_export.py",
               HERE.parent / "case-management" / "dfir_case.py"]
REMOTE_BASE = os.environ.get("DFIR_REMOTE_BASE", "C:/Users/<USER>/p4f/scripts")
REMOTE_EXEC_DIR = REMOTE_BASE + "/execution"
REMOTE_CASE_DIR = REMOTE_BASE + "/case-management"


def emit(obj, code=0):
    print(json.dumps(obj, ensure_ascii=False, indent=2))
    sys.exit(code)


def fail(code, message, exit_code=8, extra=None):
    d = {"code": code, "message": message}
    if extra:
        d.update(extra)
    emit({"ok": False, "error": d}, exit_code)


def validate_host(host):
    if not host or host.startswith("-") or not re.match(r"^[A-Za-z0-9._:-]+$", host):
        fail("INVALID_HOST", f"Invalid SSH host: {host!r}", 2)


def validate_user(user):
    if not user or not re.match(r"^[A-Za-z0-9._-]+$", user):
        fail("INVALID_USER", f"Invalid SSH user: {user!r}", 2)


def ssh_base(args):
    validate_host(args.host); validate_user(args.user)
    if not (1 <= args.port <= 65535):
        fail("INVALID_PORT", "SSH port out of range", 2)
    if not args.key:
        fail("SSH_KEY_MISSING", "SSH key path is required", 8)
    if not Path(args.key).is_file():
        fail("SSH_KEY_MISSING", "SSH private key file does not exist", 8, {"key_path": args.key})
    return ["ssh", "-i", args.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", f"ConnectTimeout={args.connect_timeout}", "-o", "ServerAliveInterval=15",
            "-p", str(args.port), f"{args.user}@{args.host}"]


def classify_ssh_failure(stderr, timed_out=False):
    s = (stderr or "").lower()
    if timed_out:
        return "SSH_TIMEOUT", "SSH command timed out before the workstation responded"
    if "permission denied" in s or "publickey" in s:
        return "SSH_AUTH_FAILED", "SSH public-key authentication failed"
    if "host key verification failed" in s or "remote host identification has changed" in s:
        return "SSH_HOST_KEY_FAILED", "SSH host key verification failed"
    if "could not resolve hostname" in s:
        return "SSH_HOST_UNRESOLVED", "SSH hostname could not be resolved"
    if any(x in s for x in ["connection timed out", "operation timed out", "no route to host",
                            "connection refused", "network is unreachable", "connection reset"]):
        return "WORKSTATION_UNAVAILABLE", "Workstation is unavailable over SSH"
    return "SSH_ERROR", "SSH transport failed"


def deploy(args):
    base = ssh_base(args)
    # Create fixed remote directories (constant strings only).
    mk = (f'cmd /c if not exist "{REMOTE_EXEC_DIR.replace("/", chr(92))}" mkdir "{REMOTE_EXEC_DIR.replace("/", chr(92))}" '
          f'& if not exist "{REMOTE_CASE_DIR.replace("/", chr(92))}" mkdir "{REMOTE_CASE_DIR.replace("/", chr(92))}"')
    try:
        p = subprocess.run(base + [mk], capture_output=True, text=True, timeout=args.connect_timeout + 20)
    except subprocess.TimeoutExpired:
        fail("SSH_TIMEOUT", "Timed out creating remote deployment directory", 8)
    if p.returncode != 0 and "already exists" not in (p.stderr or "").lower():
        # mkdir may return nonzero if already present; verify with a subsequent scp instead of guessing.
        pass
    uploaded = []
    for local in LOCAL_FILES:
        if not local.is_file():
            fail("LOCAL_FILE_MISSING", f"Local file missing for deployment: {local}", 2)
        dest_dir = REMOTE_CASE_DIR if local.parent.name == "case-management" else REMOTE_EXEC_DIR
        dest = dest_dir + "/" + local.name
        cmd = ["scp", "-i", args.key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", f"ConnectTimeout={args.connect_timeout}", "-P", str(args.port),
               str(local), f"{args.user}@{args.host}:{dest}"]
        try:
            q = subprocess.run(cmd, capture_output=True, text=True, timeout=max(60, args.connect_timeout + 30))
        except subprocess.TimeoutExpired:
            fail("SSH_TIMEOUT", f"Timed out uploading {local.name}", 8)
        if q.returncode != 0:
            code, msg = classify_ssh_failure(q.stderr) if q.returncode == 255 else ("SCP_FAILED", "SCP upload failed")
            fail(code, msg, 8, {"file": local.name, "stderr": q.stderr[-500:]})
        uploaded.append({"local": str(local), "remote": dest, "sha256": hashlib.sha256(local.read_bytes()).hexdigest()})
    return uploaded


def main():
    ap = argparse.ArgumentParser(description="SSH transport wrapper for windows-dfir dfir_exec.py (dfir-pc)")
    ap.add_argument("--host", default=os.environ.get("DFIR_HOST", ""), help="DFIR PC host/IP (or set DFIR_HOST)")
    ap.add_argument("--user", default=os.environ.get("DFIR_USER", ""), help="DFIR PC SSH user (or set DFIR_USER)")
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--key", default="/root/.ssh/hermes_dfir")
    ap.add_argument("--connect-timeout", type=int, default=15)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--python", default=r"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe")
    ap.add_argument("--remote-script", default=REMOTE_EXEC_DIR + "/dfir_exec.py")
    ap.add_argument("--remote-root", default=r"D:\DFIR-Cases")
    ap.add_argument("--actor", default="hermes")
    ap.add_argument("--deploy", action="store_true", help="copy canonical scripts to the workstation before invoking")
    ap.add_argument("--deploy-only", action="store_true")
    ap.add_argument("remote_args", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    base = ssh_base(a)
    if a.deploy or a.deploy_only:
        uploaded = deploy(a)
        if a.deploy_only:
            emit({"ok": True, "deployed": uploaded})
    if not a.remote_args:
        fail("NO_COMMAND", "No dfir_exec.py command supplied after --deploy", 2)
    # Allow an optional leading -- separator.
    argv = a.remote_args[1:] if a.remote_args and a.remote_args[0] == "--" else a.remote_args
    # Add remote runner defaults so the serialized argv is self-contained.
    full = ["--root", a.remote_root, "--actor", a.actor,
            "--case-script", REMOTE_CASE_DIR + "/dfir_case.py"] + argv
    token = base64.b64encode(json.dumps(full, ensure_ascii=False).encode("utf-8")).decode("ascii")
    remote_cmd = subprocess.list2cmdline([a.python, a.remote_script, "_dispatch", "--b64", token])
    try:
        p = subprocess.run(base + [remote_cmd], capture_output=True, text=True, timeout=a.timeout)
    except subprocess.TimeoutExpired:
        fail("SSH_TIMEOUT", "SSH command timed out", 8)
    if p.returncode == 255:
        code, msg = classify_ssh_failure(p.stderr)
        fail(code, msg, 8, {"ssh_exit": 255, "stderr": (p.stderr or "")[-800:]})
    if p.returncode != 0 and not (p.stdout or "").strip():
        fail("REMOTE_EXEC_FAILED", "Remote execution failed without structured output", 8,
             {"ssh_exit": p.returncode, "stderr": (p.stderr or "")[-800:]})
    out = p.stdout.strip()
    try:
        obj = json.loads(out)
    except Exception:
        # Preserve remote raw output but make the transport failure explicit.
        emit({"ok": False, "error": {"code": "REMOTE_OUTPUT_INVALID", "message": "Remote output was not valid JSON",
                                     "ssh_exit": p.returncode, "stdout": out[-2000:], "stderr": (p.stderr or "")[-800:]}},
             8 if p.returncode else 1)
    print(json.dumps(obj, ensure_ascii=False, indent=2))
    sys.exit(p.returncode)


if __name__ == "__main__":
    main()
