#!/usr/bin/env python3
"""Phase 4F synthetic validation for dfir_exec.py. Run on Windows only.

Uses synthetic files under D:\\DFIR-Cases\\_validation; never touches real
evidence. Exercises safe processing, adapters, safety guards, timeout,
cancellation, recovery, retry, parallel slots, case isolation and provenance.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
import zipfile
from pathlib import Path

RESULTS = []
JOBS = []


def check(name, cond, detail="", group=""):
    RESULTS.append({"check": name, "group": group, "passed": bool(cond), "detail": str(detail)[:1200]})
    print(("PASS | " if cond else "FAIL | ") + name + ((" | " + str(detail)[:300]) if detail and not cond else ""))
    return bool(cond)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(65536), b""):
            h.update(c)
    return h.hexdigest()


def make_pcap(path, query="example.test"):
    def checksum(data):
        if len(data) % 2:
            data += b"\0"
        s = 0
        for i in range(0, len(data), 2):
            s += (data[i] << 8) + data[i + 1]
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s) & 0xFFFF

    qname = b"".join(bytes([len(p)]) + p.encode() for p in query.split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0) + dns
    src = bytes([192, 0, 2, 10]); dst = bytes([192, 0, 2, 53])
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x1234, 0x4000, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    eth = bytes([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]) + struct.pack("!H", 0x0800)
    pkt = eth + ip + udp
    pcap = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap += struct.pack("<IIII", 1790000000, 123456, len(pkt), len(pkt)) + pkt
    Path(path).write_bytes(pcap)


def make_pdf(path):
    content = b"BT /F1 12 Tf (SYNTHETIC PHASE4F PDF) Tj ET\n"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, ob in enumerate(objs, 1):
        offsets.append(len(data))
        data += f"{i} 0 obj\n".encode() + ob + b"\nendobj\n"
    xref = len(data)
    data += f"xref\n0 {len(objs)+1}\n".encode() + b"0000000000 65535 f \n"
    for off in offsets[1:]:
        data += f"{off:010d} 00000 n \n".encode()
    data += f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    Path(path).write_bytes(bytes(data))


def invoke(runner, root, case_script, args, env_extra=None, timeout=180):
    cmd = [sys.executable, str(runner), "--root", str(root), "--actor", "p4f-selftest", "--case-script", str(case_script)] + [str(x) for x in args]
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return 124, {"ok": False, "error": {"code": "SELFTEST_TIMEOUT", "message": "runner call timed out"}}, ""
    obj = None
    try:
        obj = json.loads(p.stdout)
    except Exception:
        obj = {"ok": False, "error": {"code": "BAD_JSON", "message": p.stdout[:1000]}, "stderr": p.stderr[:1000]}
    return p.returncode, obj, p.stderr


def case_cli(case_script, root, args):
    p = subprocess.run([sys.executable, str(case_script), "--root", str(root), "--actor", "p4f-selftest"] + [str(x) for x in args],
                       capture_output=True, text=True, timeout=90)
    try:
        return p.returncode, json.loads(p.stdout)
    except Exception:
        return p.returncode, {"raw": p.stdout[:1000], "err": p.stderr[:1000]}


def wait_started(runner, root, case_script, rid, timeout=15):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        rc, o, _ = invoke(runner, root, case_script, ["status", "--case-id", "20261215-phase4f", "--run-id", rid])
        j = o.get("job", {}) if isinstance(o, dict) else {}
        last = j
        if j.get("phase") == "running" and j.get("child_pid"):
            return j
        if j.get("status") in ("succeeded", "failed", "timed_out", "cancelled", "interrupted"):
            return j
        time.sleep(0.2)
    return last or {}


def opts_args(options):
    out = []
    for k, v in (options or {}).items():
        out += ["--option", f"{k}={v}"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runner", default=r"C:\Users\<USER>\p4f\scripts\execution\dfir_exec.py")
    ap.add_argument("--case-script", default=r"C:\Users\<USER>\p4f\scripts\case-management\dfir_case.py")
    ap.add_argument("--work", default=None)
    a = ap.parse_args()
    runner = Path(a.runner); case_script = Path(a.case_script)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = Path(a.work) if a.work else Path(r"D:\DFIR-Cases\_validation") / f"phase4f-{stamp}"
    if base.exists():
        shutil.rmtree(base)
    root = base / "workspace"; sources = base / "synthetic_sources"
    root.mkdir(parents=True); (root / "cases").mkdir(); sources.mkdir(parents=True)
    env_test = {"DFIR_EXEC_ENABLE_TEST_ADAPTERS": "1"}

    # ---------------- synthetic evidence ----------------
    f_special = sources / "synthetic sample [A] (test) & 'quote'.bin"
    body = (b"SYNTHETIC-PHASE4F-ALPHA\nSYNTHETIC-PHASE4F-MARKER line\n" * 1600)
    f_special.write_bytes(body)
    f_zip = sources / "synthetic_archive.zip"
    with zipfile.ZipFile(f_zip, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("inside.txt", "SYNTHETIC-PHASE4F-ZIP\n" * 40)
    f_png = sources / "synthetic_image.png"
    f_png.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/H2sAAAAASUVORK5CYII="))
    f_pdf = sources / "synthetic_document.pdf"; make_pdf(f_pdf)
    f_pcap = sources / "synthetic_capture.pcap"; make_pcap(f_pcap)
    f_int = sources / "synthetic_integrity.bin"; f_int.write_bytes(b"SYNTHETIC-INTEGRITY-ORIGINAL-0123456789\n" * 50)
    f_b = sources / "synthetic_case_b.bin"; f_b.write_bytes(b"SYNTHETIC-CASE-B-CONTENT\n" * 100)
    hashes = {p.name: sha(p) for p in [f_special, f_zip, f_png, f_pdf, f_pcap, f_int, f_b]}

    # ---------------- cases ----------------
    rc, _ = case_cli(case_script, root, ["case-create", "--case-id", "20261215-phase4f", "--title", "Phase 4F synthetic execution validation", "--authorization", "synthetic only", "--scope", "synthetic files"])
    check("setup: case A created", rc == 0, f"rc={rc}", "setup")
    rc, _ = case_cli(case_script, root, ["host-add", "--case-id", "20261215-phase4f", "--hostname", "SYNTH-P4F-HOST", "--os", "Windows synthetic", "--role", "validation"])
    check("setup: host added", rc == 0, f"rc={rc}", "setup")
    ev = {}
    for eid, p, typ in [("SPECIAL", f_special, "file"), ("ZIP", f_zip, "archive"), ("PNG", f_png, "file"), ("PDF", f_pdf, "file"),
                        ("PCAP", f_pcap, "pcap"), ("INTEG", f_int, "file"), ("TAMPER", sources / "synthetic_tamper.bin", "file")]:
        if eid == "TAMPER":
            p.write_bytes(b"SYNTHETIC-TAMPER-TARGET-000000000000000000\n" * 40)
            hashes[p.name] = sha(p)
        rc, rec = case_cli(case_script, root, ["evidence-register", "--case-id", "20261215-phase4f", "--host", "SYNTH-P4F-HOST", "--source", str(p), "--type", typ, "--name", p.name])
        if rc == 0:
            ev[eid] = rec["evidence_id"]
    check("setup: 7 synthetic evidence items registered", len(ev) == 7 and len(set(ev.values())) == 7, str(ev), "setup")
    E1, E2, E3, E4, E5, E6, E7 = (ev.get(k) for k in ["SPECIAL", "ZIP", "PNG", "PDF", "PCAP", "INTEG", "TAMPER"])

    # ---------------- selection/plan ----------------
    rc, o, _ = invoke(runner, root, case_script, ["tools", "--supported-only"])
    check("catalog: supported adapters listed", rc == 0 and o.get("tool_count", 0) >= 19, str(o)[:400], "selection")
    rc, o, _ = invoke(runner, root, case_script, ["select", "--artifact-id", "ART-ORIG-001"])
    check("selection: artifact ID maps to MFTECmd candidate", rc == 0 and any(x.get("tool_id") == "mftecmd" for x in o.get("candidate_tools", [])), str(o)[:500], "selection")
    rc, o, _ = invoke(runner, root, case_script, ["select", "--tool-id", "hashdeep"])
    check("selection: tool ID resolves adapter", rc == 0 and o.get("adapter", {}).get("tool_id") == "hashdeep", str(o)[:300], "selection")
    rc, o, _ = invoke(runner, root, case_script, ["plan", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "hashdeep"])
    check("plan: safe argv with spaces/special chars", rc == 0 and any("synthetic sample" in x for x in o.get("argv", [])) and "shell" not in o.get("command_rendered", "").lower(), str(o)[:600], "selection")

    # ---------------- actual synthetic processing ----------------
    proc_cases = [
        ("hashdeep", E1, {}), ("ssdeep", E1, {}), ("trid", E3, {}), ("exiftool", E3, {}),
        ("7-zip", E2, {}), ("strings", E1, {"min_length": 6}), ("pdfid", E4, {}),
        ("ripgrep", E1, {"pattern": "SYNTHETIC-PHASE4F-MARKER"}), ("tshark", E5, {}),
    ]
    observed = []
    expected = {
        "hashdeep": hashes[f_special.name], "ssdeep": "ssdeep,1.1", "trid": "TrID", "exiftool": "PNG",
        "7-zip": "inside.txt", "strings": "SYNTHETIC-PHASE4F-MARKER", "pdfid": "PDFiD",
        "ripgrep": "SYNTHETIC-PHASE4F-MARKER", "tshark": "example.test",
    }
    for tool, eid, options in proc_cases:
        rc, o, err = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", eid, "--tool", tool] + opts_args(options) + ["--timeout-seconds", "90"])
        job = o.get("job", {}) if isinstance(o, dict) else {}
        rid = job.get("run_id", "")
        out_txt = ""
        if rid:
            sp = Path(job.get("stdout_path", ""))
            if sp.is_file():
                out_txt = sp.read_text(encoding="utf-8", errors="replace")
        outputs_ok = True
        if job.get("outputs"):
            for out in job["outputs"]:
                pp = Path(out["path"])
                if not pp.is_file() or sha(pp) != out["sha256"]:
                    outputs_ok = False
        good = (rc == 0 and job.get("status") == "succeeded" and bool(job.get("case_job_id")) and outputs_ok
                and expected[tool].lower() in out_txt.lower())
        check(f"processing: {tool} on synthetic evidence", good,
              f"rc={rc} status={job.get('status')} err={job.get('error_message')} out={out_txt[:240]!r} stderr={err[:200]!r}", "processing")
        observed.append({"tool_id": tool, "evidence_id": eid, "run_id": rid, "status": job.get("status"),
                         "exit_code": job.get("exit_code"), "case_job_id": job.get("case_job_id"),
                         "output_count": len(job.get("outputs", [])), "stdout_excerpt": out_txt[:500]})
    # Evidence unchanged after all processing
    post_hashes = {p.name: sha(p) for p in [f_special, f_zip, f_png, f_pdf, f_pcap, f_int, f_b, sources / "synthetic_tamper.bin"]}
    hash_diff = {k: {"before": hashes.get(k), "after": post_hashes.get(k)} for k in set(hashes) | set(post_hashes) if hashes.get(k) != post_hashes.get(k)}
    check("integrity: synthetic originals unchanged after processing", not hash_diff, hash_diff, "integrity")

    # ---------------- approval policy / no arbitrary shell surface ----------------
    import importlib.util
    sys.path.insert(0, str(runner.parent))
    spec = importlib.util.spec_from_file_location("dfir_exec_under_test", str(runner))
    fe = importlib.util.module_from_spec(spec); spec.loader.exec_module(fe)
    import adapters as ad_under_test
    real_adapters = [a for a in ad_under_test.ADAPTERS.values()]
    check("policy: all real adapters are offline with no live/elevation/destructive flags",
          all(a.get("mode") == "offline" and not a.get("risk_flags") for a in real_adapters), "adapter risk flags", "safety")
    denied = False
    try:
        fe.check_approval_gate({"risk_flags": ["live_collection", "elevation"]}, "", "")
    except fe.ExecError as e:
        denied = e.code == "APPROVAL_REQUIRED"
    allowed = fe.check_approval_gate({"risk_flags": ["live_collection", "elevation"]}, "TICKET-4F-001", "<APPROVER>")
    check("policy: live/elevation/destructive/security-change operations require explicit approval",
          denied and allowed.get("required") is True and set(allowed.get("risk_flags")) == {"live_collection", "elevation"},
          f"denied={denied} allowed={allowed}", "safety")
    # No arbitrary executable or free-form argument option exists on the normal run command.
    raw_exec_rc, raw_exec_o, _ = invoke(runner, root, case_script,
        ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "hashdeep", "--exe", r"C:\Windows\System32\cmd.exe"])
    check("policy: arbitrary executable/argv option rejected by CLI", raw_exec_rc == 2 and raw_exec_o.get("ok") is False, f"rc={raw_exec_rc} {str(raw_exec_o)[:300]}", "safety")
    # ---------------- validation / dependency / safety ----------------
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "hashdeep", "--option", "bogus=1"])
    check("validation: unsupported option rejected", rc == 2 and o.get("error", {}).get("code") == "INVALID_OPTIONS", str(o)[:300], "safety")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "not-a-real-tool"])
    check("validation: unknown tool rejected", rc == 2 and o.get("error", {}).get("code") == "UNKNOWN_TOOL", str(o)[:300], "safety")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "__test_missing_dependency"], env_extra=env_test)
    check("dependency: missing dependency blocked", rc == 4 and o.get("error", {}).get("code") == "DEPENDENCY_OR_PATH_ERROR", str(o)[:300], "safety")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "hashdeep", "--min-free-mb", "999999999"])
    check("preflight: disk-space floor enforced", rc == 4 and o.get("error", {}).get("code") == "DEPENDENCY_OR_PATH_ERROR", str(o)[:300], "safety")
    rc, o, _ = invoke(runner, root, case_script, ["status", "--case-id", "../escape", "--run-id", "R-20261215-000000-abcdef"])
    check("path traversal: case ID rejected", rc == 2 and o.get("error", {}).get("code") == "INVALID_CASE_ID", str(o)[:300], "safety")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", "E-001/../E-002", "--tool", "hashdeep"])
    check("path traversal: evidence ID rejected", rc == 2 and o.get("error", {}).get("code") == "INVALID_EVIDENCE_ID", str(o)[:300], "safety")
    # Injection-looking pattern is passed as data (no shell); it must not create the marker file.
    marker = base / "INJECTION_MARKER.txt"
    inj = f"SYNTHETIC-PHASE4F; echo INJECTED > \"{marker}\""
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "ripgrep", "--option", f"pattern={inj}"])
    check("command injection: shell metacharacters treated as literal pattern", rc == 0 and not marker.exists() and o.get("job", {}).get("status") == "succeeded", f"rc={rc} marker={marker.exists()} {str(o)[:300]}", "safety")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "ripgrep", "--option", "pattern=bad\nline"])
    check("command injection: control characters rejected", rc == 2 and o.get("error", {}).get("code") == "INVALID_OPTIONS", str(o)[:300], "safety")

    # ---------------- evidence integrity ----------------
    # Pre-run mismatch: register tamper file, modify it, run should fail integrity.
    tp = sources / "synthetic_tamper.bin"
    with open(tp, "r+b") as fh:
        fh.seek(0); fh.write(b"X")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E7, "--tool", "hashdeep"])
    job = o.get("job", {})
    check("integrity: pre-run evidence modification blocked", rc == 3 and job.get("status") == "failed" and job.get("error_code") == "EVIDENCE_INTEGRITY_FAILED", f"rc={rc} {str(o)[:500]}", "integrity")
    # Post-run mismatch while a synthetic test job is running.
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E6, "--tool", "__test_sleep", "--option", "seconds=4", "--timeout-seconds", "30", "--background"], env_extra=env_test)
    run_mut = o.get("job", {}).get("run_id", "")
    if run_mut:
        jm = wait_started(runner, root, case_script, run_mut)
        with open(f_int, "r+b") as fh:
            fh.seek(0); fh.write(b"X")
        terminal = None
        for _ in range(80):
            rc2, o2, _ = invoke(runner, root, case_script, ["status", "--case-id", "20261215-phase4f", "--run-id", run_mut])
            if o2.get("job", {}).get("status") in ("succeeded", "failed", "timed_out", "cancelled", "interrupted"):
                terminal = o2.get("job"); break
            time.sleep(0.25)
        check("integrity: post-run evidence mutation detected", bool(terminal) and terminal.get("status") == "failed" and terminal.get("error_code") == "EVIDENCE_CHANGED_DURING_RUN", str(terminal)[:600] if terminal else "no terminal", "integrity")
    else:
        check("integrity: post-run evidence mutation detected", False, str(o)[:400], "integrity")

    # ---------------- timeout ----------------
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "__test_sleep", "--option", "seconds=30", "--timeout-seconds", "2"], env_extra=env_test)
    jt = o.get("job", {})
    out_t = Path(jt.get("output_dir", ""))
    check("timeout: process tree terminated and recorded", rc == 6 and jt.get("status") == "timed_out" and jt.get("error_code") == "TIMEOUT" and not (out_t / "finished.txt").exists(), f"rc={rc} status={jt.get('status')} err={jt.get('error_code')}", "lifecycle")

    # ---------------- cancellation + background progress ----------------
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "__test_sleep", "--option", "seconds=30", "--timeout-seconds", "60", "--background"], env_extra=env_test)
    rcan = o.get("job", {}).get("run_id", "")
    running_seen = False
    if rcan:
        jo = wait_started(runner, root, case_script, rcan)
        running_seen = jo.get("phase") == "running" and bool(jo.get("child_pid"))
        rc3, o3, _ = invoke(runner, root, case_script, ["logs", "--case-id", "20261215-phase4f", "--run-id", rcan])
        logs_ok = rc3 == 0 and "stdout" in o3.get("logs", {})
        rc4, o4, _ = invoke(runner, root, case_script, ["cancel", "--case-id", "20261215-phase4f", "--run-id", rcan, "--wait", "10"])
        jcan = o4.get("job", {}) if isinstance(o4, dict) else {}
        check("background job: status/progress/logs visible", running_seen and logs_ok, f"running={running_seen} logs={logs_ok} job={str(jo)[:300]}", "lifecycle")
        check("cancellation: background job cancelled", rc4 == 0 and jcan.get("status") == "cancelled" and not (Path(jcan.get("output_dir", "")) / "finished.txt").exists(), f"rc={rc4} status={jcan.get('status')} resp={str(o4)[:400]}", "lifecycle")
    else:
        check("background job: status/progress/logs visible", False, str(o)[:300], "lifecycle")
        check("cancellation: background job cancelled", False, "no run", "lifecycle")

    # ---------------- interrupted recovery + retry ----------------
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f", "--evidence-id", E1, "--tool", "__test_sleep", "--option", "seconds=30", "--timeout-seconds", "60", "--background"], env_extra=env_test)
    rint = o.get("job", {}).get("run_id", "")
    interrupted_ok = False
    retry_ok = False
    if rint:
        jrun = wait_started(runner, root, case_script, rint)
        wpid = jrun.get("worker_pid")
        subprocess.run(["taskkill", "/PID", str(wpid), "/T", "/F"], capture_output=True, timeout=15)
        time.sleep(1.0)
        rc3, o3, _ = invoke(runner, root, case_script, ["recover", "--case-id", "20261215-phase4f", "--stale-seconds", "1"])
        rc4, o4, _ = invoke(runner, root, case_script, ["status", "--case-id", "20261215-phase4f", "--run-id", rint])
        interrupted_ok = rc3 == 0 and o4.get("job", {}).get("status") == "interrupted"
        check("recovery: lost worker marked interrupted", interrupted_ok, f"recover={str(o3)[:300]} status={o4.get('job', {}).get('status')}", "lifecycle")
        rc5, o5, _ = invoke(runner, root, case_script, ["retry", "--case-id", "20261215-phase4f", "--run-id", rint, "--timeout-seconds", "30", "--background"], env_extra=env_test)
        rnew = o5.get("job", {}).get("run_id", "") if isinstance(o5, dict) else ""
        if rnew:
            jnew = wait_started(runner, root, case_script, rnew)
            rc7, o7, _ = invoke(runner, root, case_script, ["cancel", "--case-id", "20261215-phase4f", "--run-id", rnew, "--wait", "10"])
            retry_ok = bool(rnew) and rnew != rint and jnew.get("parent_run_id") == rint and o7.get("job", {}).get("status") == "cancelled"
        check("retry: safe new run with parent reference and new output dir", retry_ok, f"new={rnew} {str(o5)[:300]}", "lifecycle")
    else:
        check("recovery: lost worker marked interrupted", False, str(o)[:300], "lifecycle")
        check("retry: safe new run with parent reference and new output dir", False, "no run", "lifecycle")

    # ---------------- parallel batch + slot limit ----------------
    batch_spec = base / "batch_spec.json"
    batch_spec.write_text(json.dumps({"max_parallel": 2, "jobs": [
        {"tool": "__test_sleep", "evidence_id": E1, "options": {"seconds": "3"}, "timeout_seconds": 30},
        {"tool": "__test_sleep", "evidence_id": E1, "options": {"seconds": "3"}, "timeout_seconds": 30},
        {"tool": "__test_sleep", "evidence_id": E1, "options": {"seconds": "3"}, "timeout_seconds": 30},
    ]}), encoding="utf-8")
    t0 = time.time()
    rc, ob, _ = invoke(runner, root, case_script, ["batch", "--case-id", "20261215-phase4f", "--spec", str(batch_spec), "--max-parallel", "2"], env_extra=env_test, timeout=120)
    elapsed = time.time() - t0
    results = ob.get("results", [])
    all_ok = rc == 0 and len(results) == 3 and all(x.get("ok") and x.get("status") == "succeeded" for x in results)
    rids = [x.get("run_id") for x in results if x.get("run_id")]
    max_overlap = 0
    for rid in rids:
        jp = root / "cases" / "20261215-phase4f" / "execution" / "runs" / rid / "job.json"
        if jp.is_file():
            JOBS.append(json.loads(jp.read_text(encoding="utf-8")))
    # compute overlap from start/end timestamps
    spans = []
    for j in JOBS:
        if j.get("run_id") in rids and j.get("started_at") and j.get("ended_at"):
            spans.append((j["started_at"], j["ended_at"]))
    for s1, e1 in spans:
        overlap = sum(1 for s2, e2 in spans if s2 <= s1 < e2)
        max_overlap = max(max_overlap, overlap)
    check("parallel: 3 jobs complete with max_parallel=2", all_ok and max_overlap <= 2, f"rc={rc} results={str(results)[:400]} overlap={max_overlap}", "parallel")
    slots_left = list((root / "cases" / "20261215-phase4f" / "execution" / "slots").glob("slot-*.lock"))
    check("parallel: slots released after batch", not slots_left, f"left={slots_left}", "parallel")

    # ---------------- case isolation ----------------
    rc, _ = case_cli(case_script, root, ["case-create", "--case-id", "20261215-phase4f-b", "--title", "Phase 4F case isolation"])
    case_cli(case_script, root, ["host-add", "--case-id", "20261215-phase4f-b", "--hostname", "SYNTH-P4F-HOST-B"])
    rc, recb = case_cli(case_script, root, ["evidence-register", "--case-id", "20261215-phase4f-b", "--host", "SYNTH-P4F-HOST-B", "--source", str(f_b), "--type", "file", "--name", f_b.name])
    EB = recb.get("evidence_id", "E-001") if isinstance(recb, dict) else "E-001"
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f-b", "--evidence-id", EB, "--tool", "hashdeep"])
    jb = o.get("job", {}) if isinstance(o, dict) else {}
    outb = Path(jb.get("output_dir", ""))
    in_b = True
    try:
        outb.resolve().relative_to((root / "cases" / "20261215-phase4f-b").resolve())
    except Exception:
        in_b = False
    check("case isolation: separate case output and provenance", rc == 0 and jb.get("status") == "succeeded" and in_b and jb.get("case_id") == "20261215-phase4f-b", f"rc={rc} {str(jb)[:400]}", "isolation")
    rc, o, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f-b", "--evidence-id", E4, "--tool", "hashdeep"])
    check("case isolation: evidence from another case not resolvable", rc == 2 and o.get("error", {}).get("code") == "EVIDENCE_NOT_FOUND", str(o)[:300], "isolation")
    # Cross-case run id status access
    first_job_path = next((root / "cases" / "20261215-phase4f" / "execution" / "runs").glob("R-*/job.json"), None)
    first_rid = json.loads(first_job_path.read_text())["run_id"] if first_job_path else "R-20261215-000000-abcdef"
    rc, o, _ = invoke(runner, root, case_script, ["status", "--case-id", "20261215-phase4f-b", "--run-id", first_rid])
    check("case isolation: run ID from another case not readable", rc == 2 and o.get("error", {}).get("code") == "JOB_NOT_FOUND", str(o)[:300], "isolation")

    # ---------------- collect all job records/provenance ----------------
    all_jobs = []
    for jp in sorted(root.glob("cases/*/execution/runs/R-*/job.json")):
        try:
            all_jobs.append(json.loads(jp.read_text(encoding="utf-8")))
        except Exception:
            pass
    provenance_ok = 0
    for j in all_jobs:
        if j.get("status") == "succeeded":
            cj = j.get("case_job_id")
            cdir = root / "cases" / j["case_id"] / "jobs" / f"{cj}.json" if cj else None
            if cdir and cdir.is_file():
                rec = json.loads(cdir.read_text(encoding="utf-8"))
                # case job outputs must include every discovered output file path with matching hash
                outs = {x["path"]: x["sha256"] for x in rec.get("outputs", [])}
                if all(o["path"] in outs and outs[o["path"]] == o["sha256"] for o in j.get("outputs", [])):
                    provenance_ok += 1
    succeeded = sum(1 for j in all_jobs if j.get("status") == "succeeded")
    check("provenance: every succeeded run linked to hashed case job", succeeded > 0 and provenance_ok == succeeded, f"succeeded={succeeded} provenance_ok={provenance_ok}", "provenance")

    summary = {"total": len(RESULTS), "passed": sum(1 for r in RESULTS if r["passed"]), "failed": sum(1 for r in RESULTS if not r["passed"])}
    result = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workspace": str(root), "sources": str(sources),
              "summary": summary, "checks": RESULTS, "processing_observed": observed,
              "job_records": all_jobs, "evidence_ids": ev, "synthetic_hashes": hashes}
    outp = base / "phase4f-selftest-result.json"
    outp.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"result_file": str(outp), "summary": summary}, indent=2))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
