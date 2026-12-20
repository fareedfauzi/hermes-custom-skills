#!/usr/bin/env python3
"""Phase 4F.1/4F.2 expansion validation on synthetic/public non-sensitive fixtures.

Run on Windows via SSH with Python 3.11. Does not process customer/personal
evidence; fixtures are synthetic or public test fixtures explicitly documented
in /root/dfir-audit/phase4f2-fixtures-manifest.json.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

RESULTS = []


def check(name, cond, detail="", group=""):
    RESULTS.append({"check": name, "group": group, "passed": bool(cond), "detail": str(detail)[:1500]})
    print(("PASS | " if cond else "FAIL | ") + name + ((" | " + str(detail)[:350]) if detail and not cond else ""))
    return bool(cond)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1024 * 1024), b""):
            h.update(c)
    return h.hexdigest()


def invoke(runner, root, case_script, args, timeout=240):
    cmd = [sys.executable, str(runner), "--root", str(root), "--actor", "p4f2-selftest", "--case-script", str(case_script)] + [str(x) for x in args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, {"ok": False, "error": {"code": "SELFTEST_TIMEOUT", "message": "runner call timed out"}}, ""
    try:
        obj = json.loads(p.stdout)
    except Exception:
        obj = {"ok": False, "error": {"code": "BAD_JSON", "message": p.stdout[:1200]}, "stderr": p.stderr[:1200]}
    return p.returncode, obj, p.stderr


def case_cli(case_script, root, args):
    p = subprocess.run([sys.executable, str(case_script), "--root", str(root), "--actor", "p4f2-selftest"] + [str(x) for x in args],
                       capture_output=True, text=True, timeout=120)
    try:
        return p.returncode, json.loads(p.stdout)
    except Exception:
        return p.returncode, {"raw": p.stdout[:1000], "err": p.stderr[:1000]}


def make_lnk(lnk_path, target_path):
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{str(lnk_path)}'); "
        f"$s.TargetPath = '{str(target_path)}'; "
        "$s.Description = 'Phase 4F.2 synthetic fixture'; "
        "$s.WorkingDirectory = 'C:\\Windows\\System32'; "
        "$s.Save()"
    )
    p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
                       capture_output=True, text=True, timeout=60)
    return p.returncode, p.stderr[:500]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runner", default=r"C:\Users\<USER>\p4f\scripts\execution\dfir_exec.py")
    ap.add_argument("--case-script", default=r"C:\Users\<USER>\p4f\scripts\case-management\dfir_case.py")
    ap.add_argument("--fixtures", default=r"C:\Users\<USER>\p4f2\fixtures")
    ap.add_argument("--work", default=None)
    a = ap.parse_args()
    runner, case_script, fixtures = Path(a.runner), Path(a.case_script), Path(a.fixtures)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = Path(a.work) if a.work else Path(r"D:\DFIR-Cases\_validation") / f"phase4f2-{stamp}"
    if base.exists():
        shutil.rmtree(base)
    root = base / "workspace"; sources = base / "synthetic_sources"
    root.mkdir(parents=True); (root / "cases").mkdir(); sources.mkdir(parents=True)

    fixture_map = {
        "EVTX": ("new-user-security.evtx", "new-user-security.evtx", "evtx"),
        "MFT": ("MFT_Generated.bin", "MFT_Generated.bin", "file"),
        "PREFETCH": ("CALC.EXE-3FBEF7FD.pf", "CALC.EXE-3FBEF7FD.pf", "file"),
        "SYSTEM": ("SYSTEM", "SYSTEM", "hive"),
        "NTUSER": ("NTUSER.DAT", "NTUSER.DAT", "hive"),
        "USRCLASS": ("UsrClass.dat", "UsrClass.dat", "hive"),
        "AMCACHE": ("Amcache.hve", "Amcache.hve", "hive"),
        "RBCMD": ("RBCmd_I3VPA17.bin", "RBCmd_I3VPA17.bin", "file"),
        "JUMPLIST": ("JumpList.automaticDestinations-ms", "JumpList.automaticDestinations-ms", "file"),
        "HISTORY": ("History", "History", "browser_profile"),
    }
    hashes = {}
    for key, (srcname, dstname, typ) in fixture_map.items():
        src = fixtures / srcname
        if not src.is_file():
            check(f"fixture available: {key}", False, str(src), "fixtures"); continue
        dst = sources / dstname
        shutil.copy2(src, dst)
        hashes[dstname] = sha(dst)
        check(f"fixture staged: {key} ({dstname})", True, f"{dst.stat().st_size} bytes", "fixtures")
    # Synthetic LNK generated via Windows WScript.Shell (no real user data).
    target = sources / "synthetic_lnk_target.txt"; target.write_text("SYNTHETIC-PHASE4F2-LNK-TARGET\n", encoding="utf-8")
    lnk = sources / "synthetic_shortcut.lnk"
    rc, err = make_lnk(lnk, target)
    check("synthetic LNK fixture generated", rc == 0 and lnk.is_file() and lnk.stat().st_size > 0, err, "fixtures")
    if lnk.is_file():
        hashes[lnk.name] = sha(lnk)

    # Case setup
    rc, _ = case_cli(case_script, root, ["case-create", "--case-id", "20261215-phase4f2", "--title", "Phase 4F.1/4F.2 expansion validation", "--authorization", "synthetic/public non-sensitive validation fixtures", "--scope", "synthetic only"])
    check("setup: case created", rc == 0, f"rc={rc}", "setup")
    rc, _ = case_cli(case_script, root, ["host-add", "--case-id", "20261215-phase4f2", "--hostname", "SYNTH-P4F2-HOST", "--os", "Windows synthetic", "--role", "validation"])
    check("setup: host added", rc == 0, f"rc={rc}", "setup")
    ev = {}
    for key, (srcname, dstname, typ) in fixture_map.items():
        p = sources / dstname
        if not p.exists(): continue
        rc, rec = case_cli(case_script, root, ["evidence-register", "--case-id", "20261215-phase4f2", "--host", "SYNTH-P4F2-HOST", "--source", str(p), "--type", typ, "--name", dstname])
        if rc == 0: ev[key] = rec["evidence_id"]
    if lnk.is_file():
        rc, rec = case_cli(case_script, root, ["evidence-register", "--case-id", "20261215-phase4f2", "--host", "SYNTH-P4F2-HOST", "--source", str(lnk), "--type", "file", "--name", lnk.name])
        if rc == 0: ev["LNK"] = rec["evidence_id"]
    check("setup: fixtures registered as evidence", len(ev) >= 10, str(ev), "setup")

    # Manual-only routing
    listed_manual = ["ftk-imager", "autopsy", "networkminer", "arsenal-image-mounter", "cyberchef", "db-browser-for-sqlite", "thumbcache-viewer", "irflow-timeline-windows"]
    rc, om, _ = invoke(runner, root, case_script, ["manual-only"])
    manual_ids = {x["tool_id"] for x in om.get("tools", [])}
    check("manual-only: list reports 27 MANUAL_ONLY tools", rc == 0 and om.get("tool_count") == 27 and set(listed_manual).issubset(manual_ids), str(om)[:500], "manual_only")
    rc, os1, _ = invoke(runner, root, case_script, ["select", "--tool-id", "autopsy"])
    check("manual-only: select returns manual flag and alternatives", rc == 0 and os1.get("manual_only") is True and bool(os1.get("manual_only_detail", {}).get("cli_or_programmatic_alternatives")), str(os1)[:500], "manual_only")
    if ev.get("EVTX"):
        rejections = []
        for tid in sorted(manual_ids):
            rc, orj, _ = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f2", "--evidence-id", ev["EVTX"], "--tool", tid])
            rejections.append(rc == 2 and orj.get("error", {}).get("code") == "MANUAL_ONLY")
        check("manual-only: all 27 MANUAL_ONLY tools rejected by automated execution", len(rejections) == 27 and all(rejections), str(rejections), "manual_only")
    # No adapters exist for manual-only tools
    rc, oa, _ = invoke(runner, root, case_script, ["adapter-info"])
    ad_ids = {x["tool_id"] for x in oa.get("adapters", [])}
    check("manual-only: no adapters registered for manual-only tools", not (ad_ids & manual_ids) and len(ad_ids) >= 31, f"adapters={len(ad_ids)} overlap={ad_ids & manual_ids}", "manual_only")

    # Processing jobs: tool, evidence key, options, expected output check
    proc_cases = [
        ("evtxecmd", "EVTX", {}, "evtx.csv", "csv"),
        ("hayabusa", "EVTX", {"format": "csv"}, "hayabusa.csv", "csv"),
        ("hayabusa", "EVTX", {"format": "jsonl"}, "hayabusa.jsonl", "jsonl"),
        ("chainsaw", "EVTX", {}, "chainsaw.json", "json"),
        ("apt-hunter", "EVTX", {}, None, "xlsx"),
        ("recmd", "SYSTEM", {"batch": "BasicSystemInfo"}, "recmd.csv", "csv"),
        ("regripper", "SYSTEM", {}, None, "stdout"),
        ("rla", "SYSTEM", {}, None, "hive"),
        ("mftecmd", "MFT", {}, "mft.csv", "csv"),
        ("rbcmd", "RBCMD", {}, "rbcmd.csv", "csv"),
        ("pecmd", "PREFETCH", {}, "pecmd.csv", "csv"),
        ("amcacheparser", "AMCACHE", {}, None, "csv"),
        ("appcompatcacheparser", "SYSTEM", {}, "appcompat.csv", "csv"),
        ("jlecmd", "JUMPLIST", {}, None, "json"),
        ("lecmd", "LNK", {}, None, "json"),
        ("sbecmd", "USRCLASS", {}, None, "csv"),
        ("hindsight", "HISTORY", {"format": "jsonl"}, None, "jsonl"),
        ("plaso-log2timeline", "EVTX", {}, "timeline.plaso", "plaso"),
    ]
    observed = []
    jsonl_evidence = None
    for tool, key, options, expected_name, kind in proc_cases:
        if key not in ev:
            check(f"processing: {tool} on {key} (fixture available)", False, "fixture missing", "processing"); continue
        args = ["run", "--case-id", "20261215-phase4f2", "--evidence-id", ev[key], "--tool", tool]
        for k, v in options.items(): args += ["--option", f"{k}={v}"]
        args += ["--timeout-seconds", "300"]
        rc, o, err = invoke(runner, root, case_script, args, timeout=360)
        job = o.get("job", {}) if isinstance(o, dict) else {}
        outputs = job.get("outputs", [])
        names = [x["relative_path"] for x in outputs]
        outdir = Path(job.get("output_dir", ""))
        stdout_txt = ""
        if job.get("stdout_path") and Path(job["stdout_path"]).is_file():
            stdout_txt = Path(job["stdout_path"]).read_text(encoding="utf-8", errors="replace")
        good = rc == 0 and job.get("status") == "succeeded" and bool(job.get("case_job_id")) and bool(outputs)
        non_log = [x for x in outputs if not x["relative_path"].startswith("_execution_")]
        if expected_name and good:
            good = expected_name in names or (outdir / expected_name).exists()
        if kind == "stdout" and good:
            good = len(stdout_txt.strip()) > 20
        elif kind in ("csv", "jsonl", "json", "xlsx", "plaso", "hive"):
            good = good and any(x["size_bytes"] > 0 for x in non_log)
        detail = f"rc={rc} status={job.get('status')} code={job.get('error_code')} msg={job.get('error_message')} outputs={names[:8]} stderr={err[:200]!r}"
        if not good and stdout_txt:
            detail += f" stdout={stdout_txt[:300]!r}"
        check(f"processing: {tool} ({kind}) on {key}", good, detail, "processing")
        observed.append({"tool_id": tool, "variant": options.get("format", options.get("batch", "")), "evidence_id": ev[key], "run_id": job.get("run_id"),
                         "status": job.get("status"), "case_job_id": job.get("case_job_id"), "output_count": len(outputs),
                         "output_names": names[:20], "exit_code": job.get("exit_code"), "error_code": job.get("error_code"),
                         "input_mode": (job.get("staged_input") or {}).get("mode", "file")})
        if tool == "hayabusa" and options.get("format") == "jsonl" and good:
            # Register synthetic Hayabusa JSONL output as evidence for Takajo chained processing.
            jl = None
            for x in outputs:
                if x["relative_path"] == "hayabusa.jsonl":
                    jl = Path(x["path"]); break
            if jl and jl.is_file():
                # copy to synthetic_sources so no working output is re-read as input
                dst = sources / "hayabusa_timeline.jsonl"; shutil.copy2(jl, dst); hashes[dst.name] = sha(dst)
                rc2, rec2 = case_cli(case_script, root, ["evidence-register", "--case-id", "20261215-phase4f2", "--host", "SYNTH-P4F2-HOST", "--source", str(dst), "--type", "file", "--name", dst.name])
                if rc2 == 0: jsonl_evidence = rec2["evidence_id"]
    # Takajo on chained synthetic Hayabusa JSONL
    if jsonl_evidence:
        rc, o, err = invoke(runner, root, case_script, ["run", "--case-id", "20261215-phase4f2", "--evidence-id", jsonl_evidence, "--tool", "takajo", "--timeout-seconds", "300"], timeout=360)
        job = o.get("job", {}) if isinstance(o, dict) else {}
        good = rc == 0 and job.get("status") == "succeeded" and any(x["relative_path"].startswith("takajo") or "takajo" in x["relative_path"] for x in job.get("outputs", []))
        check("processing: takajo automagic on Hayabusa JSONL", good, f"rc={rc} status={job.get('status')} outputs={[x['relative_path'] for x in job.get('outputs', [])][:10]} err={err[:200]!r}", "processing")
        observed.append({"tool_id": "takajo", "variant": "automagic", "evidence_id": jsonl_evidence, "run_id": job.get("run_id"), "status": job.get("status"), "case_job_id": job.get("case_job_id"), "output_count": len(job.get("outputs", [])), "output_names": [x["relative_path"] for x in job.get("outputs", [])][:20], "exit_code": job.get("exit_code"), "error_code": job.get("error_code"), "input_mode": (job.get("staged_input") or {}).get("mode", "file")})
    else:
        check("processing: takajo automagic on Hayabusa JSONL", False, "no Hayabusa JSONL output registered", "processing")

    # Staging validation for directory/profile adapters
    for tid in ("apt-hunter", "sbecmd", "hindsight"):
        rec = next((x for x in observed if x["tool_id"] == tid), None)
        check(f"staging: {tid} used isolated input staging" if tid != "hindsight" else "staging: hindsight used isolated profile directory", bool(rec) and rec.get("status") == "succeeded" and rec.get("input_mode") in ("directory", "profile"), rec, "staging")

    # Evidence preservation after all processing
    diffs = {}
    for name, h in hashes.items():
        p = sources / name
        if not p.exists() or sha(p) != h: diffs[name] = True
    check("integrity: original synthetic/public fixtures unchanged", not diffs, diffs, "integrity")

    all_jobs = []
    for jp in sorted(root.glob("cases/*/execution/runs/R-*/job.json")):
        try: all_jobs.append(json.loads(jp.read_text(encoding="utf-8")))
        except Exception: pass
    summary = {"total": len(RESULTS), "passed": sum(1 for r in RESULTS if r["passed"]), "failed": sum(1 for r in RESULTS if not r["passed"])}
    out = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workspace": str(root), "fixtures": str(fixtures),
           "summary": summary, "checks": RESULTS, "processing_observed": observed, "job_records": all_jobs,
           "evidence_ids": ev, "fixture_hashes": hashes}
    outp = base / "phase4f2-selftest-result.json"
    outp.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"result_file": str(outp), "summary": summary}, indent=2))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
