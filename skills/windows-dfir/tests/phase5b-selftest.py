#!/usr/bin/env python3
"""Phase 5B local selftest: workspace, evidence prep, archives, manual exclusion, comprehensive orchestration."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from workspace import evidence as ev  # noqa: E402
from workspace import workspace as ws  # noqa: E402
from workspace import comprehensive as comp  # noqa: E402
from workspace.common import WorkspaceError, sha256_file  # noqa: E402
from normalization import sqlite_store  # noqa: E402
from normalization.ingest import ingest_run  # noqa: E402
from normalization import util as nutil  # noqa: E402
from execution import manual_tools as mt  # noqa: E402

CASES = []
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "passed": bool(cond), "detail": str(detail)[:800]})
    print(("PASS " if cond else "FAIL ") + name + (" :: " + str(detail)[:300] if not cond and detail else ""))


def case_cli(root, *args):
    p = subprocess.run([sys.executable, str(SCRIPTS / "case-management" / "dfir_case.py"), "--root", str(root), "--actor", "p5b-selftest"] + [str(x) for x in args],
                       capture_output=True, text=True, timeout=120)
    try: return p.returncode, json.loads(p.stdout)
    except Exception: return p.returncode, {"raw": p.stdout[:500], "err": p.stderr[:500]}


def make_zip(path, files):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)


def make_fake_job(case_path, case_id, run_id, tool_id, output_name, content, evidence_id, host_id="H-001"):
    out_dir = case_path / "output" / tool_id / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    fp = out_dir / output_name
    if isinstance(content, bytes): fp.write_bytes(content)
    else: fp.write_text(content, encoding="utf-8")
    digest = sha256_file(fp)
    job = {"schema_version": "1.0", "run_id": run_id, "case_id": case_id, "host_id": host_id,
           "evidence_ids": [evidence_id], "tool_id": tool_id, "tool_version": "fixture-1.0",
           "status": "succeeded", "phase": "finished", "case_job_id": "J-" + run_id[-6:],
           "request": {"tool_id": tool_id, "evidence_id": evidence_id, "options": {}},
           "output_dir": str(out_dir), "outputs": [{"path": str(fp), "relative_path": output_name,
           "size_bytes": fp.stat().st_size, "sha256": digest, "kind": "output"}]}
    rp = case_path / "execution" / "runs" / run_id / "job.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(job, indent=2), encoding="utf-8")
    return job


def main():
    with tempfile.TemporaryDirectory(prefix="phase5b-local-") as td:
        base = Path(td); root = base / "workspace"; root.mkdir()
        case_id = "20261217-phase5b-local"
        rc, _ = case_cli(root, "case-create", "--case-id", case_id, "--title", "Phase 5B local selftest", "--authorization", "synthetic fixtures", "--scope", "synthetic only")
        check("case created", rc == 0, rc)
        inp = base / "Artifacts"
        hostA = inp / "HOSTA"; hostB = inp / "HOSTB"
        hostA.mkdir(parents=True); hostB.mkdir(parents=True)
        (hostA / "security.evtx").write_bytes(b"ElfFile\x00" + b"SYNTHETIC-EVTX" * 20)
        (hostA / "SYSTEM").write_bytes(b"regf" + b"\x00" * 200)
        (hostA / "CALC.EXE-1234.pf").write_bytes(b"SCCA" + b"\x00" * 100)
        (hostA / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 100)
        (hostA / "memory.dmp").write_bytes(b"MDMP" + b"\x00" * 1000)
        (hostA / "disk.E01").write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"A" * 100)
        (hostA / "disk.E02").write_bytes(b"B" * 100)
        (hostA / "disk.E03").write_bytes(b"C" * 100)
        # build nested zip deterministically
        inner = base / "inner.zip"; make_zip(inner, {"b.txt": "beta\n"})
        with zipfile.ZipFile(hostA / "evidence.zip", "w") as z:
            z.writestr("a.txt", "alpha\n")
            z.write(inner, "inner.zip")
            z.writestr("../escape.txt", "must-not-escape\n")
        make_zip(hostA / "bomb.zip", {"zeros.bin": b"0" * (1024 * 1024)})
        kape = hostA / "KAPE_Collection"; (kape / "C" / "Users" / "alice").mkdir(parents=True)
        (kape / "kape.log").write_text("synthetic kape collection\n", encoding="utf-8")
        (kape / "C" / "Users" / "alice" / "note.txt").write_text("kape collector synthetic\n", encoding="utf-8")
        prof = hostA / "BrowserProfile"; prof.mkdir()
        (prof / "History").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
        (prof / "Cookies").write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)
        (hostB / "security-b.evtx").write_bytes(b"ElfFile\x00" + b"HOST-B" * 20)
        (hostB / "raw.dd").write_bytes(b"\x00" * (1024 * 1024 + 10))

        # Manual exclusion helper + registry migration consistency
        check("manual helper excludes configured Manual Tools root", mt.is_under_manual_tools(r"D:\DFIR-Tools\Manual Tools\FTK Imager\FTK Imager.exe") is True)
        check("manual helper does not exclude ordinary tool path", mt.is_under_manual_tools(r"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe") is False)
        man = json.loads((SCRIPTS / "execution" / "manual_only_tools.json").read_text())
        check("manual registry retains 27 tools and migration metadata", len(man["tools"]) == 27 and all(t.get("migration_status") for t in man["tools"]), len(man["tools"]))
        check("manual manifest records 12 moves, 14 shortcuts, 1 broken reference", len(mt.load_manifest().get("tools", [])) == 12 and len(mt.load_manifest().get("shortcuts", [])) == 14 and len(mt.load_manifest().get("broken_references", [])) == 1)
        # Discover
        summary = ev.discover(root, case_id, str(inp), "p5b-selftest")
        check("discover registers evidence sets across two hosts", summary["registered_count"] >= 10 and summary["new_count"] == summary["registered_count"], summary["registered_count"])
        evdir = root / "cases" / case_id / "evidence"
        recs = [json.loads(p.read_text()) for p in sorted(evdir.glob("E-*.json"))]
        byname = {r.get("name"): r for r in recs}
        check("multi-host hosts assigned distinctly", len({r.get("hostname") for r in recs}) == 2, sorted({r.get("hostname") for r in recs}))
        check("EVTX classification by magic", byname.get("security.evtx", {}).get("evidence_kind") == "evtx")
        check("registry hive classification by magic", byname.get("SYSTEM", {}).get("evidence_kind") == "registry_hive")
        check("prefetch classification by magic", byname.get("CALC.EXE-1234.pf", {}).get("evidence_kind") == "prefetch")
        check("PCAP classification by magic", byname.get("capture.pcap", {}).get("evidence_kind") == "pcap")
        check("memory dump classification by magic", byname.get("memory.dmp", {}).get("evidence_kind") == "memory_dump")
        e01 = byname.get("disk.E01", {})
        check("E01 segmented set registered with 3 members", e01.get("evidence_kind") == "disk_image_e01" and len((e01.get("container") or {}).get("segments", [])) == 3, e01.get("container"))
        check("ZIP archive classification", byname.get("evidence.zip", {}).get("evidence_kind") == "archive_zip")
        check("KAPE collection classified and manifest-linked", byname.get("KAPE_Collection", {}).get("evidence_kind") == "collection_kape" and (byname.get("KAPE_Collection", {}).get("collection") or {}).get("file_count") == 2)
        check("browser profile classified as collection", byname.get("BrowserProfile", {}).get("evidence_kind") == "browser_profile")
        check("KAPE member file is not registered separately", not any(r.get("name") == "note.txt" for r in recs))
        summary2 = ev.discover(root, case_id, str(inp), "p5b-selftest")
        check("repeat discovery is idempotent (zero new evidence)", summary2["new_count"] == 0 and summary2["reused_count"] == summary["registered_count"], summary2)
        # Discover under Manual Tools rejected via env root override
        old_root = os.environ.get("DFIR_MANUAL_TOOLS_ROOT")
        os.environ["DFIR_MANUAL_TOOLS_ROOT"] = str(input_path := base / "manualroot")
        Path(input_path).mkdir()
        try:
            rejected = False
            try: ev.discover(root, case_id, str(input_path), "p5b-selftest")
            except WorkspaceError as exc: rejected = exc.code == "MANUAL_TOOLS_DIRECTORY_EXCLUDED"
            check("discover rejects Manual Tools directory", rejected)
        finally:
            if old_root is None: os.environ.pop("DFIR_MANUAL_TOOLS_ROOT", None)
            else: os.environ["DFIR_MANUAL_TOOLS_ROOT"] = old_root

        # Workspace build + evidence list isolation
        built = ws.build_workspace(root, case_id, "p5b-selftest")
        check("workspace build creates manifest and additive tables", built["workspace"]["counts"]["evidence"] == len(recs) and (root / "cases" / case_id / "workspace" / "workspace.json").is_file(), built["workspace"]["counts"])
        evlist = ws.evidence_list(root, case_id, host="HOSTA", limit=100)
        check("workspace evidence query isolates host", evlist["count"] > 0 and all(r.get("hostname") == "HOSTA" for r in evlist["evidence"]), evlist["count"])
        cov = ws.coverage_view(root, case_id, "evtx")
        c0 = cov["coverage"][0]
        check("coverage evtx lists all validated applicable scanners", set(["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "takajo"]).issubset(set(c0["applicable_tools"])), c0["applicable_tools"])
        check("coverage evtx no longer records Zircolite as unsupported", not any(s.get("tool") == "zircolite" for s in c0["skipped"]), c0["skipped"])
        # Query caps
        rejected = False
        try: ws.records_query(root, case_id, "latest", [], 1001, None, "primary_timestamp_utc", False)
        except WorkspaceError as exc: rejected = exc.code == "INVALID_LIMIT"
        check("bounded record query rejects limit 1001", rejected)
        # Archive extraction (nested + traversal + derived evidence + integrity)
        zip_ev = byname["evidence.zip"]
        manifest = ev.extract(root, case_id, zip_ev["evidence_id"], "p5b-selftest", include=[], list_only=False, max_files=20)
        names = [e["relative_path"] for e in manifest["entries"]]
        check("ZIP extraction extracts normal and nested members", "a.txt" in names and any(n.endswith("b.txt") for n in names), names)
        check("ZIP traversal member rejected", any(r.get("reason") == "PATH_TRAVERSAL" for r in manifest["rejected"]), manifest["rejected"])
        check("ZIP extraction writes source integrity", manifest.get("source_integrity", {}).get("unchanged") is True)
        check("derived evidence registered with parent linkage", len(manifest.get("derived_evidence", [])) >= 2, manifest.get("derived_evidence"))
        ws.build_workspace(root, case_id, "p5b-selftest")
        arts = ws.artifacts_list(root, case_id, zip_ev["evidence_id"], 100)
        check("artifact index records extracted files", arts["count"] >= 2, arts["count"])
        ver = ev.verify(root / "cases" / case_id, case_id, "p5b-selftest")
        check("integrity verification passes before tamper", ver["ok"] is True, ver["issues"])
        # tamper an extracted derived artifact and expect verification failure
        tampered = None
        for a in arts["artifacts"]:
            p = Path(a["provenance"]["absolute_path"])
            if p.is_file():
                tampered = p; break
        if tampered:
            tampered.write_bytes(tampered.read_bytes() + b"TAMPER")
            ver2 = ev.verify(root / "cases" / case_id, case_id, "p5b-selftest")
            check("integrity verification detects artifact tamper", ver2["ok"] is False and any("ARTIFACT" in i["issue"] for i in ver2["issues"]), ver2["issues"][:2])
            tampered.write_bytes(tampered.read_bytes()[:-6])
        # Bomb archive rejected
        bomb = byname["bomb.zip"]
        bm = ev.extract(root, case_id, bomb["evidence_id"], "p5b-selftest", include=[], list_only=False, max_files=20)
        check("compression-ratio bomb rejected", any(r.get("reason") == "ARCHIVE_COMPRESSION_RATIO_LIMIT" for r in bm["rejected"]) and not bm["entries"], bm["rejected"])
        # Collection extraction targeted
        kape_ev = byname["KAPE_Collection"]
        km = ev.extract(root, case_id, kape_ev["evidence_id"], "p5b-selftest", include=["C/Users/*"], list_only=False, max_files=20)
        check("KAPE collection targeted extraction works", len(km["entries"]) == 1 and km["entries"][0]["relative_path"] == "C/Users/alice/note.txt", km["entries"])
        # Memory extraction is explicit unsupported, not fake
        mem = byname["memory.dmp"]
        mem_unsupported = False
        try: ev.extract(root, case_id, mem["evidence_id"], "p5b-selftest")
        except WorkspaceError as exc: mem_unsupported = exc.code == "UNSUPPORTED_EXTRACTION"
        check("memory extraction explicitly unsupported in Phase 5B", mem_unsupported)

        # Workspace detections/comparison using synthetic normalized jobs (single EVTX source, two tools)
        evtx_ev = byname["security.evtx"]
        run1 = "R-20261216-120000-aaaaaa"; run2 = "R-20261216-120001-bbbbbb"
        make_fake_job(root / "cases" / case_id, case_id, run1, "evtxecmd", "evtx.csv",
                      "TimeCreated,Computer,EventId,Payload\n2026-12-16T01:02:03Z,HOSTA,4624,payload\n", evtx_ev["evidence_id"])
        make_fake_job(root / "cases" / case_id, case_id, run2, "hayabusa", "hayabusa.csv",
                      "Timestamp,Computer,EventId,RuleTitle\n2026-12-16T01:02:03Z,HOSTA,4624,Test Rule\n", evtx_ev["evidence_id"])
        i1 = ingest_run(root, case_id, run1); i2 = ingest_run(root, case_id, run2)
        check("synthetic jobs ingest under additive schema", i1.get("record_count") == 1 and i2.get("record_count") == 1, (i1.get("record_count"), i2.get("record_count")))
        built2 = ws.build_workspace(root, case_id, "p5b-selftest")
        check("workspace tool runs preserved with statuses", built2["workspace"]["counts"]["tool_runs"] >= 2, built2["workspace"]["counts"])
        cmpv = ws.compare_view(root, case_id, limit=100)
        check("workspace records detections without deleting raw/parsed rows", built2["workspace"]["counts"]["detections"] >= 1 and built2["workspace"]["counts"]["comparisons"] >= 1, built2["workspace"]["counts"])
        # Query/record-show through workspace with bounded excerpt
        q = ws.records_query(root, case_id, "latest", [], 10, None, "primary_timestamp_utc", False, host="HOSTA")
        check("workspace normalized query works with host filter", q["count"] >= 2, q["count"])
        rid = next(r["record_id"] for r in q["records"] if r.get("record_id"))
        rs = ws.record_show(root, case_id, rid, q["records"][0].get("ingestion_id"), excerpt=True, max_chars=128)
        check("record-show verifies raw source hash and bounds excerpt", rs["record"].get("hash_matches") is True and (rs["record"].get("excerpt") is None or len(rs["record"]["excerpt"]) <= 128), rs["record"].get("hash_matches"))

        # Comprehensive profile: independent failure handling with injected fake runner/ingester
        case_path = root / "cases" / case_id
        # Add a registry evidence record for the comprehensive test (reuse evtx evidence).
        calls = []
        def fake_runner(root_, cpath, cid, task, actor, timeout, min_free):
            calls.append(task["tool_id"])
            if task["tool_id"] == "hayabusa":
                return {"rc": 5, "job": {"run_id": "R-20261216-130000-badbad", "status": "failed", "phase": "finished", "tool_id": "hayabusa",
                                          "evidence_ids": [task["evidence_id"]], "error_code": "TOOL_EXIT_NONZERO", "error_message": "simulated hayabusa failure", "exit_code": 1}}
            if task["tool_id"] == "apt-hunter":
                return {"rc": 0, "job": {"run_id": "R-20261216-130001-a1a1a1", "status": "succeeded", "phase": "finished", "tool_id": "apt-hunter",
                                          "evidence_ids": [task["evidence_id"]], "outputs": [{"relative_path": "x.csv", "size_bytes": 1, "sha256": "0"*64}], "tool_version": "V4.0"}}
            if task["tool_id"] == "takajo":
                return {"rc": 0, "job": {"run_id": "R-20261216-130099-000000", "status": "succeeded", "phase": "finished", "tool_id": "takajo",
                                          "evidence_ids": [task["evidence_id"]], "outputs": [{"relative_path": "takajo.csv", "size_bytes": 1, "sha256": "2"*64}], "tool_version": "2.17.0"}}
            return {"rc": 0, "job": {"run_id": "R-20261216-13000" + str(len(calls)) + "-c0ffee", "status": "succeeded", "phase": "finished", "tool_id": task["tool_id"],
                                      "evidence_ids": [task["evidence_id"]], "outputs": [{"relative_path": "out.csv", "size_bytes": 1, "sha256": "1"*64}], "tool_version": "1.0"}}
        def fake_ingest(root_, cid, run_id):
            if run_id.endswith("a1a1a1"):
                return {"rc": 6, "ok": False, "error": {"code": "NO_PARSED_ROWS", "message": "simulated parser empty result"}}
            if run_id.endswith("000000"):
                return {"rc": 0, "ok": True, "result": {"ingestion_id": "I-20261217-000000-yyyyyy", "record_count": 0}}
            return {"rc": 0, "ok": True, "result": {"ingestion_id": "I-20261217-000000-xxxxxx", "record_count": 1}}
        # Patch existing success scan off for this deterministic test by using a new case? It would reuse synthetic jobs for evtxecmd/hayabusa; that's okay.
        comp_res = comp.run_comprehensive(root, case_id, "evtx-comprehensive", evtx_ev["evidence_id"], "p5b-selftest", runner=fake_runner, ingester=fake_ingest)
        job = comp_res["job"]; tasks = {t["tool_id"]: t for t in job["tasks"]}
        check("comprehensive profile plans all EVTX validated tools including Zircolite", set(["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "takajo"]).issubset(set(tasks)), sorted(tasks))
        check("comprehensive job continues after a tool failure", tasks.get("chainsaw", {}).get("status") in ("completed", "completed_reused") and tasks.get("hayabusa", {}).get("status") in ("failed", "completed_reused"), {k: v.get("status") for k, v in tasks.items()})
        check("comprehensive distinguishes partial/raw-only from failure", tasks.get("apt-hunter", {}).get("status") == "partial" and tasks.get("apt-hunter", {}).get("result_class") == "succeeded_raw_only", tasks.get("apt-hunter"))
        check("comprehensive runs Zircolite independently", tasks.get("zircolite", {}).get("status") in ("completed", "completed_reused"), tasks.get("zircolite"))
        check("comprehensive blocks dependent Takajo after Hayabusa failure", tasks.get("takajo", {}).get("status") == "dependency_blocked" and tasks.get("takajo", {}).get("failure_class") == "dependency_blocked", tasks.get("takajo"))
        check("comprehensive job status is partial not all-or-nothing", job["status"] == "partial", job["status"])
        # Resume with failed Hayabusa retried: successful fake Hayabusa emits JSONL so Takajo can unblock.
        calls.clear()
        def fake_runner2(root_, cpath, cid, task, actor, timeout, min_free):
            calls.append(task["tool_id"])
            outputs = [{"relative_path": "hayabusa.jsonl", "size_bytes": 1, "sha256": "2"*64}] if task["tool_id"] == "hayabusa" else []
            run_id = "R-20261216-130099-000000" if task["tool_id"] == "takajo" else ("R-20261216-140000-abcdef" if task["tool_id"] == "hayabusa" else "R-20261217-140000-00000" + str(len(calls)))
            return {"rc": 0, "job": {"run_id": run_id, "status": "succeeded", "phase": "finished", "tool_id": task["tool_id"],
                                      "evidence_ids": [task["evidence_id"]], "outputs": outputs, "tool_version": "1.0"}}
        calls2 = []
        def fake_runner2_wrap(root_, cpath, cid, task, actor, timeout, min_free):
            if task["tool_id"] == "takajo":
                calls2.append((task.get("upstream_run_id"), task.get("upstream_artifact_relative_path")))
            return fake_runner2(root_, cpath, cid, task, actor, timeout, min_free)
        rres = comp.resume_comprehensive(root, case_id, job["job_id"], "p5b-selftest", retry_failed=True, runner=fake_runner2_wrap, ingester=fake_ingest)
        rtasks = {t["tool_id"]: t for t in rres["job"]["tasks"]}
        check("resume retries failed upstream and preserves unrelated completed tasks", "hayabusa" in calls and rtasks["evtxecmd"].get("status") in ("completed", "completed_reused") and rtasks["hayabusa"].get("status") in ("completed", "completed_reused"), calls)
        check("dependency chain resumes and passes upstream run/artifact to Takajo", rtasks["takajo"].get("status") in ("completed", "completed_reused") and calls2 and calls2[-1][1] == "hayabusa.jsonl", (rtasks["takajo"].get("status"), calls2))

    passed = sum(1 for r in RESULTS if r["passed"])
    print(json.dumps({"summary": {"total": len(RESULTS), "passed": passed, "failed": len(RESULTS) - passed}, "checks": RESULTS}, indent=2))
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
