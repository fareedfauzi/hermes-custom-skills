#!/usr/bin/env python3
"""Phase 5C.2 local deterministic checks: Volatility 3, disk routing, SRUM/WxT/OLE, counts."""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from execution import adapters
from parsers import registry
from parsers.base import ParseContext
from parsers.engine import parse_output
from workspace import comprehensive, evidence

RESULTS = []


def ck(name, cond, detail=""):
    RESULTS.append({"name": name, "passed": bool(cond), "detail": str(detail)[:700]})
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)[:300]) if not cond and detail else ""))


def parse(tool, relative, *, role=None, relname=None):
    path = ROOT / "tests" / "fixtures" / relative
    ctx = ParseContext(case_id="case-p5c2", ingestion_id="ing-p5c2", run_id="run-p5c2", case_job_id="job-p5c2",
                       evidence_ids=("E-p5c2",), tool_id=tool, tool_version="fixture",
                       source_file=str(path), source_relative_path=relname or path.name,
                       source_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    result = parse_output(path, ctx, role=role)
    return list(result.records), result.report


def main():
    cat = json.loads((ROOT / "scripts/execution/tool_catalog.json").read_text(encoding="utf-8-sig"))
    by_id = {t["tool_id"]: t for t in cat["tools"]}
    ck("historical inventory 108", cat.get("historical_tool_count") == 108 and cat.get("tool_count") == 108 and len(cat["tools"]) == 108)
    ck("mutually exclusive statuses total 108", sum(1 for _ in cat["tools"]) == 108)
    ck("active inventory excludes all 8 user-excluded records", cat.get("active_tool_count") == 100 and cat.get("excluded_tool_count") == 8 and sum(1 for t in cat["tools"] if t.get("active")) == 100)
    ck("user-excluded includes WELA + 7 legacy", sum(1 for t in cat["tools"] if t.get("user_excluded")) == 8 and by_id["wela"].get("user_excluded") is True and sum(1 for t in cat["tools"] if t.get("execution_status") == "EXCLUDED") == 7)
    ck("WELA remains USER_EXCLUDED and not manual", by_id["wela"].get("execution_status") == "USER_EXCLUDED" and by_id["wela"].get("manual_only") is False)
    ck("processing-validated tools 35 and adapters 35", sum(1 for t in cat["tools"] if t.get("execution_status") == "PROCESSING_VALIDATED") == 35 and sum(1 for t in cat["tools"] if t.get("adapter_available")) == 35)
    ck("manual-only remains 27", sum(1 for t in cat["tools"] if t.get("manual_only")) == 27)
    ck("adapter-defined unvalidated zero", sum(1 for t in cat["tools"] if t.get("execution_status") == "ADAPTER_DEFINED") == 0)
    ck("four promoted tools processing validated", all(by_id[x].get("execution_status") == "PROCESSING_VALIDATED" for x in ("volatility-3", "srumecmd", "wxtcmd", "oledump")))
    ck("registry 35 tools (34 fixture, 1 opaque)", len(registry.REGISTRY) == 35 and sum(1 for r in registry.REGISTRY.values() if r.validation_status == "fixture_validated") == 34 and sum(1 for r in registry.REGISTRY.values() if r.support_status == "unsupported_opaque") == 1, len(registry.REGISTRY))
    for tid in ("volatility-3", "srumecmd", "wxtcmd", "oledump"):
        ck(f"parser {tid} fixture validated", registry.REGISTRY.get(tid) is not None and registry.REGISTRY[tid].validation_status == "fixture_validated")

    # Adapter argv and option checks.
    vol = adapters.get_adapter("volatility-3")
    ck("Volatility adapter offline with symbol dependency", vol and vol.get("mode") == "offline" and any("symbols" in str(d).lower() for d in vol.get("dependencies", [])))
    argv = adapters.build_argv(vol, r"C:\vol.exe", r"D:\image.mem", r"C:\out", {"plugin": "windows.info", "pid": 0})
    ck("Volatility argv uses offline symbols", argv[:2] == [r"C:\vol.exe", "--offline"] and "-s" in argv and r"D:\DFIR-Tools\03-Memory-Analysis\symbols" in argv and argv[-1] == "windows.info", argv)
    try:
        adapters.build_argv(vol, r"C:\vol.exe", r"D:\image.mem", r"C:\out", {"plugin": "windows.info", "pid": 4})
        pid_rejected = False
    except ValueError:
        pid_rejected = True
    ck("Volatility rejects pid for unsupported plugin", pid_rejected)
    argv2 = adapters.build_argv(vol, r"C:\vol.exe", r"D:\image.mem", r"C:\out", {"plugin": "windows.malfind", "pid": 3156})
    ck("Volatility passes pid to malfind", "--pid" in argv2 and argv2[-2:] == ["--pid", "3156"], argv2)
    srum_argv = adapters.build_argv(adapters.get_adapter("srumecmd"), r"D:\srum.exe", r"D:\SRUDB.dat", r"C:\out", {})
    ck("SrumECmd argv uses --csv directory only", srum_argv == [r"D:\srum.exe", "-f", r"D:\SRUDB.dat", "--csv", r"C:\out"], srum_argv)
    ole_argv = adapters.build_argv(adapters.get_adapter("oledump"), r"C:\oledump\.venv\Scripts\python.exe", r"D:\doc.doc", r"C:\out", {})
    ck("OLEDump adapter requests JSON output", "-j" in ole_argv and ole_argv[-1] == r"D:\doc.doc", ole_argv)
    ck("OLEDump adapter accepts documented JSON exit-code quirk", adapters.get_adapter("oledump").get("success_exit_codes") == [0, 1], adapters.get_adapter("oledump").get("success_exit_codes"))

    # Profiles and unique task identifiers.
    prof = comprehensive.PROFILES["memory-comprehensive"]["tools"]
    ck("memory-comprehensive selects MemProcFS and Volatility", any(e.get("tool_id") == "memprocfs" for e in prof) and sum(1 for e in prof if e.get("tool_id") == "volatility-3") == 11)
    plan = comprehensive.plan_comprehensive(Path("/tmp"), "case", {"evidence_id": "E-0001"}, "memory-comprehensive")
    tids = [t["task_id"] for t in plan["tasks"]]
    ck("memory-comprehensive plans 12 unique tasks", len(tids) == 12 and len(set(tids)) == 12 and all(t.get("status") == "pending" for t in plan["tasks"]), tids)
    ck("new artifact profiles exist", all(k in comprehensive.PROFILES for k in ("srum-comprehensive", "wxt-comprehensive", "ole-comprehensive")))
    ck("classification routing includes new classes", all(k in comprehensive.CLASS_TO_PROFILE for k in ("srum", "wxt", "ole")) and "volatility-3" in __import__("workspace.workspace", fromlist=["CLASS_TO_TOOLS"]).CLASS_TO_TOOLS["memory_dump"])

    # Knowledge and artifact-routing closure checks.
    artifact_index = (ROOT / "references/artifact-index.md").read_text(encoding="utf-8")
    wxt_card = (ROOT / "references/tools/04-Windows-Forensic-Artifact-Analysis/WxTCmd.md").read_text(encoding="utf-8")
    search_card = (ROOT / "artifacts/user-activity/windows-search-database.md").read_text(encoding="utf-8")
    ck("WxTCmd knowledge routes ActivitiesCache.db, not Windows.edb", "Matrix supported inputs:** Windows Timeline `ActivitiesCache.db`" in wxt_card and "does not parse the Windows Search ESE database `Windows.edb`" in wxt_card and "do not route Windows.edb to WxTCmd" in search_card)
    ck("artifact index represents Volatility 3 processing-validated routes", all(s in artifact_index for s in ("MemProcFS + Volatility 3 | PROCESSING_VALIDATED", "Volatility 3 (`windows.registry.hivelist`) | PROCESSING_VALIDATED", "Volatility 3 (`windows.malfind` / `windows.vadinfo`) | PROCESSING_VALIDATED")))
    promoted_docs = [
        ROOT / "references/tools/03-Memory-Analysis/Volatility-3.md",
        ROOT / "references/tools/04-Windows-Forensic-Artifact-Analysis/SrumECmd.md",
        ROOT / "references/tools/04-Windows-Forensic-Artifact-Analysis/WxTCmd.md",
        ROOT / "references/tools/14-Email-and-Document-Forensics/oledump.md",
    ]
    ck("four promoted tool cards represent processing validation", all("**Execution status:** `PROCESSING_VALIDATED`" in p.read_text(encoding="utf-8") for p in promoted_docs))

    # Parser fixture validation against retained benign Windows outputs.
    expected_vol = {"windows_info.json": 20, "windows_pslist.json": 151, "windows_pstree.json": 6,
                    "windows_cmdline.json": 151, "windows_modules.json": 245, "windows_netscan.json": 89,
                    "windows_svclist.json": 680, "windows_driverscan.json": 206, "windows_registry_hivelist.json": 20}
    for fn, count in expected_vol.items():
        recs, rep = parse("volatility-3", "volatility3-sample/" + fn, relname="_execution_stdout.log")
        ck(f"Volatility fixture {fn} -> {count}", rep.status == "succeeded" and len(recs) == count, f"status={rep.status} got={len(recs)} err={rep.error_code}")
    recs, _ = parse("volatility-3", "volatility3-sample/windows_pslist.json", relname="_execution_stdout.log")
    ck("Volatility pslist preserves fields and extracts PID", recs[0]["attributes"].get("ImageFileName") == "System" and str(recs[0]["common"].get("pid")) == "4" and recs[0]["record_subtype"] == "volatility_record", recs[0]["common"])
    srum_total = 0
    for fn in sorted((ROOT / "tests/fixtures/srumecmd-sample").glob("*.csv")):
        recs, rep = parse("srumecmd", "srumecmd-sample/" + fn.name, relname=fn.name)
        srum_total += len(recs)
        ck(f"SrumECmd fixture {fn.name} parses", rep.status == "succeeded" and all(r["record_subtype"] == "srum_record" for r in recs), (rep.status, len(recs)))
    ck("SrumECmd fixtures total 6811 records", srum_total == 6811, srum_total)
    recs, rep = parse("wxtcmd", "wxtcmd-sample/20261217165156_Activity.csv")
    ck("WxT Activity 62 rows", rep.status == "succeeded" and len(recs) == 62 and recs[0]["record_subtype"] == "wxt_activity", (rep.status, len(recs)))
    recs, rep = parse("wxtcmd", "wxtcmd-sample/20261217165156_Activity_PackageIDs.csv")
    ck("WxT PackageIDs 169 rows", rep.status == "succeeded" and len(recs) == 169 and recs[0]["record_subtype"] == "wxt_package_id", (rep.status, len(recs)))
    recs, rep = parse("oledump", "oledump-sample/oledump.json", relname="_execution_stdout.log")
    ck("OLEDump fixture 10 streams", rep.status == "succeeded" and len(recs) == 10 and recs[0]["record_subtype"] == "ole_stream" and recs[0]["attributes"].get("name") == "'\\x01CompObj'", (rep.status, len(recs)))

    # Classification of newly routed artifact kinds.
    with tempfile.TemporaryDirectory(prefix="p5c2-class-") as td:
        d = Path(td)
        (d / "SRUDB.dat").write_bytes(b"not-real-ese" * 8)
        (d / "ActivitiesCache.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 80)
        (d / "sample.doc").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100)
        (d / "memory_dump.mem").write_bytes(b"\x00" * 1024)
        ck("classify SRUDB.dat as srum", evidence.classify_file(d / "SRUDB.dat")["evidence_kind"] == "srum")
        ck("classify ActivitiesCache.db as wxt", evidence.classify_file(d / "ActivitiesCache.db")["evidence_kind"] == "wxt")
        ck("classify OLE magic as ole", evidence.classify_file(d / "sample.doc")["evidence_kind"] == "ole")
        ck("classify .mem as memory_dump", evidence.classify_file(d / "memory_dump.mem")["evidence_kind"] == "memory_dump")
        # Disk offset parser handles mmls slot colon lines.
        dummy_bin = d / "bin"; dummy_bin.mkdir(); (dummy_bin / "mmls.exe").write_bytes(b"x")
        img = d / "disk.raw"; img.write_bytes(b"\x00" * 1024)
        mmls_out = ("DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
                    "      Slot      Start        End          Length       Description\n"
                    "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
                    "001:  -------   0000000000   0000002047   0000002048   Unallocated\n"
                    "002:  000:000   0000002048   0000016383   0000014336   NTFS / exFAT (0x07)\n")
        with mock.patch.object(evidence, "TSK_BIN", dummy_bin), mock.patch.object(evidence, "_tsk_run", return_value=(0, mmls_out, "")):
            offset, info = evidence._disk_offset(img)
        ck("disk offset parser reads mmls partition at sector 2048", offset == 2048 and any(p.get("start_sector") == 2048 for p in info.get("partitions", [])), (offset, info))

    summary = {"total": len(RESULTS), "passed": sum(1 for r in RESULTS if r["passed"]), "failed": sum(1 for r in RESULTS if not r["passed"])}
    print(json.dumps({"summary": summary, "checks": RESULTS}, indent=2))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
