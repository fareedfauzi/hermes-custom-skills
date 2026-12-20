#!/usr/bin/env python3
"""Phase 5C.1 local deterministic checks: adapters, parsers, fixtures, profiles."""
from __future__ import annotations

import hashlib, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from execution import adapters
from parsers import registry
from parsers.engine import parse_output
from parsers.base import ParseContext
from workspace import comprehensive

checks = []
def ck(name, cond, detail=""):
    checks.append({"name": name, "passed": bool(cond), "detail": detail})

# Catalog / adapter / registry counts after 5C.1
cat = json.loads((ROOT / "scripts/execution/tool_catalog.json").read_text(encoding="utf-8"))
by_id = {t["tool_id"]: t for t in cat["tools"]}
ck("historical count 108", cat.get("historical_tool_count") == 108 and cat.get("tool_count") == 108)
ck("active count 100", cat.get("active_tool_count") == 100)
ck("excluded count 8", cat.get("excluded_tool_count") == 8)
ck("WELA still user excluded", by_id["wela"].get("user_excluded") is True and by_id["wela"].get("execution_status") == "USER_EXCLUDED")
for tid in ("memprocfs", "sqlecmd", "juntei"):
    ck(f"adapter {tid} defined", adapters.get_adapter(tid) is not None)
    ck(f"catalog {tid} processing validated", by_id[tid].get("execution_status") == "PROCESSING_VALIDATED")
ck("registry 35 tools", len(registry.REGISTRY) == 35, str(len(registry.REGISTRY)))
ck("plaso psort parser supported", registry.REGISTRY["plaso-log2timeline"].support_status == "supported")
ck("rla remains opaque", registry.REGISTRY["rla"].support_status == "unsupported_opaque")
ck("memprocfs adapter offline + env", adapters.get_adapter("memprocfs").get("mode") == "offline" and "MEMPROCFS_OUT" in adapters.get_adapter("memprocfs").get("env", {}))
ck("juntei mode option allowlist", set(adapters.get_adapter("juntei")["options"]["mode"]["choices"]) == {"browser", "prefetch", "persistence", "system_info"})
ck("psort stage option", "psort" in adapters.get_adapter("plaso-log2timeline")["options"]["stage"]["choices"])
ck("memory profile selects memprocfs", any(t["tool_id"] == "memprocfs" for t in comprehensive.PROFILES["memory-comprehensive"]["tools"]))
ck("registry profile selects juntei", any(t["tool_id"] == "juntei" for t in comprehensive.PROFILES["registry-comprehensive"]["tools"]))
ck("prefetch profile selects juntei", any(t["tool_id"] == "juntei" for t in comprehensive.PROFILES["prefetch-comprehensive"]["tools"]))
ck("browser profile selects sqlecmd+juntei", {t["tool_id"] for t in comprehensive.PROFILES["browser-comprehensive"]["tools"]} >= {"sqlecmd", "juntei"})

# Parser fixture validation against retained benign Windows outputs.
def parse(tool, rel, *, role=None, relative_name=None):
    p = ROOT / "tests/fixtures" / rel
    ctx = ParseContext(case_id="case-p5c1", ingestion_id="ing-p5c1", run_id="run-p5c1", case_job_id="job-p5c1",
                       evidence_ids=("E-p5c1",), tool_id=tool, tool_version="fixture", source_file=str(p),
                       source_relative_path=relative_name or p.name,
                       source_sha256=hashlib.sha256(p.read_bytes()).hexdigest())
    res = parse_output(p, ctx, role=role)
    recs = list(res.records)
    return recs, res.report

recs, rep = parse("memprocfs", "memprocfs-sample/process.csv")
ck("memprocfs process fixture 150", rep.status == "succeeded" and len(recs) == 150 and recs[0]["record_subtype"] == "process" and recs[0]["attributes"]["Name"] == "System")
ck("memprocfs process field preservation", "CommandLine" in recs[0]["attributes"] and "CreateTime" in recs[0]["attributes"])
recs, rep = parse("memprocfs", "memprocfs-sample/net.csv")
ck("memprocfs net fixture 76", rep.status == "succeeded" and len(recs) == 76 and recs[0]["common"]["pid"] == "0")
recs, rep = parse("memprocfs", "memprocfs-sample/services.csv")
ck("memprocfs services fixture 680", rep.status == "succeeded" and len(recs) == 680)
recs, rep = parse("memprocfs", "memprocfs-sample/drivers.csv")
ck("memprocfs drivers fixture 205", rep.status == "succeeded" and len(recs) == 205)
recs, rep = parse("memprocfs", "memprocfs-sample/findevil.csv")
ck("memprocfs findevil detection", rep.status == "succeeded" and len(recs) == 61 and recs[0]["evidence_status"] == "detection_result")
recs, rep = parse("memprocfs", "memprocfs-sample/timeline_process.csv")
ck("memprocfs timeline_process 153", rep.status == "succeeded" and len(recs) == 153)
recs, rep = parse("sqlecmd", "sqlsecmd-sample/20261217061524729362_ChromiumBrowser_HistoryVisits_1f37cc07-2b10-4c80-b845-84708e4f7429.csv")
ck("SQLECmd HistoryVisits 46 rows", rep.status == "succeeded" and len(recs) == 46 and recs[0]["attributes"]["URL"].startswith("http://tools.google.com"))
recs, rep = parse("sqlecmd", "sqlsecmd-sample/20261217061524760660_ChromiumBrowser_KeywordSearches_d968ece4-d24a-4baf-8f07-78da07727712.csv")
ck("SQLECmd keyword searches 5 rows", rep.status == "succeeded" and len(recs) == 5 and recs[0]["attributes"]["KeywordSearchTerm"] == "3 tb hard drive")
for fn, n in [("browser.jsonl", 48), ("prefetch.jsonl", 1), ("sysinfo.jsonl", 1), ("persistence.jsonl", 152)]:
    recs, rep = parse("juntei", f"juntei-sample/{fn}", role="records", relative_name="juntei.jsonl")
    ck(f"juntei {fn} fixture {n}", rep.status == "succeeded" and len(recs) == n, f"status={rep.status} err={rep.error_code} got={len(recs)}")
recs, rep = parse("plaso-log2timeline", "psort-sample/psort_events.jsonl")
ck("psort JSONL fixture 7 events", rep.status == "succeeded" and len(recs) == 7 and recs[0]["record_subtype"] == "plaso_event")
ck("psort timestamp precision preserved", recs[0]["timestamp_utc"] == "2013-10-23T16:22:39.973500Z", str(recs[0]["timestamp_utc"]))
ck("psort event ID preserved", recs[0]["event_id"] == 4728, str(recs[0]["event_id"]))

summary = {"total": len(checks), "passed": sum(1 for c in checks if c["passed"]), "failed": sum(1 for c in checks if not c["passed"])}
print(json.dumps({"summary": summary, "checks": checks}, indent=2))
sys.exit(0 if summary["failed"] == 0 else 1)
