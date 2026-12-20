#!/usr/bin/env python3
"""Phase 5C local selftest: WELA exclusion, Zircolite parser, dependency graph, catalogs."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from execution import adapters as adapter_mod  # noqa: E402
from execution import dependencies as dep_mod  # noqa: E402
from parsers import registry as parser_registry  # noqa: E402
from parsers.base import ParseContext  # noqa: E402
from parsers.engine import parse_output  # noqa: E402
from workspace import comprehensive as comp  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append({"name": name, "passed": bool(cond), "detail": str(detail)[:600]})
    print(("PASS " if cond else "FAIL ") + name + (" :: " + str(detail)[:300] if not cond and detail else ""))


def main():
    catalog = json.loads((ROOT / "scripts/execution/tool_catalog.json").read_text(encoding="utf-8-sig"))
    wela = next(t for t in catalog["tools"] if t["tool_id"] == "wela")
    check("catalog retains historical 108 records and marks 100 active", catalog["historical_tool_count"] == 108 and catalog["active_tool_count"] == 100 and len(catalog["tools"]) == 108, (catalog.get("historical_tool_count"), catalog.get("active_tool_count")))
    check("WELA is USER_EXCLUDED, inactive, not manual", wela.get("execution_status") == "USER_EXCLUDED" and wela.get("user_excluded") is True and wela.get("manual_only") is False and wela.get("active") is False, wela)
    manual = json.loads((ROOT / "scripts/execution/manual_only_tools.json").read_text())
    check("WELA is not in manual_only_tools.json", all(t.get("tool_id") != "wela" for t in manual["tools"]) and len(manual["tools"]) == 27, len(manual["tools"]))
    z = next(t for t in catalog["tools"] if t["tool_id"] == "zircolite")
    check("Zircolite catalog status is PROCESSING_VALIDATED", z.get("execution_status") == "PROCESSING_VALIDATED" and z.get("adapter_available") is True, z)
    check("Zircolite adapter registered with ruleset options", bool(adapter_mod.get_adapter("zircolite")) and "ruleset" in adapter_mod.get_adapter("zircolite")["options"])
    for pname, prof in comp.PROFILES.items():
        tools = [e if isinstance(e, str) else e.get("tool_id") for e in prof["tools"]]
        check(f"profile {pname} never selects WELA", "wela" not in tools, tools)
    check("large EVTX comprehensive profile includes Zircolite and dependent Takajo", any((e.get("tool_id") if isinstance(e, dict) else e) == "zircolite" for e in comp.PROFILES["evtx-comprehensive"]["tools"]) and any(isinstance(e, dict) and e.get("tool_id") == "takajo" and e.get("depends_on") == ["hayabusa"] for e in comp.PROFILES["evtx-comprehensive"]["tools"]))
    check("parser registry now has 35 registrations (34 fixture validated, 1 opaque)", len(parser_registry.REGISTRY) == 35 and sum(1 for r in parser_registry.REGISTRY.values() if r.validation_status == "fixture_validated") == 34 and sum(1 for r in parser_registry.REGISTRY.values() if r.support_status != "supported") == 1, (len(parser_registry.REGISTRY), sum(1 for r in parser_registry.REGISTRY.values() if r.validation_status == "fixture_validated")))
    # Zircolite parser against retained actual Windows fixture output
    fixture = ROOT / "tests/fixtures/zircolite-sample/detections.csv"
    ctx = ParseContext("20261217-p5c-local", "I-20261217-000000-000000", "R-20261217-000000-000000", None,
                       ("E-001",), "zircolite", "4.11.0", str(fixture), "detections.csv", "0" * 64)
    res = parse_output(fixture, ctx, role="detections")
    recs = list(res.records)
    check("Zircolite parser emits two detection rows from fixture", res.report.status == "succeeded" and len(recs) == 2, (res.report.status, len(recs)))
    if recs:
        r0 = recs[0]
        check("Zircolite record preserves detection status, timestamp and rule fields", r0["record_subtype"] == "zircolite_rule_hit" and r0["evidence_status"] == "detection_result" and r0["timestamp_utc"].startswith("2013-10-23T16:22:39") and "Local User Creation" in (r0["summary"] or "") and r0["hostname"] == "IE8Win7", {k: r0.get(k) for k in ("record_subtype", "evidence_status", "timestamp_utc", "summary", "hostname")})
    # Dependency graph validation and cycle prevention
    tasks = [{"task_id": "a"}, {"task_id": "b", "depends_on": ["a"]}, {"task_id": "c", "depends_on": ["a"]}]
    order = dep_mod.validate_task_graph(tasks)
    check("dependency graph topological order respects upstream", order == ["a", "b", "c"], order)
    try:
        dep_mod.validate_task_graph([{"task_id": "a", "depends_on": ["b"]}, {"task_id": "b", "depends_on": ["a"]}])
        cycle_rejected = False
    except dep_mod.DependencyGraphError as exc:
        cycle_rejected = exc.code == "DEPENDENCY_CYCLE"
    check("dependency graph rejects circular dependencies", cycle_rejected)
    try:
        dep_mod.validate_task_graph([{"task_id": "a", "depends_on": ["missing"]}])
        unknown_rejected = False
    except dep_mod.DependencyGraphError as exc:
        unknown_rejected = exc.code == "DEPENDENCY_UNKNOWN"
    check("dependency graph rejects unknown dependency", unknown_rejected)
    blockers = dep_mod.dependency_blockers({"depends_on": ["a"]}, {"a": {"task_id": "a", "status": "failed"}})
    check("dependency blockers identify failed upstream", blockers and blockers[0]["reason"] == "UPSTREAM_FAILED", blockers)
    # Executor select exposes WELA exclusion without selecting it for automation
    with tempfile.TemporaryDirectory(prefix="p5c-local-root-") as td:
        win_root = r"C:\DFIR-Cases"
        p = subprocess.run([sys.executable, str(SCRIPTS / "execution/dfir_exec.py"), "--root", win_root, "select", "--tool-id", "wela"],
                           capture_output=True, text=True, timeout=60)
        try: obj = json.loads(p.stdout)
        except Exception: obj = {}
        check("dfir_exec select marks WELA user_excluded and not manual", p.returncode == 0 and obj.get("user_excluded") is True and obj.get("manual_only") is False and obj.get("excluded_from_auto_selection") is True, (p.returncode, p.stdout[:300]))
        p2 = subprocess.run([sys.executable, str(SCRIPTS / "execution/dfir_exec.py"), "--root", win_root, "tools"],
                            capture_output=True, text=True, timeout=60)
        try: obj2 = json.loads(p2.stdout)
        except Exception: obj2 = {}
        check("dfir_exec active tools list excludes WELA and legacy exclusions", "wela" not in {t["tool_id"] for t in obj2.get("tools", [])} and len(obj2.get("tools", [])) == 100, len(obj2.get("tools", [])))
    passed = sum(1 for r in RESULTS if r["passed"])
    print(json.dumps({"summary": {"total": len(RESULTS), "passed": passed, "failed": len(RESULTS) - passed}, "checks": RESULTS}, indent=2))
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
