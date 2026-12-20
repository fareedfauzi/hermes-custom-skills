#!/usr/bin/env python3
"""Phase 5D-F/G deterministic selftest for investigation/hunt/pivot core."""
from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

RESULTS = []


def ck(name, condition, detail=""):
    passed = bool(condition)
    RESULTS.append({"name": name, "passed": passed, "detail": str(detail)[:500]})
    print(("PASS " if passed else "FAIL ") + name + ((" :: " + str(detail)[:250]) if not passed and detail else ""))


def main():
    from investigation.hunts import load_registry, validate_registry, plan_hunt_run, record_hunt_run, select_prioritized_hunts
    from investigation.pivots import propose_pivots, apply_pivot, stop_run
    from investigation.state import (
        InvestigationStore, RevisionConflict, add_contradiction, add_evidence_gap,
        add_hypothesis, add_support, checkpoint, new_state, resume_checkpoint, resume_from_checkpoint,
    )
    from workspace.comprehensive import PROFILES

    with tempfile.TemporaryDirectory(prefix="phase5d-state-") as td:
        path = Path(td) / "INV-test.json"
        store = InvestigationStore(path, actor="selftest")
        state = new_state("case-phase5d", "INV-20261217-120000-abcdef", "Investigate prioritized threats", "selftest")
        ck("new state is version 2 revision 0", state["schema_version"] == "2.0" and state["revision"] == 0)
        saved = store.save(state, expected_revision=-1)
        ck("first atomic save increments revision", saved["revision"] == 1 and json.loads(path.read_text(encoding="utf-8"))["revision"] == 1)
        loaded = store.load()
        ck("state round trips", loaded["case_id"] == "case-phase5d" and loaded["investigation_id"] == state["investigation_id"])
        try:
            store.save(loaded, expected_revision=0)
            conflict = False
        except RevisionConflict:
            conflict = True
        ck("stale revision is rejected", conflict)
        ck("atomic save leaves no temp files", not list(path.parent.glob(path.name + ".tmp-*")))

        hyp = add_hypothesis(loaded, "Possible remote service execution", "remote_service_execution")
        add_support(loaded, hyp["hypothesis_id"], "R-1", "evtx", "E-001", provenance_chain_id="CHAIN-A")
        add_support(loaded, hyp["hypothesis_id"], "R-2", "evtx", "E-001", provenance_chain_id="CHAIN-A")
        add_support(loaded, hyp["hypothesis_id"], "R-3", "memory", "E-002", provenance_chain_id="CHAIN-B")
        ck("support counts independent provenance chains", hyp["support_summary"]["record_count"] == 3 and hyp["support_summary"]["independent_group_count"] == 2)
        gap = add_evidence_gap(loaded, "destination_evtx", "Confirm destination service creation", "high", hypothesis_ids=[hyp["hypothesis_id"]])
        contradiction = add_contradiction(loaded, hyp["hypothesis_id"], ["R-1", "R-4"], "Source event conflicts with derived label")
        ck("gaps and contradictions remain explicit", gap["status"] == "open" and gap["gap_id"] in hyp["evidence_gap_ids"] and contradiction["status"] == "unresolved" and hyp["status"] != "confirmed_finding")
        cp = checkpoint(loaded, "hunt", {"hunt_id": "HUNT-LATERAL", "next_step": 2}, reason="interruption_checkpoint")
        ck("checkpoint captures resumable cursor", cp["status"] == "resumable" and resume_checkpoint(loaded)["cursor"]["next_step"] == 2)
        ck("checkpoint stop reason is explicit object", isinstance(loaded["stop_reason"], dict) and loaded["stop_reason"].get("code") == "interruption_checkpoint" and loaded["status"] == "interrupted")
        resumed = resume_from_checkpoint(loaded)
        ck("resume consumes checkpoint and clears stop reason", resumed["cursor"]["next_step"] == 2 and loaded["status"] == "in_progress" and loaded["stop_reason"] is None and loaded["checkpoints"][-1]["status"] == "consumed")
        ck("support never auto-confirms a finding", hyp["status"] in {"supported_by_evidence", "needs_more_evidence"} and all(cget != "confirmed_finding" for cget in [hyp["status"]]))
        saved_again = store.save(loaded, expected_revision=1)
        ck("revision advances on each atomic write", saved_again["revision"] == 2 and store.load()["revision"] == 2)

    registry = load_registry()
    ck("hunt registry validates prioritized categories", validate_registry(registry) and len(registry["hunts"]) >= 8)
    prioritized = select_prioritized_hunts(registry)
    ck("prioritized hunts follow declared priority order", [h["category"] for h in prioritized[:2]] == registry["priority_order"] and [h["priority"] for h in prioritized] == sorted(h["priority"] for h in prioritized))
    ck("hunt registry reuses comprehensive profile names", all(h.get("comprehensive_profiles") and set(h["comprehensive_profiles"]).issubset(PROFILES) for h in registry["hunts"]))
    bad_profile = copy.deepcopy(registry)
    bad_profile["hunts"][0]["comprehensive_profiles"] = ["nonexistent-comprehensive"]
    ck("hunt registry rejects unknown comprehensive profile", validate_registry(bad_profile) is False)
    bad_nested = copy.deepcopy(registry)
    bad_nested["hunts"][0]["steps"] = [{"step": "bounded_query", "sql": "SELECT * FROM records"}]
    ck("hunt registry rejects nested arbitrary sql", validate_registry(bad_nested) is False)
    ck("hunt registry rejects unbounded definitions", validate_registry({"hunts": [{"hunt_id": "H-X", "max_results": 0}]}) is False)

    with tempfile.TemporaryDirectory(prefix="phase5d-hunt-") as td:
        out = Path(td) / "hunt-run.json"
        state = new_state("case-phase5d", "INV-20261217-120000-abcdef", "Investigate prioritized threats", "selftest")
        hyp = add_hypothesis(state, "Possible lateral movement", "remote_service_execution")
        plan = plan_hunt_run(state, "lateral-movement", max_steps=2, max_results=2, require_provenance=True)
        ck("hunt plan is bounded and explicit", plan["hunt_id"] == "lateral-movement" and plan["max_steps"] == 2 and plan["max_results"] == 2 and plan["require_provenance"] is True)
        recorded = record_hunt_run(state, plan)
        ck("hunt run recorded as lead-only and not auto-confirmed", recorded["status"] == "planned" and recorded["auto_confirms_findings"] is False and state["hunts"][-1]["hunt_id"] == "lateral-movement" and recorded["findings"] == [])
        try:
            plan_hunt_run(state, "lateral-movement", max_steps=99)
            unbounded_rejected = False
        except Exception as exc:
            unbounded_rejected = getattr(exc, "code", "") == "HUNT_BOUND_INVALID"
        ck("hunt plan rejects values above definition bound", unbounded_rejected)
        pivot = propose_pivots(state, hyp["hypothesis_id"], [{"kind": "artifact_query", "artifact": "security_evtx", "question": "Find service creation?"}])[0]
        ck("pivot rejects arbitrary execution", pivot["allowed"] is True and pivot["actions"] == [])
        unsafe = propose_pivots(state, hyp["hypothesis_id"], [{"kind": "shell", "command": "rm -rf /"}])[0]
        ck("unsafe pivot is rejected", unsafe["allowed"] is False and unsafe["actions"] == [])
        sql_pivot = propose_pivots(state, hyp["hypothesis_id"], [{"kind": "artifact_query", "artifact": "records", "sql": "SELECT * FROM records"}])[0]
        ck("pivot rejects nested arbitrary sql payload", sql_pivot["allowed"] is False and sql_pivot["actions"] == [])
        live_pivot = propose_pivots(state, hyp["hypothesis_id"], [{"kind": "live_action", "action": "dump memory"}])[0]
        ck("pivot rejects live action", live_pivot["allowed"] is False and live_pivot["actions"] == [])
        applied = apply_pivot(state, pivot["pivot_id"])
        ck("accepted pivot records hypothesis and query", applied["status"] == "recorded" and applied["hypothesis_id"] == hyp["hypothesis_id"])
        stopped = stop_run(state, "user_cancelled", "Operator stopped hunt")
        ck("stop reason is explicit", stopped["status"] == "stopped" and stopped["stop_reason"]["code"] == "user_cancelled")
        json.dumps(plan)

    schema = json.loads((ROOT / "schemas" / "phase5d-investigation.schema.json").read_text(encoding="utf-8"))
    ck("phase5d schema defines state v2 fields", schema.get("$id") == "phase5d-investigation.schema.json" and "revision" in schema.get("required", []) and "checkpoints" in schema.get("required", []))
    ck("schema forbids automatic confirmed findings", schema.get("properties", {}).get("status", {}).get("enum") is not None and "confirmed_finding" not in schema["properties"]["status"]["enum"])

    summary = {"total": len(RESULTS), "passed": sum(r["passed"] for r in RESULTS), "failed": sum(not r["passed"] for r in RESULTS)}
    print(json.dumps({"summary": summary, "checks": RESULTS}, indent=2))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
