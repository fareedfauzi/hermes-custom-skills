#!/usr/bin/env python3
"""Phase 4H workflow engine selftest on synthetic temporary case (no real evidence)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from normalization.ingest import ingest_run  # noqa: E402

RESULTS = []
CASE_ID = "20261216-phase4h"
RUN_ID = "R-20261216-040000-abcdef"
CASE_ID_2 = "20261216-phase4h2"
CASE_ID_3 = "20261216-phase4h3"


def check(name, condition, detail=""):
    results = bool(condition)
    RESULTS.append({"check": name, "passed": results, "detail": str(detail)[:600]})
    print(("PASS " if results else "FAIL ") + name + (": " + str(detail)[:300] if not results and detail else ""))


def wf(root, args, expect=0):
    cmd = [sys.executable, str(ROOT / "scripts" / "workflow" / "dfir_workflow.py"),
           "--root", str(root), "--catalog", str(ROOT / "playbooks" / "catalog.json"), *args]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
    try:
        payload = json.loads(p.stdout)
    except Exception:
        payload = {"raw_stdout": p.stdout[-1500:], "stderr": p.stderr[-1000:]}
    return p.returncode, payload, p


def make_evtx_case(root):
    case = root / "cases" / CASE_ID
    for sub in ("evidence", "history", "execution/runs/" + RUN_ID, "output/evtxecmd/" + RUN_ID):
        (case / sub).mkdir(parents=True, exist_ok=True)
    (case / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID}), encoding="utf-8")
    ev = {"schema_version": "1.0", "case_id": CASE_ID, "evidence_id": "E-001", "name": "synthetic.evtx",
          "evidence_type": "evtx", "source_path": str(root / "synthetic.evtx"), "sha256": "a" * 64,
          "integrity_status": "ok", "registered_at": "2026-12-16T04:00:00Z", "registered_by": "selftest"}
    (case / "evidence" / "E-001.json").write_text(json.dumps(ev), encoding="utf-8")
    out_dir = case / "output" / "evtxecmd" / RUN_ID
    csv_path = out_dir / "evtx.csv"
    csv_path.write_text("TimeCreated,Computer,EventId,Payload\n"
                        "2026-12-16T01:02:03Z,HOST-A,4720,\"payload, one\"\n"
                        "2026-12-16T02:03:04Z,HOST-B,4721,payload-two\n", encoding="utf-8")
    import hashlib
    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    job = {"schema_version": "1.0", "run_id": RUN_ID, "case_id": CASE_ID, "host_id": "H-001",
           "evidence_ids": ["E-001"], "tool_id": "evtxecmd", "tool_version": "fixture-1.0",
           "status": "succeeded", "phase": "finished", "case_job_id": "J-001", "request": {"tool_id": "evtxecmd", "evidence_id": "E-001", "options": {}},
           "output_dir": str(out_dir), "outputs": [{"path": str(csv_path), "relative_path": "evtx.csv", "size_bytes": csv_path.stat().st_size,
                                                      "sha256": digest, "kind": "output"}]}
    (case / "execution" / "runs" / RUN_ID / "job.json").write_text(json.dumps(job), encoding="utf-8")
    return case


def main():
    with tempfile.TemporaryDirectory(prefix="dfir-phase4h-") as temp:
        root = Path(temp)
        case_dir = make_evtx_case(root)
        ing = ingest_run(root, CASE_ID, RUN_ID)
        check("fixture case ingestion created normalized DB", ing.get("record_count") == 2 and ing.get("status") == "succeeded", ing)

        # 1. Catalog/select
        rc, p, _ = wf(root, ["catalog"])
        check("catalog lists 26 playbooks", rc == 0 and p.get("ok") and p["result"]["playbook_count"] == 26, p)
        rc, p, _ = wf(root, ["select", "--objective", "Investigate suspicious PowerShell scriptblock activity", "--top", "3"])
        check("objective selects suspicious-powershell playbook", rc == 0 and p["result"]["selected"]["playbook_id"] == "suspicious-powershell-execution", p)
        rc, p, _ = wf(root, ["select", "--objective", "triage a suspected compromised endpoint", "--top", "1"])
        check("objective selects initial-incident-triage", rc == 0 and p["result"]["selected"]["playbook_id"] == "initial-incident-triage", p)

        # 2. Timeline playbook reuses existing run, runs bounded queries, keeps manual pending
        rc, p, _ = wf(root, ["start", "--case-id", CASE_ID, "--playbook", "timeline-reconstruction"])
        check("timeline playbook starts", rc == 0 and p.get("ok"), p)
        res = p.get("result", {})
        inv_id = res.get("investigation_id", "")
        check("timeline reuses existing EVTX run and records provenance", res.get("status") == "completed" and any(s["id"] == "evtx_parse" and s["status"] == "completed" and s["reused"] for s in res.get("steps", [])), res)
        check("timeline query steps completed and manual pending recorded", res.get("completion", {}).get("manual_pending") and not res.get("completion", {}).get("automated_pending"), res.get("completion"))
        runs_after = list((case_dir / "execution" / "runs").glob("R-*"))
        check("no duplicate execution run created by reuse", len(runs_after) == 1, len(runs_after))
        rc, st, _ = wf(root, ["status", "--case-id", CASE_ID, "--investigation-id", inv_id])
        state = st.get("result", {})
        q = next((s for s in state.get("steps", []) if s["id"] == "q_timeline"), {})
        check("timeline query returned records and provenance links", q.get("status") == "completed" and q.get("query_result", {}).get("count") == 2 and all(r.get("record_id") for r in q.get("query_result", {}).get("sample_records", [])), q)
        record_id = q.get("query_result", {}).get("record_ids", [None])[0]
        check("state persisted under case investigations directory", (case_dir / "investigations" / f"{inv_id}.json").is_file(), inv_id)

        # 3. Bounded query/source retrieval through workflow CLI
        rc, qr, _ = wf(root, ["query", "--case-id", CASE_ID, "--view", "timeline", "--limit", "1"])
        check("workflow query is bounded and structured", rc == 0 and qr.get("ok") and qr["result"]["count"] == 1 and qr["result"]["next_cursor"], qr)
        rid = qr["result"]["records"][0]["record_id"]
        ing_id = qr["result"]["records"][0]["ingestion_id"]
        rc, sr, _ = wf(root, ["source", "--case-id", CASE_ID, "--record-id", rid, "--ingestion-id", ing_id, "--excerpt", "--max-chars", "512"])
        check("workflow source retrieval verifies hash and bounds excerpt", rc == 0 and sr.get("ok") and sr["result"].get("hash_matches") is True and sr["result"].get("excerpt") and len(sr["result"]["excerpt"]) <= 512, sr)
        rc, bad, _ = wf(root, ["query", "--case-id", CASE_ID, "--view", "timeline", "--limit", "1001"])
        check("workflow query over cap rejected", rc != 0 and bad.get("error", {}).get("code") in ("INVALID_QUERY", "NORMALIZATION_ERROR"), bad)
        rc, bad, _ = wf(root, ["query", "--case-id", CASE_ID, "--view", "timeline", "--sql", "SELECT 1"])
        check("workflow query rejects arbitrary SQL option", rc == 2, rc)
        rc, bad, _ = wf(root, ["source", "--case-id", CASE_ID, "--record-id", rid, "--excerpt", "--max-chars", "8193"])
        check("workflow source over excerpt cap rejected", rc == 2, rc)

        # 4. Plan mode with missing EVTX runs shows pending steps, skipped optional missing evidence, manual pending
        rc, p, _ = wf(root, ["start", "--case-id", CASE_ID, "--playbook", "initial-incident-triage"])
        check("initial triage plan starts", rc == 0 and p.get("ok"), p)
        triage_id = p["result"]["investigation_id"]
        triage_steps = {s["id"]: s for s in p["result"]["steps"]}
        check("initial triage reuses evtxecmd and plans missing tools", triage_steps["evtx_parse"]["status"] == "completed" and triage_steps["evtx_parse"]["reused"] and triage_steps["evtx_detect"]["status"] == "pending", triage_steps)
        check("missing required evidence makes plan partial; manual steps remain pending", p["result"]["status"] == "partial" and set(p["result"]["completion"]["missing_required_classes"]) == {"system_hive", "prefetch", "mft"} and p["result"]["completion"]["manual_pending"] == ["manual_evtx", "manual_timeline"], p["result"]["completion"])

        # 5. Notes, hypothesis tracking and reasoning guardrail
        rc, p, _ = wf(root, ["note-add", "--case-id", CASE_ID, "--investigation-id", triage_id, "--text", "Synthetic triage note; check event coverage."])
        check("note add persists", rc == 0 and p.get("ok") and p["result"]["note_count"] == 1, p)
        rc, p, _ = wf(root, ["hypothesis-add", "--case-id", CASE_ID, "--investigation-id", triage_id, "--statement", "H: Event-log pattern may indicate suspicious activity requiring corroboration."])
        check("hypothesis add defaults to unverified_hypothesis", rc == 0 and p["result"]["hypothesis"]["status"] == "unverified_hypothesis", p)
        hid = p["result"]["hypothesis"]["hypothesis_id"]
        rc, p, _ = wf(root, ["hypothesis-update", "--case-id", CASE_ID, "--investigation-id", triage_id, "--hypothesis-id", hid, "--status", "supported_by_evidence", "--add-evidence-ref", "E-001"])
        check("single-reference supported_by_evidence rejected (RR-004)", rc != 0 and p.get("error", {}).get("code") == "CORROBORATION_REQUIRED", p)
        rc, p, _ = wf(root, ["hypothesis-update", "--case-id", CASE_ID, "--investigation-id", triage_id, "--hypothesis-id", hid, "--status", "supported_by_evidence", "--add-evidence-ref", "E-001", "--add-evidence-ref", "evtxecmd:evtx.csv:row2"])
        check("multi-reference supported_by_evidence accepted", rc == 0 and p["result"]["hypothesis"]["status"] == "supported_by_evidence", p)
        rc, p, _ = wf(root, ["hypothesis-update", "--case-id", CASE_ID, "--investigation-id", triage_id, "--hypothesis-id", hid, "--status", "confirmed_finding"])
        check("confirmed_finding hypothesis status rejected", rc != 0 and p.get("error", {}).get("code") == "INVALID_HYPOTHESIS_STATUS", p)

        # 6. Interrupted step recovery and resume preserving notes/hypotheses
        sp = case_dir / "investigations" / f"{triage_id}.json"
        state = json.loads(sp.read_text(encoding="utf-8"))
        for s in state["steps"]:
            if s["id"] == "evtx_detect":
                s["status"] = "running"
        state["status"] = "in_progress"
        sp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        rc, p, _ = wf(root, ["resume", "--case-id", CASE_ID, "--investigation-id", triage_id])
        check("resume completes after simulated interruption", rc == 0 and p.get("ok") and p["result"]["investigation_id"] == triage_id, p)
        st = json.loads(sp.read_text(encoding="utf-8"))
        recovered = next((s for s in st["steps"] if s["id"] == "evtx_detect"), {})
        check("resume recovers running step and preserves notes/hypotheses", recovered.get("recovered_after_interruption") is True and len(st.get("notes", [])) == 1 and len(st.get("hypotheses", [])) == 1 and len(list((case_dir / "execution" / "runs").glob("R-*"))) == 1, {"recovered": recovered, "notes": len(st.get("notes", [])), "hyps": len(st.get("hypotheses", []))})

        # 7. Missing evidence handling: memory playbook blocked, no fabricated records
        rc, p, _ = wf(root, ["start", "--case-id", CASE_ID, "--playbook", "memory-forensic-investigation"])
        check("memory playbook blocked when memory evidence missing", rc == 0 and p["result"]["status"] == "blocked" and "memory_dump" in p["result"]["availability"]["missing_required_classes"], p.get("result", {}).get("status"))
        rc, p, _ = wf(root, ["start", "--case-id", CASE_ID, "--playbook", "suspicious-process-execution"])
        sp_res = p.get("result", {})
        check("suspicious process execution blocks missing required prefetch evidence", rc == 0 and sp_res.get("status") in ("partial", "blocked") and "prefetch" in sp_res.get("completion", {}).get("required_blocked", []), sp_res.get("completion"))

        # 8. Manual-only tools remain pending recommendations, never executed
        rc, st, _ = wf(root, ["status", "--case-id", CASE_ID, "--investigation-id", triage_id])
        state = st["result"]
        check("manual recommendations are marked pending, not completed", all(m.get("status") == "pending_manual" for m in state.get("manual_recommendations", [])) and all(s["status"] == "pending" for s in state["steps"] if s["kind"] == "manual"), state.get("manual_recommendations"))

        # 9. Pivoting between related playbooks
        rc, p, _ = wf(root, ["pivot", "--case-id", CASE_ID, "--investigation-id", inv_id, "--to-playbook", "windows-event-log-investigation", "--reason", "Timeline shows event-log context requiring review"])
        check("declared pivot creates linked child investigation", rc == 0 and p.get("ok") and p["result"]["parent_investigation_id"] == inv_id, p)
        child_id = p.get("result", {}).get("investigation_id", "")
        rc, st, _ = wf(root, ["status", "--case-id", CASE_ID, "--investigation-id", child_id])
        check("pivot child retains parent and pivot reason", rc == 0 and st["result"].get("parent_investigation_id") == inv_id and st["result"].get("pivot_reason"), st.get("result", {}).get("parent_investigation_id"))
        rc, p, _ = wf(root, ["pivot", "--case-id", CASE_ID, "--investigation-id", inv_id, "--to-playbook", "microsoft-365-compromise", "--reason", "Invalid unrelated pivot"])
        check("unrelated pivot rejected", rc != 0 and p.get("error", {}).get("code") == "NOT_RELATED_PLAYBOOK", p)

        # 10. Case isolation / invalid state IDs
        rc, p, _ = wf(root, ["status", "--case-id", CASE_ID, "--investigation-id", "../bad"])
        check("invalid investigation ID rejected", rc != 0 and p.get("error", {}).get("code") == "INVALID_INVESTIGATION_ID", p)
        rc, p, _ = wf(root, ["status", "--case-id", "99999999-nope", "--investigation-id", inv_id])
        check("nonexistent case rejected", rc != 0 and p.get("error", {}).get("code") == "CASE_NOT_FOUND", p)
        # Audit reasoning / no confirmed findings in state
        raw_states = " ".join(p.read_text(encoding="utf-8") for p in (case_dir / "investigations").glob("INV-*.json"))
        check("workflow state never records confirmed_finding", "confirmed_finding" not in raw_states)

    passed = sum(1 for r in RESULTS if r["passed"])
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
