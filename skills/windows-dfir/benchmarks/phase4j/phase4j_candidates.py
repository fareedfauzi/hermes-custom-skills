#!/usr/bin/env python3
"""Generate conservative finding candidates from normalized evidence only.

This module deliberately has no access to Phase 4J ground-truth labels. It emits
observations/hypotheses, never supported or confirmed findings.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from correlation.common import case_context, open_ro  # noqa: E402
from reporting.findings import add_finding, list_findings  # noqa: E402

EVENT_CATEGORIES = {
    "1": ("Process creation events observed", "execution", "T1059", "Command and Scripting Interpreter"),
    "3": ("Network connection events observed", "network activity", None, None),
    "10": ("Process access events observed", "process access", None, None),
    "11": ("File creation events observed", "file creation", None, None),
    "20": ("WMI event filter activity observed", "persistence configuration", "T1546.003", "Windows Management Instrumentation Event Subscription"),
    "21": ("WMI event consumer activity observed", "persistence configuration", "T1546.003", "Windows Management Instrumentation Event Subscription"),
    "4624": ("Successful logon events observed", "authentication", None, None),
    "4688": ("Process creation audit events observed", "execution", None, None),
    "4771": ("Kerberos pre-authentication failures observed", "authentication failures", "T1110.003", "Password Spraying"),
    "7045": ("Service installation events observed", "service configuration", "T1543.003", "Windows Service"),
}


def candidate_payload(title, description, record_ids, *, technique=None, technique_name=None, investigation_id=None):
    mitre = []
    if technique:
        mitre.append({"technique_id": technique, "technique_name": technique_name,
                      "justification": "Mapping is based on the observed Windows event category; it does not establish malicious intent."})
    return {
        "title": title,
        "description": description,
        "status": "observation",
        "claim_scope": "observation",
        "severity": "info",
        "supporting_record_refs": record_ids[:100],
        "alternatives": ["Legitimate administration, software deployment, testing, or normal operating-system activity."],
        "evidence_gaps": ["Authorization and intent are not established by event presence alone."],
        "limitations": ["Automatically generated candidate from normalized records; analyst review and independent corroboration are required."],
        "recommended_actions": ["Review the cited source records and correlate with an independent artifact family before promotion."],
        "mitre_mappings": mitre,
        "investigation_id": investigation_id,
    }


def generate(root: Path, case_id: str, actor: str, investigation_id: str | None = None) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    existing = {f["title"] for f in list_findings(root, case_id).get("findings", [])}
    conn = open_ro(case_dir / "parsed" / "case.sqlite3", case_id)
    created = []
    try:
        detections = [dict(r) for r in conn.execute(
            "SELECT record_id, summary FROM v_latest_records WHERE evidence_status='detection_result' ORDER BY primary_timestamp_utc, record_id LIMIT 100")]
        if detections and "Detection results require analyst review" not in existing:
            f = add_finding(root, case_id, actor, candidate_payload(
                "Detection results require analyst review",
                f"{len(detections)} bounded detection-result records were observed. Detections are triage leads and do not establish compromise.",
                [r["record_id"] for r in detections], investigation_id=investigation_id))
            created.append(f["finding_id"])
        for event_id, (title, category, technique, technique_name) in EVENT_CATEGORIES.items():
            rows = [dict(r) for r in conn.execute(
                "SELECT record_id FROM v_latest_records WHERE event_id=? ORDER BY primary_timestamp_utc, record_id LIMIT 100", (event_id,))]
            if not rows or title in existing:
                continue
            f = add_finding(root, case_id, actor, candidate_payload(
                title,
                f"{len(rows)} normalized records with Windows event ID {event_id} were observed in the bounded candidate scan. This records {category}, not maliciousness, causation, authorization, or impact.",
                [r["record_id"] for r in rows], technique=technique, technique_name=technique_name,
                investigation_id=investigation_id))
            created.append(f["finding_id"])
    finally:
        conn.close()
    return {"case_id": case_id, "created_count": len(created), "finding_ids": created,
            "policy": "observations_only_no_ground_truth_access_no_automatic_promotion"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, required=True)
    ap.add_argument("--case-id", required=True)
    ap.add_argument("--actor", default="phase4j-candidate-generator")
    ap.add_argument("--investigation-id")
    args = ap.parse_args()
    try:
        result = generate(args.root, args.case_id, args.actor, args.investigation_id)
        print(json.dumps({"ok": True, "result": result}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": {"code": getattr(exc, "code", type(exc).__name__), "message": str(exc)}}, indent=2))
        return getattr(exc, "exit_code", 1)


if __name__ == "__main__":
    raise SystemExit(main())
