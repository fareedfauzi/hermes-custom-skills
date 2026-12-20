#!/usr/bin/env python3
"""Phase 4H static validation: 26 playbook files, catalog, conditions, tools, queries, pivots."""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "workflow"))
from normalization import sqlite_store
from parsers.registry import REGISTRY
import dfir_workflow as wf  # noqa: E402

ERRORS = []


def need(condition, message):
    if not condition:
        ERRORS.append(message)


catalog = json.loads((ROOT / "playbooks" / "catalog.json").read_text(encoding="utf-8"))
manual = json.loads((ROOT / "scripts" / "execution" / "manual_only_tools.json").read_text(encoding="utf-8"))
manual_ids = {t["tool_id"] for t in manual["tools"]}
exec_catalog = json.loads((ROOT / "scripts" / "execution" / "tool_catalog.json").read_text(encoding="utf-8"))
exec_by_id = {t["tool_id"]: t for t in exec_catalog["tools"]}
statuses = {"DOCUMENTED", "ROUTING_VALIDATED", "PARTIALLY_AUTOMATED", "WORKFLOW_VALIDATED", "BLOCKED"}
required_sections = [
    "## 1. Objectives and Activation Criteria",
    "## 2. Required and Optional Evidence",
    "## 3. Artifact Discovery and Evidence Availability Checks",
    "## 4. Validated Tool Selection and Execution Sequence",
    "## 5. Normalization and Query Procedures",
    "## 6. Expected Forensic Observations",
    "## 7. Investigation Hypotheses and Decision Branches",
    "## 8. Cross-Artifact Pivots and Corroboration Requirements",
    "## 9. Alternative Explanations and False Positives",
    "## 10. Missing Evidence and Capability Limitations",
    "## 11. Manual GUI Investigation Recommendations",
    "## 12. Completion and Escalation Criteria",
]

need(catalog.get("schema_version") == "1.0", "catalog schema_version must be 1.0")
need(catalog.get("playbook_count") == 26, "catalog playbook_count must be 26")
need(len(catalog.get("playbooks", [])) == 26, "catalog must contain 26 playbooks")
need(set(catalog.get("status_definitions", {})) == statuses, "status definitions must include all five labels")
classes = catalog.get("evidence_classes", {})
class_names = set(classes)
ids = {p["id"] for p in catalog["playbooks"]}
need(len(ids) == 26, "playbook ids must be unique")
need({p["number"] for p in catalog["playbooks"]} == set(range(1, 27)), "playbook numbers must be 1..26")
need([p["number"] for p in catalog["playbooks"]] == sorted(p["number"] for p in catalog["playbooks"]), "catalog order must be 1..26")

for pb in catalog["playbooks"]:
    pid = pb["id"]
    need(pb["automation_status"] in statuses, f"{pid}: invalid automation status")
    need(pb["file"] == f"{pid}.md", f"{pid}: file name mismatch")
    md = ROOT / "playbooks" / pb["file"]
    need(md.is_file(), f"{pid}: missing markdown file")
    if md.is_file():
        text = md.read_text(encoding="utf-8")
        for heading in required_sections:
            need(heading in text, f"{pid}: missing section {heading}")
        need("RR-001" in text and "TS-001" in text, f"{pid}: missing reasoning/timestamp guardrails")
        need("not proof of compromise" in text, f"{pid}: missing non-proof warning")
        need("MANUAL_ONLY" in text and "not completed analysis" in text, f"{pid}: missing manual distinction")
        need("Phase 4I" in text, f"{pid}: missing correlation/future boundary")
    need(bool(pb.get("objectives")) and bool(pb.get("activation_criteria")), f"{pid}: missing objectives/activation")
    for key in ("required_evidence_classes", "optional_evidence_classes"):
        for c in pb.get(key, []):
            need(c in class_names, f"{pid}: unknown evidence class {c}")
    need(bool(pb.get("required_evidence_classes")), f"{pid}: no required evidence class")
    for c in pb.get("required_evidence_classes", []):
        need(c not in pb.get("optional_evidence_classes", []), f"{pid}: class both required and optional: {c}")
    for key in ("availability_checks", "expected_observations", "hypotheses", "decision_branches",
                "corroboration_requirements", "alternative_explanations", "false_positives",
                "missing_evidence_limitations", "completion_criteria", "escalation_criteria"):
        need(isinstance(pb.get(key), list) and len(pb.get(key)) >= 1, f"{pid}: missing/empty {key}")
    for key in ("hypotheses", "expected_observations", "alternative_explanations", "completion_criteria", "escalation_criteria"):
        for item in pb.get(key, []):
            need("confirmed_finding" not in str(item).lower() or "never" in str(item).lower() or "without" in str(item).lower(),
                 f"{pid}: {key} overclaims confirmed_finding: {item}")
    steps = pb.get("steps", [])
    need(bool(steps), f"{pid}: no steps")
    step_ids = [s.get("id") for s in steps]
    need(len(step_ids) == len(set(step_ids)), f"{pid}: duplicate step ids")
    for s in steps:
        sid = s.get("id")
        kind = s.get("kind")
        need(kind in ("tool", "query", "manual", "blocked"), f"{pid}/{sid}: invalid kind")
        need(s.get("when", "always"), f"{pid}/{sid}: missing when")
        need("required" in s, f"{pid}/{sid}: missing required flag")
        if kind == "tool":
            tool = s.get("tool_id")
            entry = exec_by_id.get(tool)
            need(entry is not None, f"{pid}/{sid}: tool not in execution catalog: {tool}")
            need(entry is not None and entry.get("execution_status") == "PROCESSING_VALIDATED" and entry.get("adapter_available"),
                 f"{pid}/{sid}: automated step uses non-processing-validated adapter: {tool}")
            reg = REGISTRY.get(tool)
            need(reg is not None and reg.validation_status == "fixture_validated" and reg.support_status == "supported",
                 f"{pid}/{sid}: automated step uses unsupported/non-fixture-validated parser: {tool}")
            need(s.get("evidence_class") in class_names, f"{pid}/{sid}: unknown evidence class")
        elif kind == "manual":
            need(s.get("manual_tool_id") in manual_ids, f"{pid}/{sid}: manual tool is not MANUAL_ONLY inventory")
            need(s.get("required") is False, f"{pid}/{sid}: manual steps must not be required automation")
        elif kind == "blocked":
            need(bool(s.get("reason")) and bool(s.get("detail")), f"{pid}/{sid}: blocked step needs reason/detail")
            if s.get("evidence_class"):
                need(s["evidence_class"] in class_names, f"{pid}/{sid}: unknown evidence class")
        elif kind == "query":
            need(s.get("view") in sqlite_store.QUERY_VIEWS, f"{pid}/{sid}: invalid query view")
            need(s.get("operation") in ("query", "aggregate"), f"{pid}/{sid}: invalid query operation")
            limit = s.get("limit")
            need(isinstance(limit, int) and 1 <= limit <= 1000, f"{pid}/{sid}: query limit out of bounds")
            if s.get("operation") == "aggregate":
                need(s.get("group_by") in sqlite_store.FILTER_FIELDS, f"{pid}/{sid}: invalid aggregate group_by")
                need(isinstance(limit, int) and 1 <= limit <= 500, f"{pid}/{sid}: aggregate limit out of bounds")
            for f in s.get("filters", []):
                need(isinstance(f, dict) and f.get("field") in sqlite_store.FILTER_FIELDS, f"{pid}/{sid}: invalid filter field")
                need(f.get("op", "eq") in {"eq", "ne", "gte", "lte", "contains", "prefix", "in"}, f"{pid}/{sid}: invalid filter op")
    for piv in pb.get("pivots", []):
        need(piv.get("to_playbook") in ids, f"{pid}: pivot target missing: {piv.get('to_playbook')}")
        need(piv.get("to_playbook") != pid, f"{pid}: self pivot")
        need(bool(piv.get("trigger")) and bool(piv.get("reason")), f"{pid}: pivot needs trigger/reason")
    need(bool(pb.get("pivots")), f"{pid}: no pivots")
    for m in pb.get("manual_recommendations", []):
        need(m.get("tool_id") in manual_ids, f"{pid}: manual recommendation not MANUAL_ONLY: {m.get('tool_id')}")
        need(bool(m.get("note")), f"{pid}: manual recommendation note missing")
    # routing validation for sample objective
    matches = wf.match_playbooks(pb["sample_objective"], catalog, 3)
    need(bool(matches) and matches[0]["playbook_id"] == pid, f"{pid}: sample objective routes to {matches[0]['playbook_id'] if matches else None}")
    if matches and len(matches) > 1:
        # sample objectives must not tie with another playbook
        need(matches[0]["score"] > matches[1]["score"], f"{pid}: ambiguous top routing score tie")
    # condition parse/eval with synthetic all-present context
    dummy = {
        "present_classes": {c: ["E-001"] for c in class_names},
        "steps": {sid: {"id": sid, "status": "completed"} for sid in step_ids},
        "counts": {"latest": 1, "detections": 1},
    }
    for s in steps:
        try:
            wf._eval_condition(s.get("when", "always"), dummy)
            # also evaluate with empty context to ensure syntactically safe false/true paths
            wf._eval_condition(s.get("when", "always"), {"present_classes": {}, "steps": {}, "counts": {}})
        except Exception as exc:
            need(False, f"{pid}/{s.get('id')}: invalid condition {s.get('when')}: {exc}")
    # required/optional availability coverage
    need(pb["automation_status"] != "WORKFLOW_VALIDATED" or any(s["kind"] == "tool" for s in steps),
         f"{pid}: WORKFLOW_VALIDATED needs automated tool steps")

# status distribution and key coverage
counts = Counter(p["automation_status"] for p in catalog["playbooks"])
need(sum(counts.values()) == 26, "status counts must sum to 26")
need(counts["WORKFLOW_VALIDATED"] >= 1, "at least one playbook must be workflow validated")
need(counts["PARTIALLY_AUTOMATED"] >= 1, "partially automated status must be used")
# Phase 5D reconciliation: memory and disk playbooks were upgraded after Phase 5C.2 validated their capabilities.
need(counts["BLOCKED"] == 0, "no playbook should remain BLOCKED after Phase 5D capability reconciliation")
need(counts["ROUTING_VALIDATED"] >= 1, "routing validated status must be used")

# documentation/index lightweight consistency
index = (ROOT / "references" / "playbook-index.md").read_text(encoding="utf-8")
for pb in catalog["playbooks"]:
    need(pb["file"] in index, f"playbook-index missing {pb['file']}")
    need(f"`{pb['id']}`" in index, f"playbook-index missing id {pb['id']}")
need("Workflow Validated" in index or "WORKFLOW_VALIDATED" in index, "playbook-index missing status definitions")
need("Phase 4H" in index, "playbook-index missing Phase 4H status")

if ERRORS:
    for e in ERRORS:
        print("FAIL:", e)
    print(f"FAIL: {len(ERRORS)} Phase 4H playbook validation errors")
    raise SystemExit(1)
print(json.dumps({"playbooks": len(catalog["playbooks"]), "statuses": counts,
                  "automated_tool_steps": sum(1 for p in catalog["playbooks"] for s in p["steps"] if s["kind"] == "tool"),
                  "query_steps": sum(1 for p in catalog["playbooks"] for s in p["steps"] if s["kind"] == "query"),
                  "manual_steps": sum(1 for p in catalog["playbooks"] for s in p["steps"] if s["kind"] == "manual"),
                  "blocked_steps": sum(1 for p in catalog["playbooks"] for s in p["steps"] if s["kind"] == "blocked")}, indent=2))
print("PASS: Phase 4H playbook static validation")
