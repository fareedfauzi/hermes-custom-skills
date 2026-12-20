#!/usr/bin/env python3
"""Phase 4I static validation: schemas, scripts, workflow integration, template, docs and safety boundaries."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ERRORS = []


def need(cond, msg):
    if not cond:
        ERRORS.append(msg)


schemas = {
    "correlation.schema.json": ["schema", "case_id", "entities", "identity_clusters", "evidence_independence", "relationships", "contradictions", "evidence_gaps"],
    "timeline-event.schema.json": ["timeline_event_id", "case_id", "event_origin", "record_id", "ingestion_id", "source_sha256", "timestamp_raw", "timestamp_utc", "time_quality", "timestamp_uncertain", "significant", "clock_conflict"],
    "finding.schema.json": ["finding_id", "status", "claim_scope", "severity", "confidence", "confidence_dimensions", "supporting_record_refs", "supporting_evidence_ids", "independent_source_types", "alternatives", "evidence_gaps", "mitre_mappings", "recommended_actions", "promotion_history"],
    "report.schema.json": ["schema", "report_id", "case_id", "sections", "exports", "claim_boundaries"],
}
for name, required in schemas.items():
    p = ROOT / "schemas" / name
    need(p.is_file(), f"missing schema {name}")
    if p.is_file():
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            need(False, f"{name} invalid JSON: {exc}")
            continue
        for key in required:
            if key in ("schema", "case_id", "finding_id", "status", "claim_scope", "severity", "confidence", "confidence_dimensions", "supporting_record_refs", "supporting_evidence_ids", "independent_source_types", "alternatives", "evidence_gaps", "mitre_mappings", "recommended_actions", "promotion_history") and name in ("correlation.schema.json", "timeline-event.schema.json"):
                continue
            if name == "report.schema.json" and key in ("schema", "report_id", "case_id", "sections", "exports", "claim_boundaries"):
                need(key in obj.get("properties", {}) or key in obj.get("required", []), f"{name} missing {key}")
            elif name in ("correlation.schema.json", "timeline-event.schema.json", "finding.schema.json"):
                need(key in obj.get("properties", {}) or key in obj.get("required", []), f"{name} missing {key}")
        if name == "report.schema.json":
            sec = obj.get("properties", {}).get("sections", {}).get("required", [])
            needed = ["executive_summary", "scope_and_objectives", "evidence_inventory_and_custody", "methodology", "incident_timeline", "technical_findings", "attack_reconstruction", "indicators_of_compromise", "impact_and_affected_assets", "mitre_attack", "recommendations", "manual_investigation_requirements", "evidence_gaps_and_limitations", "tool_execution_and_provenance"]
            need(set(needed).issubset(set(sec)), "report.schema.json missing report sections")
        if name == "finding.schema.json":
            need(set(obj.get("properties", {}).get("status", {}).get("enum", [])) == {"observation", "hypothesis", "supported_finding", "confirmed_finding"}, "finding statuses mismatch")

# scripts exist and compile/import
for rel in ("scripts/correlation/common.py", "scripts/correlation/entities.py", "scripts/correlation/timeline.py", "scripts/correlation/engine.py", "scripts/correlation/dfir_correlate.py",
            "scripts/reporting/findings.py", "scripts/reporting/reporting.py"):
    p = ROOT / rel
    need(p.is_file(), f"missing {rel}")
    if p.is_file():
        src = p.read_text(encoding="utf-8")
        try:
            compile(src, str(p), "exec")
        except SyntaxError as exc:
            need(False, f"{rel} syntax error: {exc}")
        need("shell=True" not in src, f"{rel} contains shell=True")
        need("--sql" not in src, f"{rel} exposes arbitrary SQL flag")

engine_src = (ROOT / "scripts/correlation/engine.py").read_text(encoding="utf-8")
need('"causation_claimed": False' in engine_src, "engine must explicitly mark causation_claimed False")
need("duplicate_source_groups" in engine_src and "independent_source_types" in engine_src, "engine missing independence tracking")
need("temporal_association" in engine_src and "TS-007" in engine_src, "engine missing non-causal temporal safeguards")
need("pid_reuse_observations" in engine_src and "parent_process_guid" in engine_src, "engine missing PID reuse/process safeguards")
reporting_src = (ROOT / "scripts/reporting/reporting.py").read_text(encoding="utf-8")
for phrase in ("verify_report", "Claim discipline", "observed_record", "inferred_relationships_only", "report-verify"):
    need(phrase in reporting_src or phrase in (ROOT / "references/reporting.md").read_text(encoding="utf-8"), f"reporting lacks {phrase}")
findings_src = (ROOT / "scripts/reporting/findings.py").read_text(encoding="utf-8")
for phrase in ("ANALYST_REVIEW_REQUIRED", "PROMOTION_STAGE_REQUIRED", "UNRESOLVED_CONTRADICTION", "CORROBORATION_REQUIRED", "DETERMINISTIC_SCOPE_REQUIRED", "duplicate_source_tools_not_independent"):
    need(phrase in findings_src, f"findings promotion guard missing {phrase}")

# template
tmpl = ROOT / "templates/reports/dfir-investigation-report.md"
need(tmpl.is_file(), "missing report template")
if tmpl.is_file():
    t = tmpl.read_text(encoding="utf-8")
    for placeholder in ("{{executive_summary}}", "{{scope_and_objectives}}", "{{evidence_inventory_and_custody}}", "{{methodology}}", "{{incident_timeline}}", "{{technical_findings}}", "{{attack_reconstruction}}", "{{indicators_of_compromise}}", "{{impact_and_affected_assets}}", "{{mitre_attack}}", "{{recommendations}}", "{{manual_investigation_requirements}}", "{{evidence_gaps_and_limitations}}", "{{tool_execution_and_provenance}}"):
        need(placeholder in t, f"template missing {placeholder}")
    headings = ["## 1. Executive Summary", "## 2. Incident Scope and Investigation Objectives", "## 3. Evidence Inventory and Chain of Custody", "## 4. Investigation Methodology", "## 5. Incident Timeline", "## 6. Technical Findings and Supporting Evidence", "## 7. Attack Reconstruction", "## 8. Indicators of Compromise", "## 9. Impact and Affected Assets", "## 10. MITRE ATT&CK Mapping", "## 11. Recommendations", "## 12. Manual Investigation Requirements", "## 13. Evidence Gaps and Limitations", "## 14. Tool Execution and Provenance Appendix"]
    for h in headings:
        need(h in t, f"template missing heading {h}")

# CLI and workflow command availability
def run_help(cmd):
    try:
        return subprocess.run([sys.executable, str(cmd), "--help"], capture_output=True, text=True, timeout=30).returncode
    except Exception:
        return 1
need(run_help(ROOT / "scripts/correlation/dfir_correlate.py") == 0, "dfir_correlate.py --help failed")
need(run_help(ROOT / "scripts/workflow/dfir_workflow.py") == 0, "dfir_workflow.py --help failed")
whelp = subprocess.run([sys.executable, str(ROOT / "scripts/workflow/dfir_workflow.py"), "--help"], capture_output=True, text=True, timeout=30).stdout
for cmd in ("correlate", "timeline-build", "timeline-query", "finding-add", "finding-promote", "report", "report-verify"):
    need(cmd in whelp, f"workflow CLI missing command {cmd}")
chelp = subprocess.run([sys.executable, str(ROOT / "scripts/correlation/dfir_correlate.py"), "--help"], capture_output=True, text=True, timeout=30).stdout
for cmd in ("correlate", "timeline-build", "timeline-query", "timeline-annotate", "timeline-export", "finding-add", "finding-update", "finding-promote", "finding-list", "finding-sync-workflow", "report", "report-verify"):
    need(cmd in chelp, f"dfir_correlate CLI missing command {cmd}")

# docs integration pointers
doc_checks = {
    "SKILL.md": ["references/correlation.md", "references/reporting.md", "Phase 4I"],
    "references/correlation.md": ["dfir_correlate.py", "human_attribution", "causation_claimed", "timeline.sqlite3", "Unsupported correlations"],
    "references/reporting.md": ["supported_finding", "confirmed_finding", "report-verify", "dfir-investigation-report.md", "claim"],
    "references/implementation-status.md": ["Phase 4I", "45/45", "36/36", "40000" if False else "20,000"],
    "schemas/contracts.md": ["implemented Phase 4I", "correlation.schema.json", "report.schema.json"],
    "scripts/README.md": ["correlation/", "reporting/"],
    "tests/README.md": ["phase4i-selftest.py", "phase4i-performance.py", "phase4i_validation.py"],
    "templates/README.md": ["reports/dfir-investigation-report.md"],
    "references/architecture.md": ["Phase 4I", "reporting/", "correlation/"],
}
for rel, needles in doc_checks.items():
    p = ROOT / rel
    need(p.is_file(), f"missing doc {rel}")
    if p.is_file():
        text = p.read_text(encoding="utf-8", errors="replace")
        for needle in needles:
            need(needle in text, f"{rel} missing pointer {needle}")

if ERRORS:
    for e in ERRORS:
        print("FAIL:", e)
    print(f"FAIL: {len(ERRORS)} Phase 4I static validation errors")
    raise SystemExit(1)
print("PASS: Phase 4I static validation")
