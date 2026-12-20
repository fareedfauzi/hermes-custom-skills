#!/usr/bin/env python3
"""Static validation for Phase 4J benchmark contracts and docs."""
from __future__ import annotations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AUD = Path("/root/dfir-audit")
errors = []

def req(cond, msg):
    if not cond: errors.append(msg)

manifest = json.loads((ROOT / "benchmarks/phase4j/dataset-manifest.json").read_text())
scenarios = json.loads((ROOT / "benchmarks/phase4j/scenarios.json").read_text())
req(manifest.get("schema") == "windows-dfir.phase4j-dataset-manifest.v1", "dataset schema")
req(len(scenarios.get("scenarios", [])) >= 5, "at least five scenarios")
req(scenarios.get("ground_truth_available_to_runner") is False, "runner must be blind")
ids = [x["scenario_id"] for x in scenarios["scenarios"]]
req(len(ids) == len(set(ids)), "unique scenario ids")
for sc in scenarios["scenarios"]:
    req(sc.get("objective") and sc.get("playbook") and sc.get("evidence"), f"complete scenario {sc.get('scenario_id')}")
    req(not any("expected" in k or "truth" in k or "technique" in k for k in sc), f"no truth in runner scenario {sc.get('scenario_id')}")
for sid in ids:
    p = AUD / "phase4j-labels" / f"{sid}.labels.json"
    req(p.is_file(), f"label file exists {sid}")
    if p.is_file():
        lab = json.loads(p.read_text())
        req(lab.get("label_visibility") == "scorer_only_not_deployed_to_windows", f"label isolation {sid}")
text = (ROOT / "benchmarks/phase4j/phase4j_candidates.py").read_text()
req("phase4j-labels" not in text and ".labels.json" not in text, "candidate generator cannot reference scorer label paths")
req("observations_only_no_ground_truth_access_no_automatic_promotion" in text, "candidate policy")
rep = (ROOT / "scripts/reporting/reporting.py").read_text()
req("_csv_safe" in rep and "_md_data_safe" in rep, "report injection controls")
req("relative_to(reports_root)" in rep, "report path confinement")
wf = (ROOT / "scripts/workflow/dfir_workflow.py").read_text()
req("required_skipped" in wf and "missing_required_classes" in wf, "workflow completion correction")
print("PASS: Phase 4J static validation" if not errors else "FAIL: " + "; ".join(errors))
raise SystemExit(0 if not errors else 1)
