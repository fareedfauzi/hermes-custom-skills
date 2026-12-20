#!/usr/bin/env python3
"""Phase 4F.1/4F.2 static validation of expansion framework artifacts and results."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
AUD = Path("/root/dfir-audit")
errors = []
def need(c, m):
    if not c: errors.append(m)
v = json.load(open(AUD / "windows-dfir-execution-validation.json"))
m = json.load(open(AUD / "windows-dfir-tool-execution-matrix.json"))
c = json.load(open(ROOT / "scripts/execution/tool_catalog.json"))
manual = json.load(open(ROOT / "scripts/execution/manual_only_tools.json"))
need(v["summary"]["all_passed"] is True, "execution validation not all passed")
need(v["summary"]["expansion_selftest_passed"] == v["summary"]["expansion_selftest_total"] == 41, "expansion selftest mismatch")
need(v["summary"]["regression_selftest_passed"] == v["summary"]["regression_selftest_total"] == 41, "regression selftest mismatch")
need(v["summary"]["schema_passed"] == v["summary"]["schema_records_validated"] >= 30, "schema validation count")
# Historical Phase 4F matrix remains an immutable baseline; Phase 5C updates current active counts in catalog.
need(m["summary"]["tool_count"] == 108 and m["summary"]["adapter_count"] == 31 and m["summary"]["processing_validated"] == 27, "historical Phase 4F matrix summary mismatch")
need(m["summary"]["manual_only"] == 27 and m["summary"]["automation_candidates_after_phase4f1"] == 66, "historical manual-only/automation count mismatch")
need(m["summary"]["adapter_defined_not_processing_validated"] == 4, "historical unvalidated adapter count mismatch")
need(sum(m["summary"]["execution_status_counts"].values()) == 108, "historical execution status counts do not total 108")
need(manual["tool_count"] == 27, "manual_only_tools.json count mismatch")
need(c["tool_count"] == 108 and c["artifact_count"] == 137, "catalog record/artifact count mismatch")
need(c.get("historical_tool_count") == 108 and c.get("active_tool_count") == 100 and c.get("excluded_tool_count") == 8, "catalog historical/active counts mismatch")
wela = next(t for t in c["tools"] if t["tool_id"] == "wela")
need(wela.get("execution_status") == "USER_EXCLUDED" and wela.get("manual_only") is False and wela.get("adapter_available") is False, "WELA exclusion metadata missing")
current_adapters = sum(1 for t in c["tools"] if t.get("adapter_available"))
current_processing = sum(1 for t in c["tools"] if t.get("execution_status") == "PROCESSING_VALIDATED")
current_manual = sum(1 for t in c["tools"] if t.get("manual_only"))
need(current_adapters == 35 and current_processing == 35 and current_manual == 27, f"current catalog counts stale: adapters={current_adapters} processing={current_processing} manual={current_manual}")
for f in ["scripts/execution/dfir_exec.py", "scripts/execution/adapters.py", "scripts/execution/dfir_remote.py",
          "scripts/execution/tool_catalog.json", "scripts/execution/manual_only_tools.json",
          "references/execution-framework.md", "references/manual-only-tools.md",
          "schemas/execution-job.schema.json", "schemas/execution-result.schema.json",
          "tests/execution-selftest.py", "tests/execution-expansion-selftest.py"]:
    need((ROOT / f).is_file(), "missing " + f)
src = (ROOT / "scripts/execution/dfir_exec.py").read_text()
need("shell=True" not in src, "shell=True present in dfir_exec.py")
need("shell=False" in src, "shell=False not present in dfir_exec.py")
need("--exe" not in src and "'--argv'" not in src, "arbitrary executable/argv surface suspected")
need("MANUAL_ONLY" in src, "manual-only rejection missing in engine")
sk = (ROOT / "SKILL.md").read_text()
need("references/execution-framework.md" in sk, "SKILL missing execution-framework pointer")
need("references/manual-only-tools.md" in sk, "SKILL missing manual-only pointer")
need("Phase 4F" in sk, "SKILL missing Phase 4F status")
need(sum(1 for p in (ROOT / "references/tools").rglob("*.md") if "MANUAL_ONLY" in p.read_text(errors="replace")) >= 27, "manual-only cards not updated")
print(f"exp_selftest={v['summary']['expansion_selftest_passed']}/{v['summary']['expansion_selftest_total']} reg_selftest={v['summary']['regression_selftest_passed']}/{v['summary']['regression_selftest_total']} schema={v['summary']['schema_passed']}/{v['summary']['schema_records_validated']} static_transport={v['summary']['static_passed']}/{v['summary']['static_and_transport_checks']} tools={m['summary']['tool_count']} adapters={m['summary']['adapter_count']} processing={m['summary']['processing_validated']} manual={m['summary']['manual_only']}")
if errors:
    print("\n".join("FAIL: " + e for e in errors)); sys.exit(1)
print("PASS: Phase 4F.1/4F.2 execution static validation")
