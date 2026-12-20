"""Optional live read-only Phase 3A adapter test. Run with TI_LIVE_TESTS=1."""
import json
import os
import subprocess
import sys

import pytest

from conftest import SCRIPTS

pytestmark = pytest.mark.skipif(os.environ.get("TI_LIVE_TESTS") != "1",
                                reason="set TI_LIVE_TESTS=1 for live read-only adapter validation")


def test_live_adapter_acquisition(tmp_path):
    plan = {
        "schema_version": "hermes-llm-plan/1.0",
        "plan_id": "plan_phase3a_live_smoke",
        "steps": [
            {"step_id": "vt", "providers": ["virustotal"], "entities": [],
             "operations": [{"provider": "virustotal", "operation": "ip_report", "entity": "8.8.8.8"}]},
            {"step_id": "et", "providers": ["etugen"], "entities": [],
             "operations": [{"provider": "etugen", "operation": "host_context", "entity": "8.8.8.8"}]},
            {"step_id": "kt", "providers": ["kaspersky_tip"], "entities": [],
             "operations": [{"provider": "kaspersky_tip", "operation": "zonelookup", "entity": "8.8.8.8"}]},
            {"step_id": "otx", "providers": ["otx"], "entities": [],
             "operations": [{"provider": "otx", "operation": "indicator_general", "entity": "8.8.8.8"}]},
        ],
    }
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan))
    env = dict(os.environ)
    env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    out_file = tmp_path / "result.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "ti.py"), "acquire", "--plan-file", str(plan_file),
         "--no-cache", "--max-pages", "1", "--json", "--output", str(out_file)],
        capture_output=True, text=True, env=env, timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(out_file.read_text())
    assert result["tasks_executed"] == 4
    assert result["stats"]["observations"] > 0
    assert all(r["status"] == "ok" for r in result["provider_results"]), [r.get("error") for r in result["provider_results"]]
    assert "SYNTHETIC" not in proc.stdout
