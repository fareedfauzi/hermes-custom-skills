"""Optional live read-only Phase 3B source test. Run with TI_LIVE_TESTS=1."""
import json
import os
import subprocess
import sys

import pytest

from conftest import SCRIPTS

pytestmark = pytest.mark.skipif(os.environ.get("TI_LIVE_TESTS") != "1",
                                reason="set TI_LIVE_TESTS=1 for live read-only Phase 3B validation")


def test_live_phase3b_specialized_sources(tmp_path):
    plan = {
        "schema_version": "hermes-llm-plan/1.0",
        "plan_id": "plan_phase3b_live_smoke",
        "steps": [
            {"step_id": "rw", "providers": ["ransomware_live"], "entities": [],
             "operations": [{"provider": "ransomware_live", "operation": "stats"}]},
            {"step_id": "rl", "providers": ["ransomlook"], "entities": [],
             "operations": [{"provider": "ransomlook", "operation": "posts", "options": {"days": 1}}]},
            {"step_id": "kev", "providers": ["cisa_kev"], "entities": ["CVE-2024-3400"],
             "operations": [{"provider": "cisa_kev", "operation": "catalog", "entity": "CVE-2024-3400"}]},
            {"step_id": "nvd", "providers": ["nvd"], "entities": ["CVE-2024-3400"],
             "operations": [{"provider": "nvd", "operation": "cve_lookup", "entity": "CVE-2024-3400"}]},
            {"step_id": "osv", "providers": ["osv"], "entities": [],
             "operations": [{"provider": "osv", "operation": "query_package",
                             "options": {"ecosystem": "npm", "package": "event-stream", "version": "3.3.6"}}]},
            {"step_id": "oai", "providers": ["offensive_ai_intel"], "entities": [],
             "operations": [{"provider": "offensive_ai_intel", "operation": "overview",
                             "options": {"constraints": {"geography": ["Germany"], "temporal": {"year": 2026}}}}]},
            {"step_id": "tg", "providers": ["telegram_public"], "entities": [],
             "operations": [{"provider": "telegram_public", "operation": "channel_preview",
                             "options": {"channel": "CyberSecurityUpdates"}}]},
        ],
    }
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan))
    env = dict(os.environ)
    env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    out_file = tmp_path / "result.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "ti.py"), "acquire", "--plan-file", str(plan_file),
         "--max-pages", "1", "--no-cache", "--json", "--output", str(out_file)],
        capture_output=True, text=True, env=env, timeout=240,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(out_file.read_text())
    assert result["tasks_executed"] == 7
    assert result["stats"]["observations"] > 0
    assert all(r["status"] in ("ok", "partial") for r in result["provider_results"]), \
        [(r["provider"], r["status"], r.get("error")) for r in result["provider_results"]]
    by = {r["provider"]: r for r in result["provider_results"]}
    assert by["telegram_public"]["observations"]
    assert by["nvd"]["observations"] and by["offensive_ai_intel"]["observations"]
