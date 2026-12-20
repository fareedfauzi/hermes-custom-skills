"""Optional representative live read-only smoke tests. Run with TI_LIVE_TESTS=1."""
import json
import os
import subprocess
import sys

import pytest

from conftest import SCRIPTS
from ti_lib.config import load_env

pytestmark = pytest.mark.skipif(os.environ.get("TI_LIVE_TESTS") != "1",
                                reason="set TI_LIVE_TESTS=1 for representative read-only live probes")


def test_live_readonly_representative(tmp_path):
    env = dict(os.environ)
    env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    providers = ["virustotal", "etugen", "driftnet"]
    out = subprocess.run(
        [sys.executable, str(SCRIPTS / "ti.py"), "validate", "--live", "--json"] + providers,
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert out.returncode == 0, out.stderr
    payload = json.loads(out.stdout)
    assert payload["validated"] == 3
    for row in payload["results"]:
        assert row["status"] == "verified", row
        assert row["http"] == 200
        assert row["schema"] is not None
    # No loaded credential value may appear in CLI output.
    loaded = load_env()
    secrets = [v for k, v in loaded.items() if any(s in k.upper() for s in ("KEY", "TOKEN", "SECRET", "PASS")) and len(v) >= 6]
    combined = out.stdout + out.stderr
    for secret in secrets:
        assert secret not in combined
