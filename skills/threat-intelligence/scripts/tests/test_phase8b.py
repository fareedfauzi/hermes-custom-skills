"""Phase 8B — Final acceptance regression tests for confirmed fixes and acceptance invariants."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SCRIPT_DIR = Path(__file__).resolve().parents[1]
for p in (str(SCRIPT_DIR),):
    if p not in sys.path:
        sys.path.insert(0, p)

from ti_lib.config import Redactor, Settings
from ti_lib.extraction import safe_public_url
from ti_lib.health import HealthTracker
from ti_lib.http import HttpResult
from ti_lib.integration import _route_caps_cached
from ti_lib.exports import validate_exports
from ti_lib.reporting import build_report, export_report_bundle
from ti_lib.providers import ADAPTERS
from ti_lib.registry import PROVIDERS, BY_ID


def _result(provider="p", status=200, ok=True, **kw):
    return HttpResult(provider=provider, method="GET", url="https://api.example.test/x", status=status, ok=ok, **kw)


def test_health_404_bad_request_server_and_network_failures_do_not_poison_provider(tmp_path):
    settings = Settings(cache_dir=tmp_path / "cache")
    health = HealthTracker(settings, Redactor({}), path=tmp_path / "health.json")
    health.record_from_result("ransomware_live", _result("ransomware_live", 200, True))
    assert health.get("ransomware_live")["status"] == "verified"
    # Entity-not-found / validation errors / server or network failures are operation-level negatives, not provider incapability.
    health.record_from_result("ransomware_live", _result("ransomware_live", 404, False, error="Group not found"))
    assert health.get("ransomware_live")["status"] == "verified"
    health.record_from_result("ransomware_live", _result("ransomware_live", 400, False, error="bad request"))
    assert health.get("ransomware_live")["status"] == "verified"
    health.record_from_result("ransomware_live", _result("ransomware_live", 503, False, error="unavailable"))
    assert health.get("ransomware_live")["status"] == "verified"
    health.record_failure("ransomware_live", "network_error", "ReadTimeout")
    assert health.get("ransomware_live")["status"] == "verified"
    # Capability/auth/quota failures still update provider health as before.
    health.record_from_result("authp", _result("authp", 401, False, auth_failed=True, error="invalid key REDACTED"))
    assert health.get("authp")["status"] == "unsupported"
    health.record_from_result("quotap", _result("quotap", 429, False, rate_limited=True, retry_after=120))
    assert health.get("quotap")["status"] == "quota-blocked"
    health.record_from_result("permp", _result("permp", 403, False, permission_denied=True))
    assert health.get("permp")["status"] == "quota-blocked"
    health.record_from_result("okp", _result("okp", 200, True))
    assert health.get("okp")["status"] == "verified"


def test_redactor_safe_url_strips_userinfo_query_and_fragment():
    red = Redactor({"VIRUSTOTAL_API_KEY": "unit-test-secret-value-0123456789"})
    safe = red.safe_url("https://alice:SuperSecretPass@api.example.test:8443/v1/report?apikey=unit-test-secret-value-0123456789&x=1#frag")
    assert safe == "https://api.example.test:8443/v1/report"
    assert "SuperSecretPass" not in safe and "unit-test-secret-value" not in safe and "alice" not in safe
    # IPv6 literal host remains valid and no userinfo.
    assert red.safe_url("https://user:pw@[2001:db8::1]/path?q=secret") == "https://[2001:db8::1]/path"


def test_provider_registry_and_operation_inventory_invariants():
    assert len(PROVIDERS) == 57 and len(BY_ID) == 57 and len(ADAPTERS) == 57
    total_ops = 0
    allowed_status = {"verified", "documented", "unconfigured", "quota-blocked", "unsupported"}
    for p in PROVIDERS:
        pid = p["id"]
        assert pid in ADAPTERS, pid
        assert p.get("status") in allowed_status, (pid, p.get("status"))
        ops = ADAPTERS[pid].OPERATIONS or {}
        assert len(ops) == len(set(ops)), pid
        assert ops, f"provider {pid} has no operations"
        for op, meta in ops.items():
            assert isinstance(meta, dict)
            assert meta.get("method") in ("GET", "POST"), (pid, op, meta.get("method"))
            assert isinstance(meta.get("capabilities"), list)
        # Registry documents env variable names only, never credential values.
        auth = p.get("auth") or {}
        if isinstance(auth, dict) and auth.get("env"):
            assert auth["env"].isupper() and " " not in auth["env"]
        total_ops += len(ops)
    assert total_ops == 246


def test_url_safety_blocks_private_loopback_userinfo_and_bad_ports():
    for bad in ("http://localhost/", "http://127.0.0.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/",
                "https://user:pass@example.com/", "https://example.com:8080/", "file:///etc/passwd",
                "http://169.254.169.254/latest/meta-data/", "http://example.onion/", "http://10.0.0.5/"):
        with pytest.raises(ValueError):
            safe_public_url(bad)
    assert safe_public_url("https://example.com/public/path") == "https://example.com/public/path"


def test_integration_research_capability_routing_has_no_planner_nameerror():
    routed = _route_caps_cached({}, ["ioc_reputation", "url_scan_lookup"])
    assert routed["providers"], routed
    assert not any("planner_error" in str(b.get("reason")) for b in (routed.get("blocked") or []))
    routed2 = _route_caps_cached({}, ["campaign_research", "cti_report_matching", "threat_news", "research_archive"])
    assert routed2["providers"], routed2
    assert not any("planner_error" in str(b.get("reason")) for b in (routed2.get("blocked") or []))


def test_export_manifest_self_reference_and_research_formats(tmp_path):
    import sys as _sys
    from pathlib import Path as _Path
    tests_dir = str(_Path(__file__).resolve().parent)
    if tests_dir not in _sys.path:
        _sys.path.insert(0, tests_dir)
    from test_phase7 import add_claim, feat, add_features, make_ws
    ws = make_ws("Phase 8B export manifest test")
    ws.data["handling"]["tlp"] = "TLP:GREEN"
    c = add_claim(ws, "Validated observation for manifest export test", entity="manifest.example", tlp="TLP:GREEN")
    add_features(ws, [feat("infrastructure_network", "ioc_domain", "manifest.example", classification="observed",
                           claim_ids=[c["claim_id"]], context="manifest-ctx", method="exact", tlp="TLP:GREEN")])
    r = build_report(ws, "IOC infrastructure technical report", audience="tactical", include_detections=False)
    assert r["accepted"], r.get("errors")
    out = tmp_path / "export"
    man = export_report_bundle(ws, r["report"]["report_id"], str(out), formats="all")
    assert man["status"] == "valid"
    assert "fixtures" not in man["formats"]
    assert man["manifest_file"]["self_reference"] is True and man["manifest_file"]["excluded_from_hash"] is True
    assert all(f["path"] != "export_manifest.json" for f in man["files"])
    on_disk = json.loads((out / "export_manifest.json").read_text())
    assert on_disk["manifest_file"]["excluded_from_hash"] is True
    assert not any(f["path"] == "export_manifest.json" for f in on_disk["files"])
    validation = validate_exports(on_disk, str(out))
    assert validation["status"] == "valid", validation.get("errors")
