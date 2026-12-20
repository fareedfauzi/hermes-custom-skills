"""Optional authorized live validation for Phase 3C (set TI_LIVE_TESTS=1).

Read-only public/keyless or already-authorized provider requests only.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ti_lib.config import Redactor, Settings, load_env
from ti_lib.health import HealthTracker
from ti_lib.http import HttpExecutor
from ti_lib.providers import ADAPTERS
from ti_lib.registry import BY_ID
from ti_lib.schemas import normalize_entity

pytestmark = pytest.mark.skipif(os.environ.get("TI_LIVE_TESTS") != "1", reason="TI_LIVE_TESTS=1 not set")


@pytest.fixture
def live():
    env = load_env()
    cache = Path(os.environ.get("HERMES_TI_CACHE_DIR") or "/tmp/hermes-ti-phase3c-live")
    settings = Settings(cache_dir=cache, timeout=50.0, max_bytes=1_500_000, max_retries=1)
    red = Redactor(env)
    health = HealthTracker(settings, red)
    ex = HttpExecutor(settings, red, health=health)

    def run(pid, op, opts=None, entity=None):
        ad = ADAPTERS[pid](BY_ID[pid], env, settings, red, ex)
        ent = normalize_entity(entity) if entity else None
        req = ad.build_request(op, ent, opts or {})
        q = req.pop("query")
        req["provider"] = pid
        res = ex.request(**req)
        out = ad.parse_response(res, q)
        return out, res

    return run


def test_live_phase3c_adapters(live):
    out, res = live("orkl", "library_search", {"query": "Malaysia", "limit": 3})
    assert res.status == 200 and out["status"] in ("ok", "partial"), out.get("error")
    assert out["observations"]
    out, res = live("orkl", "ioc_lookup", {"value": "8.8.8.8", "limit": 3})
    assert res.status == 200 and out["observations"]
    out, res = live("orkl", "news_entries", {"limit": 3})
    assert res.status == 200 and out["observations"]
    out, res = live("malware_news", "latest", {"limit": 3})
    assert res.status == 200 and out["observations"]
    out, res = live("github", "repository_search", {"query": "malaysia cyber threat", "per_page": 2})
    # Keyless GitHub search shares a low unauthenticated IP quota; a 403 rate-limit is an explicit provider quota
    # limitation, not an adapter defect (other GitHub API operations and the rate_limit probe are checked next).
    if res.status == 403 and "rate limit" in (res.error or out.get("error") or "").lower():
        assert out.get("status") in ("quota_blocked", "permission_denied", "error", "partial")
    else:
        assert res.status == 200 and out["status"] in ("ok", "partial")
    out, res = live("github", "rate_limit")
    assert res.status == 200 and out["observations"]
    out, res = live("internet_archive", "search", {"query": "Malaysia cyber threat", "rows": 2})
    assert res.status == 200 and out["status"] in ("ok", "partial"), out.get("error")
    out, res = live("internet_archive", "wayback_availability", {"url": "https://example.com/"})
    assert res.status == 200 and out["observations"]
    out, res = live("offensive_ai_intel", "articles_rss", {"limit": 3})
    assert res.status == 200 and out["observations"]
    out, res = live("offensive_ai_intel", "ioc_feed", {"limit": 3})
    assert res.status == 200 and out["observations"]
    out, res = live("ioc_feed", "fetch_ioc_feed", {"preset": "feodo_tracker", "limit": 3})
    assert res.status == 200 and out["observations"]
    # Byte probe only; never persist downloaded article/feed content beyond the response object.
    out, res = live("feed", "fetch_feed", {"feed_url": "https://malware.news/latest.rss",
                                           "trusted_source": True, "limit": 2})
    assert res.status == 200 and out["observations"]
    out, res = live("article", "extract_article", {"article_url": "https://www.cisa.gov/topics/cybersecurity-best-practices",
                                                   "trusted_source": True})
    assert res.status == 200 and out["observations"]


def test_live_phase3c_knowledge(live):
    for opts in (
        {"source": "mitre_attack", "query": "T1059"},
        {"source": "malpedia", "query": "win.emotet"},
        {"source": "lolbas", "query": "certutil"},
        {"source": "gtfobins", "query": "python"},
        {"source": "loldrivers", "query": "Capcom"},
        {"source": "hijacklibs", "query": "tpsvc"},
        {"source": "sigmahq", "query": "proc_creation_win_powershell"},
        {"source": "yara_rules", "query": "malware"},
        {"source": "elastic_detection_rules", "query": "credential_access"},
        {"source": "splunk_security_content", "query": "credential_access"},
    ):
        out, res = live("knowledge", "lookup", opts)
        assert res.status == 200 and out["status"] in ("ok", "partial") and out["observations"], (opts, out.get("error"))


def test_live_phase3c_vt_feed_batch(live):
    out, res = live("virustotal", "feed_batch", {"feed_type": "urls", "limit": 2, "max_bytes": 250_000,
                                                 "max_decompressed_bytes": 1_500_000})
    assert res.status == 200 and out["status"] in ("ok", "partial"), out.get("error")
    meta = out["provider_meta"]
    assert meta.get("delta") is True and meta.get("no_storage") is True
    assert meta.get("feed_type") == "urls" and meta.get("batch_time")
    assert out["observations"]
    # ip_addresses feed entitlement is not granted for the current key: explicit permission gap.
    out2, res2 = live("virustotal", "feed_batch", {"feed_type": "ip_addresses", "limit": 1, "max_bytes": 65536})
    assert res2.status == 403
    assert out2["status"] in ("quota_blocked", "permission_denied", "error")
