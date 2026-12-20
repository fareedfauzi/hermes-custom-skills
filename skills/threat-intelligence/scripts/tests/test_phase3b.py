import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES, SCRIPTS
from ti_lib.acquisition import AcquisitionEngine, prepare_plan
from ti_lib.cache import TempCache
from ti_lib.config import Redactor, Settings
from ti_lib.health import HealthTracker
from ti_lib.http import HttpResult
from ti_lib.planner import (CAPABILITY_DESCRIPTIONS, INTENT_DEFINITIONS, PROFILES,
                            PROVIDER_CAPABILITY_TAGS, build_plan, resolve_profile,
                            route_providers_for_capabilities)
from ti_lib.providers import ADAPTERS, DEFERRED_TO_3B_3C, adapter_operations
from ti_lib.registry import BY_ID, PROVIDERS
from ti_lib.schemas import normalize_entity, validate_observation, validate_provider_result

TEST_SECRET = "PHASE3B_DUMMY_SECRET_987654"
PHASE3B_ADAPTERS = {
    "ransomware_live", "ransomlook", "cisa_kev", "nvd", "osv", "ghsa", "openssf_malicious",
    "msrc", "openphish", "phishtank", "offensive_ai_intel", "telegram_public", "discord_authorized",
}


def make_env():
    env = {}
    for p in PROVIDERS:
        a = p.get("auth") or {}
        for n in ([a.get("env")] if a.get("env") else []) + list((a.get("query_env") or {}).values()):
            if n:
                env[n] = TEST_SECRET
    env["DISCORD_TI_BOT_TOKEN"] = TEST_SECRET
    env["DISCORD_TI_CHANNEL_IDS"] = "123456789012345678"
    env["GITHUB_TOKEN"] = "INVALID_GITHUB_TOKEN_MUST_NOT_BE_USED"
    return env


@pytest.fixture
def env():
    return make_env()


@pytest.fixture
def settings(tmp_path):
    return Settings(cache_dir=tmp_path / "cache", max_pages=2, page_limit=50, timeout=8.0, cache_ttl=300)


@pytest.fixture
def fixtures():
    return json.loads((FIXTURES / "phase3b_fixtures.json").read_text())


def _ok(payload, provider="test", status=200, headers=None, truncated=False, content_type="application/json"):
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return HttpResult(provider=provider, method="GET", url="https://example.invalid/path", status=status,
                      ok=200 <= status < 300, content_type=content_type, bytes_read=len(raw),
                      truncated=truncated, text=raw, json_data=payload if isinstance(payload, (dict, list)) else None,
                      headers=headers or {})


def _adapter(pid, env, settings, redactor=None):
    return ADAPTERS[pid](BY_ID[pid], env, settings, redactor or Redactor(env, extra_secrets=[TEST_SECRET]), None)


def test_phase3b_adapters_registered_and_complete(env, settings):
    assert PHASE3B_ADAPTERS <= set(ADAPTERS)
    assert not (PHASE3B_ADAPTERS & DEFERRED_TO_3B_3C)
    assert "ransomware_live" not in DEFERRED_TO_3B_3C and "ransomlook" not in DEFERRED_TO_3B_3C
    # Phase 3C promoted all previously deferred adapters.
    assert DEFERRED_TO_3B_3C == set()
    assert len(ADAPTERS) == 57 and len(PROVIDERS) == 57
    assert len(ADAPTERS["ransomware_live"].OPERATIONS) >= 17
    assert len(ADAPTERS["ransomlook"].OPERATIONS) >= 7
    for pid in PHASE3B_ADAPTERS:
        assert BY_ID[pid]["docs"].startswith("http")
        ops = adapter_operations(pid)
        assert ops and all(o["operation"] for o in ops)
        for op in ops:
            assert not any(w in op["operation"].lower() for w in
                           ("submit", "upload", "delete", "create", "write", "post_message", "join"))
    # Every intent capability is covered by at least one provider tag; every provider is tagged.
    all_caps = set()
    for d in INTENT_DEFINITIONS.values():
        all_caps.update(d["capabilities"])
    tag_caps = set().union(*PROVIDER_CAPABILITY_TAGS.values())
    assert all_caps <= tag_caps
    assert all_caps <= set(CAPABILITY_DESCRIPTIONS)
    for p in PROVIDERS:
        assert set(PROVIDER_CAPABILITY_TAGS.get(p["id"], set())), p["id"]
    # New specialized capabilities are present.
    for cap in ("credential_exposure_intel", "infostealer_intel", "initial_access_broker_intel",
                "supply_chain_intel", "malicious_package_intel", "financial_crime_intel", "hacktivism_intel",
                "cloud_security_intel", "identity_security_intel", "mobile_security_intel", "ics_ot_intel",
                "vendor_advisory_intel"):
        assert cap in CAPABILITY_DESCRIPTIONS


def test_phase3b_fixture_validation(env, settings, fixtures):
    assert {e["provider"] for e in fixtures} == PHASE3B_ADAPTERS
    redactor = Redactor(env, extra_secrets=[TEST_SECRET, "SYNTHETIC_SECRET_VALUE", "INVALID_GITHUB_TOKEN_MUST_NOT_BE_USED"])
    for e in fixtures:
        pid, op = e["provider"], e["operation"]
        adapter = _adapter(pid, env, settings, redactor)
        ent = normalize_entity(e["entity"]) if e.get("entity") else None
        opts = copy.deepcopy(e.get("options") or {})
        req = adapter.build_request(op, ent, opts)
        q = req.get("query") or adapter.make_provider_query(op, ent, opts)
        out = adapter.parse_response(_ok(e["payload"], provider=pid), q)
        assert validate_provider_result(out) == [], (pid, op, validate_provider_result(out))
        assert out["status"] in ("ok", "partial"), (pid, op, out.get("error"))
        if e.get("expect_obs", True):
            assert out["observations"], (pid, op)
        for o in out["observations"]:
            assert validate_observation(o) == [], (pid, op, validate_observation(o))
            assert o["provider"] == pid and o["evidence_refs"]
        for r in out["relationships"]:
            assert r["provider"] == pid and r["evidence_refs"]
        txt = json.dumps(out)
        assert "SYNTHETIC_SECRET_VALUE" not in txt
        assert TEST_SECRET not in txt and "INVALID_GITHUB_TOKEN_MUST_NOT_BE_USED" not in txt
    # Victim infostealer raw value / client email must not be emitted; presence metadata retained.
    live = _adapter("ransomware_live", env, settings, redactor)
    ent = None
    q = live.make_provider_query("victims_recent", ent, {"order": "discovered"})
    rec = next(e for e in fixtures if e["provider"] == "ransomware_live" and e["operation"] == "victims_recent")
    out = live.parse_response(_ok(rec["payload"], provider="ransomware_live"), q)
    victim = next(o for o in out["observations"] if o["attribute"] == "ransomware_victim_claim")
    assert victim["observation_type"] == "criminal_claim"
    assert victim["value"]["infostealer_present"] is True
    assert "SYNTHETIC_SECRET_VALUE" not in json.dumps(victim)
    assert out["relationships"] and out["relationships"][0]["relation"] == "claims_victim"


def test_phase3b_query_translation_and_filters(env, settings):
    red = Redactor(env, extra_secrets=[TEST_SECRET, "INVALID_GITHUB_TOKEN_MUST_NOT_BE_USED"])
    def ad(pid):
        return _adapter(pid, env, settings, red)
    # Ransomware.live
    rw = ad("ransomware_live")
    q = rw.make_provider_query("victims_search", None, {"query": "hospital", "country": "US", "sector": "Healthcare", "group": "lockbit3"})
    req = rw.build_request("victims_search", None, {"query": "hospital", "country": "US", "sector": "Healthcare", "group": "lockbit3"})
    assert req["url"].endswith("/victims/search")
    assert req["params"]["q"] == "hospital" and req["params"]["country"] == "US"
    assert req["params"]["sector"] == "Healthcare" and req["params"]["group"] == "lockbit3"
    req = rw.build_request("group_detail", None, {"group": "lockbit3"})
    assert req["url"].endswith("/groups/lockbit3")
    req = rw.build_request("victim_detail", None, {"id": "abc"})
    assert req["url"].endswith("/victim/abc")
    with pytest.raises(Exception):
        rw.build_request("group_detail", None, {"group": "../etc"})
    with pytest.raises(Exception):
        rw.build_request("victims_filter", None, {})
    req = rw.build_request("victims_filter", None, {"sector": "Healthcare", "country": "DE", "year": "2026", "month": "12"})
    assert req["params"]["year"] == "2026" and req["params"]["month"] == "12"
    # RansomLook temporal window from planner constraints
    rl = ad("ransomlook")
    req = rl.build_request("posts", None, {"constraints": {"temporal": {"days": 30}}})
    assert req["params"]["days"] == 30
    assert rl.build_request("posts", None, {"days": 500})["params"]["days"] == 90
    req = rl.build_request("group_detail", None, {"group": "lockbit"})
    assert req["url"].endswith("/group/lockbit")
    # CISA KEV / NVD
    kev = ad("cisa_kev")
    req = kev.build_request("catalog", normalize_entity("CVE-2024-3400"), {})
    assert req["url"].endswith("known_exploited_vulnerabilities.csv")
    nvd = ad("nvd")
    req = nvd.build_request("cve_lookup", normalize_entity("CVE-2024-3400"), {})
    assert req["params"]["cveId"] == "CVE-2024-3400" and "apiKey" not in req["params"]
    env2 = dict(env); env2["NVD_API_KEY"] = TEST_SECRET
    nvd2 = _adapter("nvd", env2, settings, red)
    req2 = nvd2.build_request("cve_lookup", normalize_entity("CVE-2024-3400"), {})
    assert req2["headers"]["apiKey"] == TEST_SECRET and "apiKey" not in req2["params"]
    req = nvd.build_request("cve_search", None, {"query": "PAN-OS", "severity": "CRITICAL",
                                                 "constraints": {"temporal": {"start": "2024-01-01", "end": "2024-12-31"}}})
    assert req["params"]["keywordSearch"] == "PAN-OS" and req["params"]["cvssV3Severity"] == "CRITICAL"
    assert req["params"]["pubStartDate"].startswith("2024-01-01") and req["params"]["pubEndDate"].startswith("2024-12-31")
    # OSV / OpenSSF
    osv = ad("osv")
    req = osv.build_request("query_package", None, {"ecosystem": "npm", "package": "event-stream", "version": "3.3.6"})
    assert req["method"] == "POST" and req["url"].endswith("/v1/query")
    assert req["json_body"]["package"] == {"name": "event-stream", "ecosystem": "npm"}
    req = osv.build_request("vuln_lookup", None, {"id": "GHSA-mh6f-8j2x-4483"})
    assert req["url"].endswith("/v1/vulns/GHSA-mh6f-8j2x-4483")
    ossf = ad("openssf_malicious")
    req = ossf.build_request("query_batch", None, {"packages": [{"package": "x", "ecosystem": "npm", "version": "1.0"}]})
    assert req["url"].endswith("/v1/querybatch") and req["json_body"]["queries"][0]["package"]["name"] == "x"
    with pytest.raises(Exception):
        osv.build_request("query_package", None, {"ecosystem": "npm", "package": "x"})
    # GHSA must not use invalid GITHUB_TOKEN
    ghsa = ad("ghsa")
    req = ghsa.build_request("list_advisories", normalize_entity("CVE-2024-3400"), {"severity": "critical", "ecosystem": "npm"})
    assert req["params"]["cve_id"] == "CVE-2024-3400" and req["params"]["severity"] == "critical"
    assert "Authorization" not in (req.get("headers") or {})
    req = ghsa.build_request("advisory_detail", None, {"ghsa_id": "GHSA-xxxx-yyyy-zzzz"})
    assert req["url"].endswith("/advisories/GHSA-xxxx-yyyy-zzzz")
    # MSRC
    msrc = ad("msrc")
    req = msrc.build_request("updates", None, {})
    assert req["url"].endswith("/cvrf/v3.0/updates")
    req = msrc.build_request("cvrf_detail", None, {"alias": "2026-Dec"})
    assert req["url"].endswith("/cvrf/v3.0/cvrf/2026-Dec")
    # Phishing feeds; PhishTank optional key
    op = ad("openphish")
    assert op.build_request("feed", None, {})["url"].endswith("/feed.txt")
    pt = ad("phishtank")
    env3 = dict(env); env3["PHISHTANK_API_KEY"] = TEST_SECRET
    pt2 = _adapter("phishtank", env3, settings, red)
    req = pt2.build_request("feed", None, {})
    assert req["params"]["app_key"] == TEST_SECRET
    assert "app_key" not in (pt.build_request("feed", None, {}).get("params") or {})
    # Telegram allowlist and validation
    tg = ad("telegram_public")
    req = tg.build_request("channel_preview", None, {"channel": "@CyberSecurityUpdates"})
    assert req["url"].endswith("/CyberSecurityUpdates")
    env4 = dict(env); env4["HERMES_TI_TELEGRAM_CHANNELS"] = "CyberSecurityUpdates,vxunderground"
    tg2 = _adapter("telegram_public", env4, settings, red)
    assert tg2.build_request("channel_preview", None, {"channel": "CyberSecurityUpdates"})
    with pytest.raises(Exception):
        tg2.build_request("channel_preview", None, {"channel": "not-allowlisted"})
    with pytest.raises(Exception):
        tg.build_request("channel_preview", None, {"channel": "../private"})
    # Discord authorized uses Bot prefix, never Hermes token
    dc = ad("discord_authorized")
    req = dc.build_request("channel_messages", None, {"channel_id": "123456789012345678", "limit": 10})
    assert req["headers"]["Authorization"] == "Bot " + TEST_SECRET
    assert req["url"].endswith("/channels/123456789012345678/messages")
    env5 = {k: v for k, v in env.items() if k != "DISCORD_TI_BOT_TOKEN"}
    dc2 = _adapter("discord_authorized", env5, settings, red)
    with pytest.raises(Exception):
        dc2.build_request("channel_messages", None, {"channel_id": "123456789012345678"})
    with pytest.raises(Exception):
        dc.build_request("channel_messages", None, {"channel_id": "not-a-snowflake"})


def test_phase3b_parsers_filters_and_classifications(env, settings, fixtures):
    red = Redactor(env, extra_secrets=[TEST_SECRET, "SYNTHETIC_SECRET_VALUE"])
    by = {(e["provider"], e["operation"]): e for e in fixtures}
    # CISA KEV filters & classification
    kev = _adapter("cisa_kev", env, settings, red)
    req = kev.build_request("catalog", None, {"cve": "CVE-2024-3400"})
    out = kev.parse_response(_ok(by[("cisa_kev", "catalog")]["payload"], provider="cisa_kev"), req["query"])
    assert out["status"] == "ok" and len(out["observations"]) == 1
    o = out["observations"][0]
    assert o["observation_type"] == "confirmed_exploitation" and o["value"]["cveID"] == "CVE-2024-3400"
    assert o["value"]["knownRansomwareCampaignUse"] == "Known"
    assert out["provider_meta"]["catalog_rows"] == 2 and out["provider_meta"]["matched_count"] == 1
    req = kev.build_request("catalog", None, {"vendor": "Acronis", "ransomware": False})
    out = kev.parse_response(_ok(by[("cisa_kev", "catalog")]["payload"], provider="cisa_kev"), req["query"])
    assert len(out["observations"]) == 1 and out["observations"][0]["value"]["cveID"] == "CVE-2026-152070"
    # Truncated CISA feed must be partial/incomplete
    req = kev.build_request("catalog", None, {})
    trunc = HttpResult(provider="cisa_kev", method="GET", url="x", status=200, ok=True, bytes_read=500,
                       truncated=True, text="cveID,vendor", error="truncated", json_data=None)
    out = kev.parse_response(trunc, req["query"])
    assert out["status"] == "partial" and out["provider_meta"]["incomplete"] is True
    # Offensive AI evidence classification and country/sector/year filters
    oai = _adapter("offensive_ai_intel", env, settings, red)
    html = by[("offensive_ai_intel", "overview")]["payload"]
    req = oai.build_request("overview", None, {"constraints": {"geography": ["Germany"], "temporal": {"year": 2025},
                                                              "sector": ["Finance"]}})
    out = oai.parse_response(_ok(html, provider="offensive_ai_intel"), req["query"])
    assert len(out["observations"]) == 1
    assert out["observations"][0]["observation_type"] == "unverified_reporting"
    assert out["observations"][0]["value"]["evidence"] == "unverified"
    req = oai.build_request("overview", None, {"constraints": {"geography": ["United States"], "temporal": {"year": 2026},
                                                              "sector": ["Healthcare"]}, "category": "agentic",
                                              "evidence": "observed"})
    out = oai.parse_response(_ok(html, provider="offensive_ai_intel"), req["query"])
    assert len(out["observations"]) == 1 and out["observations"][0]["observation_type"] == "reported_incident"
    assert out["provider_meta"]["matched_count"] == 1
    req = oai.build_request("overview", None, {})
    out = oai.parse_response(_ok(html, provider="offensive_ai_intel"), req["query"])
    assert len(out["observations"]) == 2
    # Telegram preview parse (untrusted content, no raw attribute secret)
    tg = _adapter("telegram_public", env, settings, red)
    req = tg.build_request("channel_preview", None, {"channel": "CyberSecurityUpdates"})
    out = tg.parse_response(_ok(by[("telegram_public", "channel_preview")]["payload"], provider="telegram_public"), req["query"])
    assert len(out["observations"]) == 2
    assert out["observations"][0]["observation_type"] == "social_osint_unverified"
    assert out["observations"][0]["value"]["message_id"] == "1001"
    assert "SYNTHETIC_SECRET_VALUE" not in json.dumps(out)
    # Telegram empty/private preview
    empty = _ok("<html><head><meta property=\"og:title\" content=\"Private\"></head><body>no messages</body></html>",
                provider="telegram_public")
    out_empty = tg.parse_response(empty, req["query"])
    assert out_empty["observations"] == [] and out_empty["provider_meta"]["preview_unavailable_or_empty"] is True
    # Discord parse and next-page
    dc = _adapter("discord_authorized", env, settings, red)
    req = dc.build_request("channel_messages", None, {"channel_id": "123456789012345678", "limit": 2})
    out = dc.parse_response(_ok(by[("discord_authorized", "channel_messages")]["payload"], provider="discord_authorized"), req["query"])
    assert len(out["observations"]) == 2 and out["observations"][0]["value"]["author_id"] == "42"
    assert dc.next_page(by[("discord_authorized", "channel_messages")]["payload"], req["query"]) == {"before": "110"}
    # Phishing feeds
    op = _adapter("openphish", env, settings, red)
    req = op.build_request("feed", None, {})
    out = op.parse_response(_ok(by[("openphish", "feed")]["payload"], provider="openphish"), req["query"])
    assert len(out["observations"]) == 2 and all(o["observation_type"] == "phishing_indicator" for o in out["observations"])
    pt = _adapter("phishtank", env, settings, red)
    req = pt.build_request("feed", None, {})
    out = pt.parse_response(_ok(by[("phishtank", "feed")]["payload"], provider="phishtank"), req["query"])
    assert len(out["observations"]) == 1 and out["observations"][0]["value"]["phish_id"] == "1"
    # OSV/OpenSSF malicious filter: GHSA-only result is excluded by OpenSSF adapter
    ossf = _adapter("openssf_malicious", env, settings, red)
    req = ossf.build_request("query_package", None, {"ecosystem": "npm", "package": "event-stream", "version": "3.3.6"})
    osv_payload = next(e["payload"] for e in fixtures if e["provider"] == "osv" and e["operation"] == "query_package")
    out = ossf.parse_response(_ok(osv_payload, provider="openssf_malicious"), req["query"])
    assert out["observations"] == [] and out["provider_meta"]["no_malicious_matches"] is True
    req = ossf.build_request("vuln_lookup", None, {"id": "MAL-2024-1"})
    out = ossf.parse_response(_ok(next(e["payload"] for e in fixtures if e["provider"] == "openssf_malicious" and e["operation"] == "vuln_lookup"), provider="openssf_malicious"), req["query"])
    assert out["observations"][0]["observation_type"] == "malicious_package_advisory"
    # MSRC filters
    ms = _adapter("msrc", env, settings, red)
    req = ms.build_request("updates", None, {"query": "December", "year": "2026", "severity": "critical"})
    out = ms.parse_response(_ok(by[("msrc", "updates")]["payload"], provider="msrc"), req["query"])
    assert out["observations"] == []  # fixture severity is null, filter excludes it
    req = ms.build_request("updates", None, {"query": "December", "year": "2026"})
    out = ms.parse_response(_ok(by[("msrc", "updates")]["payload"], provider="msrc"), req["query"])
    assert len(out["observations"]) == 1 and out["observations"][0]["observation_type"] == "vendor_advisory"


def test_phase3b_pagination_helpers(env, settings):
    red = Redactor(env, extra_secrets=[TEST_SECRET])
    nvd = _adapter("nvd", env, settings, red)
    q = nvd.make_provider_query("cve_search", None, {"query": "x", "resultsPerPage": 2})
    assert nvd.next_page({"totalResults": 5, "startIndex": 0, "resultsPerPage": 2}, q) == {"startIndex": 2}
    assert nvd.next_page({"totalResults": 2, "startIndex": 0, "resultsPerPage": 2}, q) is None
    ghsa = _adapter("ghsa", env, settings, red)
    q = ghsa.make_provider_query("list_advisories", None, {"per_page": 2})
    res = HttpResult(provider="ghsa", method="GET", url="x", status=200, ok=True, headers={
        "Link": '<https://api.github.com/advisories?after=Y3Vyc29yOnYyOpK5MjAyNg%3D%3D&per_page=2>; rel="next", <https://api.github.com/advisories?page=3>; rel="last"'})
    assert ghsa.next_page([], q, res) == {"after": "Y3Vyc29yOnYyOpK5MjAyNg=="}
    assert ghsa.next_page([], q, HttpResult(provider="ghsa", method="GET", url="x", status=200, ok=True, headers={})) is None
    # Non-paginated specialized sources
    for pid, op in (("ransomware_live", "groups"), ("ransomlook", "posts"), ("cisa_kev", "catalog"),
                    ("osv", "query_package"), ("offensive_ai_intel", "overview"), ("telegram_public", "channel_preview")):
        ad = _adapter(pid, env, settings, red)
        q = ad.make_provider_query(op, None, {"query": "x"})
        assert ad.next_page({}, q) is None


def test_phase3b_planner_intents_and_routing(env):
    cases = [
        ("Investigate ransomware attacks on healthcare in Germany last 30 days",
         {"ransomware_investigation"}, {"ransomware_live", "ransomlook"}),
        ("Check whether malicious npm packages affect our supply chain", {"supply_chain_investigation"},
         {"osv", "ghsa", "openssf_malicious"}),
        ("Investigate infostealer credential exposure and initial access brokers on Telegram",
         {"credential_exposure_investigation"}, {"ransomware_live", "telegram_public"}),
        ("Research Telegram and Discord threat intelligence about a hacktivist defacement campaign",
         {"social_osint_investigation", "hacktivism_investigation"}, {"telegram_public", "discord_authorized"}),
        ("Assess cloud security and identity threats affecting Azure and Entra ID",
         {"cloud_security_investigation", "identity_security_investigation"}, {"nvd", "cisa_kev", "msrc"}),
        ("Research Android mobile malware targeting banking customers", {"mobile_security_investigation"},
         {"nvd", "msrc", "virustotal"}),
        ("Research ICS/OT SCADA vulnerabilities and exposed Modbus devices", {"ics_ot_investigation"},
         {"cisa_kev", "nvd", "shodan"}),
        ("Track offensive AI deepfake fraud activity in the United States in 2026", {"offensive_ai_investigation"},
         {"offensive_ai_intel"}),
    ]
    for request, expected_intents, expected_providers in cases:
        plan = build_plan(request, profile="standard", env=env, as_of="2026-12-20T12:00:00Z")
        assert expected_intents <= set(plan["intent"]["types"]), (request, plan["intent"]["types"])
        selected = {p["id"] for st in plan["steps"] for p in st["providers"]}
        blocked = {p["id"] for st in plan["steps"] for p in st["blocked_providers"]}
        assert expected_providers <= (selected | blocked), (request, expected_providers, selected, blocked)
        assert plan["execution_mode"] == "plan_only_phase2b"
        # New playbook reference available in progressive disclosure for specialized intents.
        if expected_intents - {"offensive_ai_investigation"}:
            assert any(r["path"] == "references/specialized-playbooks.md" for r in plan["references"])
    # Constraints preserved for geographic/sector/temporal filtering
    p = build_plan("Investigate ransomware attacks on healthcare in Germany last 30 days", profile="standard", env=env,
                   as_of="2026-12-20T12:00:00Z")
    assert p["constraints"]["geography"] == ["Germany"]
    assert p["constraints"]["sector"] == ["healthcare"]
    assert p["constraints"]["temporal"]["days"] == 30
    # Unconfigured Discord and quota-blocked PhishTank are explicit gaps, not silent omissions.
    p2 = build_plan("Use PhishTank and Discord for phishing and credential exposure research", profile="standard",
                    env=env)
    cats = {g["reason_category"] for g in p2["gaps"]}
    assert "missing_credential" in cats and "quota_exhaustion" in cats
    # Capability routing helper supports new capabilities and structured LLM plans.
    routed = route_providers_for_capabilities(
        ["supply_chain_intel", "malicious_package_intel", "offensive_ai_intel"],
        env=env, profile="standard")
    ids = {p["id"] for p in routed["selected"]}
    assert {"osv", "ghsa", "openssf_malicious", "offensive_ai_intel"} <= ids
    # Profiles unaffected; deep profile selects all available providers.
    assert set(PROFILES) == {"quick", "standard", "deep"}
    assert resolve_profile("quick")["settings"]["providers_per_capability"] == 2


def test_phase3b_acquisition_filters_incomplete_and_merge(env, settings, tmp_path, fixtures):
    by = {(e["provider"], e["operation"]): e for e in fixtures}
    red = Redactor(env, extra_secrets=[TEST_SECRET, "SYNTHETIC_SECRET_VALUE"])
    health = HealthTracker(settings, red, path=tmp_path / "cache" / "health.json")
    cache = TempCache(tmp_path / "cache", settings.cache_ttl)
    budgets = {"max_pages": 2, "page_limit": 20, "timeout": 5.0, "max_bytes": 200000,
               "max_entities": 10, "max_operations": 50, "cache_ttl": 300}
    calls = []

    def handler(**kw):
        calls.append({"provider": kw["provider"], "params": kw.get("params"), "json_body": kw.get("json_body")})
        pid = kw["provider"]
        if pid == "ransomware_live":
            return _ok(by[("ransomware_live", "victims_recent")]["payload"], provider=pid)
        if pid == "ransomlook":
            return _ok(by[("ransomlook", "posts")]["payload"], provider=pid)
        if pid == "nvd":
            return _ok(by[("nvd", "cve_lookup")]["payload"], provider=pid)
        if pid == "offensive_ai_intel":
            return _ok(by[("offensive_ai_intel", "overview")]["payload"], provider=pid)
        if pid == "cisa_kev":
            return _ok(by[("cisa_kev", "catalog")]["payload"], provider=pid)
        return _ok({}, provider=pid)

    eng = AcquisitionEngine(settings, env, red, health, budgets=budgets, use_cache=False, cache=cache)
    class Fake:
        def request(self, **kw):
            return handler(**kw)
    eng.executor = Fake()
    plan = {
        "plan_id": "plan_phase3b_specialized",
        "steps": [
            {"step_id": "rw", "providers": ["ransomware_live"], "entities": [],
             "operations": [{"provider": "ransomware_live", "operation": "victims_recent", "options": {"order": "discovered"}}]},
            {"step_id": "rl", "providers": ["ransomlook"], "entities": [],
             "operations": [{"provider": "ransomlook", "operation": "posts", "options": {"days": 30}}]},
            {"step_id": "nvd", "providers": ["nvd"], "entities": ["CVE-2024-3400"],
             "operations": [{"provider": "nvd", "operation": "cve_lookup", "entity": "CVE-2024-3400"}]},
            {"step_id": "oai", "providers": ["offensive_ai_intel"], "entities": [],
             "operations": [{"provider": "offensive_ai_intel", "operation": "overview",
                             "options": {"constraints": {"geography": ["Germany"], "temporal": {"year": 2025}}}}]},
            {"step_id": "kev", "providers": ["cisa_kev"], "entities": ["CVE-2024-3400"],
             "operations": [{"provider": "cisa_kev", "operation": "catalog", "entity": "CVE-2024-3400"}]},
        ],
    }
    norm, _ = prepare_plan(plan, env=env, settings=settings, health=health)
    result = eng.execute(norm)
    assert result["tasks_executed"] == 5
    assert result["stats"]["observations"] > 0 and result["stats"]["relationships"] > 0
    by_prov = {r["provider"]: r for r in result["provider_results"]}
    assert by_prov["ransomware_live"]["observations"] and by_prov["ransomware_live"]["relationships"]
    assert by_prov["ransomlook"]["observations"] and by_prov["ransomlook"]["relationships"]
    # Cross-provider victim claims preserved with provenance; no raw infostealer/client data
    merged = result["merged"]
    victims = [o for o in merged["observations"] if o["attribute"] == "ransomware_victim_claim"]
    assert {o["provider"] for o in victims} == {"ransomware_live", "ransomlook"}
    assert all(o["evidence_refs"] for o in victims)
    assert "SYNTHETIC_SECRET_VALUE" not in json.dumps(result)
    # Filters reached requests
    assert any(c["provider"] == "ransomlook" and c["params"].get("days") == 30 for c in calls)
    # Planner-generated plan with constraints passes constraints and fallback query into tasks.
    planner_plan = build_plan("Investigate ransomware attacks on healthcare in Germany last 30 days",
                              profile="standard", env=env, as_of="2026-12-20T12:00:00Z")
    norm_p, _ = prepare_plan(planner_plan, env=env, settings=settings, health=health)
    tasks, gaps = eng.build_tasks(norm_p)
    rw_tasks = [t for t in tasks if t["provider"] == "ransomware_live"]
    assert rw_tasks and all(t["options"].get("constraints", {}).get("sector") == ["healthcare"] for t in rw_tasks)
    assert any(t["options"].get("query") for t in rw_tasks)
    # Output-capped partial metadata must survive page combination.
    def capped_handler(**kw):
        rows = [{"group": f"g{i}", "altname": None, "victims": i} for i in range(305)]
        return _ok({"client": "SYNTHETIC_SECRET_VALUE", "count": 305, "groups": rows}, provider="ransomware_live")
    eng2 = AcquisitionEngine(settings, env, red, health, budgets=budgets, use_cache=False, cache=cache)
    class Fake2:
        def request(self, **kw):
            return capped_handler(**kw)
    eng2.executor = Fake2()
    capped_plan = {"plan_id": "plan_cap", "steps": [{"step_id": "g", "providers": ["ransomware_live"], "entities": [],
                                                     "operations": [{"provider": "ransomware_live", "operation": "groups"}]}]}
    nc, _ = prepare_plan(capped_plan, env=env, settings=settings, health=health)
    out_cap = eng2.execute(nc)
    pr = out_cap["provider_results"][0]
    assert pr["status"] == "partial"
    assert pr["provider_meta"].get("output_capped") is True
    assert len(pr["observations"]) == 300
    # Truncated specialized response is partial and records explicit gap.
    def trunc_handler(**kw):
        return HttpResult(provider=kw["provider"], method="GET", url="x", status=200, ok=True, bytes_read=100,
                          truncated=True, text="partial", error="truncated at 100 bytes", json_data=None)
    eng3 = AcquisitionEngine(settings, env, red, health, budgets=budgets, use_cache=False, cache=cache)
    class Fake3:
        def request(self, **kw):
            return trunc_handler(**kw)
    eng3.executor = Fake3()
    tp = {"plan_id": "plan_trunc", "steps": [{"step_id": "k", "providers": ["cisa_kev"], "entities": [],
                                              "operations": [{"provider": "cisa_kev", "operation": "catalog"}]}]}
    nt, _ = prepare_plan(tp, env=env, settings=settings, health=health)
    out_t = eng3.execute(nt)
    pr_t = out_t["provider_results"][0]
    assert pr_t["status"] == "partial"
    assert any(g.get("reason_category") == "truncated_response" for g in out_t["gaps"]) or \
        (pr_t.get("error") or {}).get("code") == "truncated_response"


def test_phase3b_provider_failure_and_gaps(env, settings, tmp_path):
    red = Redactor(env, extra_secrets=[TEST_SECRET])
    health = HealthTracker(settings, red, path=tmp_path / "cache" / "health.json")
    cache = TempCache(tmp_path / "cache", settings.cache_ttl)
    budgets = {"max_pages": 2, "page_limit": 20, "timeout": 5.0, "max_bytes": 200000,
               "max_entities": 10, "max_operations": 50, "cache_ttl": 300}
    def handler(**kw):
        return HttpResult(provider=kw["provider"], method="GET", url="x", status=429, ok=False, text="rate limit",
                          error="rate limit", rate_limited=True, attempts=2)
    eng = AcquisitionEngine(settings, env, red, health, budgets=budgets, use_cache=False, cache=cache)
    class Fake:
        def request(self, **kw):
            return handler(**kw)
    eng.executor = Fake()
    plan = {"plan_id": "plan_fail3b", "steps": [
        {"step_id": "s1", "providers": ["nvd"], "entities": ["CVE-2024-3400"],
         "operations": [{"provider": "nvd", "operation": "cve_lookup", "entity": "CVE-2024-3400"}]},
        {"step_id": "s2", "providers": ["phishtank", "discord_authorized"], "entities": [],
         "operations": [{"provider": "phishtank", "operation": "feed"},
                        {"provider": "discord_authorized", "operation": "channel_messages"}]},
    ]}
    norm, _ = prepare_plan(plan, env=env, settings=settings, health=health)
    result = eng.execute(norm)
    cats = {g.get("reason_category") for g in result["gaps"]}
    assert "quota_exhaustion" in cats and "missing_credential" in cats
    assert any(r["status"] == "quota_blocked" for r in result["provider_results"])


def test_phase3b_cli(env, settings, tmp_path):
    proc_env = dict(os.environ)
    proc_env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    out = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "ops", "--provider", "ransomware_live", "--json"],
                         capture_output=True, text=True, env=proc_env, timeout=30)
    assert out.returncode == 0, out.stderr
    ops = json.loads(out.stdout)["providers"][0]["operations"]
    assert any(o["operation"] == "victims_search" for o in ops)
    out2 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "ops", "--json"], capture_output=True, text=True,
                          env=proc_env, timeout=30)
    d = json.loads(out2.stdout)
    assert d["implemented_count"] == 57 and d["deferred_count"] == 0
    out3 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "plan", "--request",
                           "Investigate malicious npm packages in our supply chain", "--no-health", "--json"],
                          capture_output=True, text=True, env=proc_env, timeout=30)
    assert out3.returncode == 0, out3.stderr
    plan = json.loads(out3.stdout)
    assert "supply_chain_investigation" in plan["intent"]["types"]
    providers = {p["id"] for st in plan["steps"] for p in st["providers"]}
    assert {"osv", "ghsa", "openssf_malicious"} & providers
    assert TEST_SECRET not in out.stdout + out2.stdout + out3.stdout
