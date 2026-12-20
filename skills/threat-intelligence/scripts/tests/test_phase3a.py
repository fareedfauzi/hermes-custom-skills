import base64
import copy
import json
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES, SCRIPTS
from ti_lib.acquisition import AcquisitionEngine, prepare_plan, selective_health_refresh
from ti_lib.cache import TempCache
from ti_lib.config import Redactor, Settings
from ti_lib.health import HealthTracker
from ti_lib.http import HttpResult
from ti_lib.providers import ADAPTERS, DEFERRED_TO_3B_3C, adapter_operations
from ti_lib.registry import BY_ID, PROVIDERS
from ti_lib.schemas import normalize_entity

TEST_SECRET = "PHASE3A_DUMMY_SECRET_123456"


def make_env():
    env = {}
    for p in PROVIDERS:
        a = p.get("auth") or {}
        if a.get("env"):
            env[a["env"]] = TEST_SECRET
        for n in (a.get("query_env") or {}).values():
            env[n] = "org-test"
    return env


@pytest.fixture
def env():
    return make_env()


@pytest.fixture
def settings(tmp_path):
    return Settings(cache_dir=tmp_path / "cache", max_pages=3, page_limit=20, timeout=5.0, cache_ttl=300)


@pytest.fixture
def fixtures():
    return json.loads((FIXTURES / "phase3a_fixtures.json").read_text())


def _ok(payload, provider="test", status=200, headers=None, truncated=False, content_type="application/json"):
    raw = json.dumps(payload) if not isinstance(payload, str) else payload
    return HttpResult(provider=provider, method="GET", url="https://example.invalid/path", status=status,
                      ok=200 <= status < 300, content_type=content_type, bytes_read=len(raw),
                      truncated=truncated, text=raw,
                      json_data=payload if isinstance(payload, (dict, list)) else None,
                      headers=headers or {})


def test_all_adapters_registered_and_documented():
    expected = {
        "virustotal", "etugen", "kaspersky_tip", "kaspersky_ff", "otx", "abuseipdb", "pulsedive", "threatbook",
        "malwarebazaar", "threatfox", "urlhaus", "yaraify", "triage", "hybrid_analysis", "malshare",
        "circl_hashlookup", "shodan", "censys", "fofa", "zoomeye", "netlas", "leakix", "validin",
        "urlscan", "silentpush", "driftnet", "dnsdumpster", "rdap", "whois", "dns", "certspotter",
        "crt_sh", "cve_services", "first_epss",
    }
    # Phase 3B adds more adapters; Phase 3A adapters remain registered.
    assert expected <= set(ADAPTERS)
    assert DEFERRED_TO_3B_3C <= set(BY_ID)
    assert not (DEFERRED_TO_3B_3C & set(ADAPTERS))
    for pid in ADAPTERS:
        p = BY_ID[pid]
        assert p["docs"].startswith("http")
        ops = adapter_operations(pid)
        assert ops and all(x["operation"] for x in ops)
    # Primary enterprise providers are comprehensive, not basic lookup-only.
    assert len(ADAPTERS["virustotal"].OPERATIONS) >= 25
    assert len(ADAPTERS["etugen"].OPERATIONS) >= 10
    assert len(ADAPTERS["kaspersky_tip"].OPERATIONS) >= 6
    # Kaspersky FF is credential/endpoint-gated and must fail explicitly, not guess endpoints.
    ff = ADAPTERS["kaspersky_ff"](BY_ID["kaspersky_ff"], {}, Settings(cache_dir=Path("/tmp/ti-ff-test")),
                                  Redactor({}), None)
    with pytest.raises(Exception):
        ff.build_request("feed_catalog", None, {})
    # Read-only: no operation names indicating submission/scan/write.
    for pid, cls in ADAPTERS.items():
        for op in cls.OPERATIONS:
            assert not any(w in op.lower() for w in ("submit", "upload", "delete", "create", "deploy")), (pid, op)


def test_fixture_validation_all_adapters(env, settings, fixtures):
    redactor = Redactor(env, extra_secrets=[TEST_SECRET, "SYNTHETIC_SECRET_VALUE"])
    for e in fixtures:
        pid, op = e["provider"], e["operation"]
        cls = ADAPTERS[pid]
        adapter = cls(BY_ID[pid], env, settings, redactor, None)
        ent = normalize_entity(e["entity"]) if e.get("entity") else None
        opts = dict(e.get("options") or {})
        req = adapter.build_request(op, ent, opts)
        assert req["provider"] == pid
        assert req["method"] in ("GET", "POST")
        assert isinstance(req["url"], str) and req["url"].startswith("http")
        q = req.get("query") or adapter.make_provider_query(op, ent, opts)
        out = adapter.parse_response(_ok(e["payload"], provider=pid), q)
        assert out["schema_version"] == "hermes-ti/1.0"
        assert out["provider"] == pid
        assert out["status"] in ("ok", "partial", "error", "quota_blocked", "unsupported")
        assert out["status"] == "ok", (pid, op, out.get("error"))
        if e.get("expect_obs", True):
            assert out["observations"], (pid, op)
        assert isinstance(out["relationships"], list)
        for obs in out["observations"]:
            assert obs["provider"] == pid
            assert obs["evidence_refs"]
            assert obs["schema_version"] == "hermes-ti/1.0"
        # Synthetic secrets planted in fixtures must never survive parsing.
        assert "SYNTHETIC_SECRET_VALUE" not in json.dumps(out)
        assert TEST_SECRET not in json.dumps(out)


def test_missing_fixture_only_kaspersky_ff():
    fixtures = json.loads((FIXTURES / "phase3a_fixtures.json").read_text())
    phase3b_new = {"ransomware_live", "ransomlook", "cisa_kev", "nvd", "osv", "ghsa", "openssf_malicious",
                   "msrc", "openphish", "phishtank", "offensive_ai_intel", "telegram_public", "discord_authorized"}
    phase3c_new = {"orkl", "malware_news", "github", "internet_archive", "cyberbriefing", "twitterapi_io",
                   "feed", "article", "ioc_feed", "knowledge"}
    assert set(ADAPTERS) - {e["provider"] for e in fixtures} == {"kaspersky_ff"} | phase3b_new | phase3c_new


def test_query_translation_primary_and_infrastructure(env, settings):
    redactor = Redactor(env, extra_secrets=[TEST_SECRET])
    def adapter(pid):
        return ADAPTERS[pid](BY_ID[pid], env, settings, redactor, None)
    # VirusTotal
    vt = adapter("virustotal")
    u = normalize_entity("https://example.com/a?b=1")
    req = vt.build_request("url_report", u, {})
    expected_id = base64.urlsafe_b64encode(u["canonical"].encode()).decode().rstrip("=")
    assert req["url"].endswith("/urls/" + expected_id)
    assert req["headers"]["x-apikey"] == TEST_SECRET
    req = vt.build_request("domain_resolutions", normalize_entity("example.com"), {"limit": 5, "cursor": "abc"})
    assert req["url"].endswith("/domains/example.com/resolutions")
    assert req["params"]["cursor"] == "abc" and req["params"]["limit"] == 5
    req = vt.build_request("intelligence_search", None, {"query": "entity:file p:5+", "limit": 2})
    assert req["url"].endswith("/intelligence/search")
    assert req["params"]["query"] == "entity:file p:5+"
    # Etugen
    et = adapter("etugen")
    req = et.build_request("host_context", normalize_entity("8.8.8.8"), {})
    assert req["url"].endswith("/hosts/8.8.8.8")
    assert req["headers"]["Authorization"] == "Bearer " + TEST_SECRET
    req = et.build_request("search", normalize_entity("example.com"), {})
    assert req["url"].endswith("/search") and req["params"]["q"] == "example.com"
    req = et.build_request("threats", None, {"limit": 2, "offset": 10, "country": "DE"})
    assert req["params"]["offset"] == 10 and req["params"]["country"] == "DE"
    req = et.build_request("sql", None, {"sql": "SELECT 1 AS ok"})
    assert req["method"] == "POST" and req["json_body"] == {"query": "SELECT 1 AS ok"}
    with pytest.raises(Exception):
        et.build_request("sql", None, {"sql": "DELETE FROM x"})
    with pytest.raises(Exception):
        et.build_request("sql", None, {"sql": "SELECT 1; DROP TABLE x"})
    # Kaspersky TIP
    kt = adapter("kaspersky_tip")
    req = kt.build_request("ip_lookup", normalize_entity("8.8.8.8"), {})
    assert req["url"].endswith("/ip/8.8.8.8")
    assert "IpGeneralInfo" in req["params"]["sections"]
    req = kt.build_request("hash_lookup", normalize_entity("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
                           {"sections": ["FileGeneralInfo", "FileNames"], "format": "stix"})
    assert req["params"]["sections"] == "FileGeneralInfo,FileNames" and req["params"]["format"] == "stix"
    req = kt.build_request("search", None, {"query": "example.com", "count": 2, "sources": {"reporting": {}}})
    assert req["method"] == "POST" and req["json_body"]["query"] == "example.com"
    assert req["json_body"]["count"] == 2 and "reporting" in req["json_body"]["sources"]
    # Censys v3 uses org_id query param + bearer
    ce = adapter("censys")
    req = ce.build_request("host_lookup", normalize_entity("8.8.8.8"), {})
    assert req["headers"]["Authorization"] == "Bearer " + TEST_SECRET
    assert req["params"]["organization_id"] == "org-test"
    assert req["url"].endswith("/global/asset/host/8.8.8.8")
    req = ce.build_request("search_query", None, {"query": "host.ip: 8.8.8.8", "page_size": 2})
    assert req["json_body"]["query"] == "host.ip: 8.8.8.8" and req["json_body"]["page_size"] == 2
    # FOFA / ZoomEye query translation
    fo = adapter("fofa")
    req = fo.build_request("search", None, {"query": 'domain="example.com"', "size": 2, "page": 1})
    assert base64.b64decode(req["params"]["qbase64"]).decode() == 'domain="example.com"'
    assert req["params"]["key"] == TEST_SECRET and req["params"]["size"] == 2
    zm = adapter("zoomeye")
    req = zm.build_request("search", normalize_entity("8.8.8.8"), {"pagesize": 2})
    assert base64.b64decode(req["json_body"]["qbase64"]).decode() == 'ip="8.8.8.8"'
    assert req["headers"]["API-KEY"] == TEST_SECRET
    # Shodan key query param and query translation
    sh = adapter("shodan")
    req = sh.build_request("host_search", normalize_entity("example.com"), {"page": 2})
    assert req["params"]["key"] == TEST_SECRET
    assert req["params"]["query"] == "hostname:example.com" and req["params"]["page"] == 2
    req = sh.build_request("internetdb", normalize_entity("8.8.8.8"), {})
    assert req["url"].startswith("https://internetdb.shodan.io/") and "params" in req and req["params"] is None
    # URLScan / DNS / helpers
    us = adapter("urlscan")
    req = us.build_request("search", normalize_entity("example.com"), {})
    assert req["params"]["q"] == 'domain:"example.com"'
    assert req["headers"]["API-Key"] == TEST_SECRET
    dns = adapter("dns")
    req = dns.build_request("resolve", normalize_entity("example.com"), {"type": "mx"})
    assert req["params"] == {"name": "example.com", "type": "MX"}
    rdap = adapter("rdap")
    req = rdap.build_request("ip_lookup", normalize_entity("8.8.8.8"), {})
    assert req["url"] == "https://rdap.arin.net/registry/ip/8.8.8.8"
    cve = adapter("cve_services")
    req = cve.build_request("cve_lookup", normalize_entity("cve-2024-3400"), {})
    assert req["url"].endswith("/api/cve/CVE-2024-3400")


def test_pagination_helpers(env, settings, fixtures):
    redactor = Redactor(env)
    def ad(pid):
        return ADAPTERS[pid](BY_ID[pid], env, settings, redactor, None)
    # VT cursor
    q = ad("virustotal").make_provider_query("domain_resolutions", normalize_entity("example.com"), {"limit": 2})
    nxt = ad("virustotal").next_page({"data": [], "meta": {"cursor": "c2"}, "links": {"next": "x"}}, q)
    assert nxt == {"cursor": "c2"}
    # Etugen offset
    q = ad("etugen").make_provider_query("threats", None, {"limit": 1, "offset": 0})
    assert ad("etugen").next_page({"items": [{"ip": "1.2.3.4"}], "total": 5}, q) == {"offset": 1, "limit": 1}
    assert ad("etugen").next_page({"items": [{"ip": "1.2.3.4"}], "total": 1}, q) is None
    # FOFA page
    q = ad("fofa").make_provider_query("search", None, {"size": 2, "page": 1, "query": "x"})
    assert ad("fofa").next_page({"results": [["a"], ["b"]], "size": 5}, q) == {"page": 2}
    # ZoomEye pagination
    q = ad("zoomeye").make_provider_query("search", None, {"query": "x", "page": 1, "pagesize": 2})
    assert ad("zoomeye").next_page({"data": [], "pagination": {"has_next": True, "next_page": 2}}, q) == {"page": 2}
    # Netlas start
    q = ad("netlas").make_provider_query("responses_search", None, {"query": "x", "start": 0})
    assert ad("netlas").next_page({"items": list(range(20)), "total": 50}, q) == {"start": 20}
    # URLScan search_after
    q = ad("urlscan").make_provider_query("search", None, {"query": "x", "size": 1})
    assert ad("urlscan").next_page({"results": [{"sort": [1, 2]}], "has_more": True}, q) == {"search_after": [1, 2]}
    # CertSpotter after cursor
    q = ad("certspotter").make_provider_query("issuances", normalize_entity("example.com"), {})
    assert ad("certspotter").next_page([{"id": "abc"}], q) == {"after": "abc"}
    # LeakIX page
    q = ad("leakix").make_provider_query("search", None, {"query": "x", "page": 0})
    assert ad("leakix").next_page(list(range(20)), q) == {"page": 1}
    # Kaspersky search skip/total
    q = ad("kaspersky_tip").make_provider_query("search", None, {"query": "x", "count": 10})
    assert ad("kaspersky_tip").next_page({"data": list(range(10)), "totalCount": 25}, q) == {"skip": 10, "count": 10}
    # Censys page token
    q = ad("censys").make_provider_query("search_query", None, {"query": "x"})
    assert ad("censys").next_page({"result": {"hits": [{}], "next_page_token": "t2"}}, q) == {"page_token": "t2"}


def test_error_truncation_status_and_secret_redaction(env, settings):
    redactor = Redactor(env, extra_secrets=[TEST_SECRET])
    adapter = ADAPTERS["virustotal"](BY_ID["virustotal"], env, settings, redactor, None)
    q = adapter.make_provider_query("domain_report", normalize_entity("example.com"), {})
    # 429
    res = HttpResult(provider="virustotal", method="GET", url="https://www.virustotal.com/api/v3/domains/example.com",
                     status=429, ok=False, text="rate limit", error="rate limit exceeded", rate_limited=True, attempts=3)
    out = adapter.parse_response(res, q)
    assert out["status"] == "quota_blocked" and out["error"]["code"] == "rate_limited"
    # 401 auth
    res = HttpResult(provider="virustotal", method="GET", url="x", status=401, ok=False, text="bad",
                     error="invalid api key " + TEST_SECRET, auth_failed=True, attempts=1)
    out = adapter.parse_response(res, q)
    assert out["status"] == "unsupported" and out["error"]["code"] == "auth_failed"
    assert TEST_SECRET not in json.dumps(out)
    # 403 permission
    res = HttpResult(provider="virustotal", method="GET", url="x", status=403, ok=False, text="no", error="denied",
                     permission_denied=True, attempts=1)
    out = adapter.parse_response(res, q)
    assert out["status"] == "quota_blocked" and out["error"]["code"] == "permission_denied"
    # truncated
    res = HttpResult(provider="virustotal", method="GET", url="x", status=200, ok=True, bytes_read=100,
                     truncated=True, text='{"data":', error=None, json_data=None, attempts=1)
    out = adapter.parse_response(res, q)
    assert out["status"] == "partial" and out["error"]["code"] == "truncated_response"
    assert out["provider_meta"]["incomplete"] is True
    # 404 -> not_found metadata
    res = HttpResult(provider="virustotal", method="GET", url="x", status=404, ok=False, text="", error="not found", attempts=1)
    out = adapter.parse_response(res, q)
    assert out["status"] == "ok" and out["provider_meta"]["not_found"] is True
    # 422 quota
    res = HttpResult(provider="virustotal", method="GET", url="x", status=422, ok=False, text="credits",
                     error="organization credits exhausted", quota_signal=True, attempts=1)
    out = adapter.parse_response(res, q)
    assert out["status"] == "quota_blocked" and out["error"]["code"] == "quota_exhausted"


class _FakeExecutor:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def request(self, **kwargs):
        self.calls.append({k: v for k, v in kwargs.items() if k not in ("data", "json_body")})
        return self.handler(**kwargs)


def _engine(settings, env, handler, tmp_path, use_cache=False):
    redactor = Redactor(env, extra_secrets=[TEST_SECRET])
    health = HealthTracker(settings, redactor, path=tmp_path / "cache" / "health.json")
    cache = TempCache(tmp_path / "cache", settings.cache_ttl)
    budgets = {"max_pages": 3, "page_limit": 20, "timeout": 5.0, "max_bytes": 200000,
               "max_entities": 10, "max_operations": 50, "cache_ttl": 300}
    eng = AcquisitionEngine(settings, env, redactor, health, budgets=budgets, use_cache=use_cache, cache=cache)
    fake = _FakeExecutor(handler)
    eng.executor = fake
    return eng, fake, health


def _structured_plan(provider, operation, entity=None, options=None, query=None):
    spec = {"provider": provider, "operation": operation, "options": options or {}}
    if entity:
        spec["entity"] = entity
    if query:
        spec["query"] = query
    return {"schema_version": "hermes-llm-plan/1.0", "plan_id": f"plan_{provider}_{operation}",
            "providers": [provider], "entities": [entity] if entity else [], "operations": [spec]}


def test_acquisition_structured_plan_and_merge(env, settings, tmp_path, fixtures):
    by_po = {(e["provider"], e["operation"]): e["payload"] for e in fixtures}
    def handler(**kw):
        pid = kw["provider"]
        if pid == "kaspersky_tip":
            return _ok(by_po[("kaspersky_tip", "zonelookup")], provider=pid)
        if pid == "otx":
            return _ok(by_po[("otx", "indicator_general")], provider=pid)
        if pid == "abuseipdb":
            return _ok(by_po[("abuseipdb", "check")], provider=pid)
        return _ok({}, provider=pid)
    eng, fake, health = _engine(settings, env, handler, tmp_path)
    plan = {"plan_id": "plan_multi", "steps": [
        {"step_id": "s1", "providers": ["kaspersky_tip"], "entities": ["8.8.8.8"],
         "operations": [{"provider": "kaspersky_tip", "operation": "zonelookup", "entity": "8.8.8.8"}]},
        {"step_id": "s2", "providers": ["otx"], "entities": ["8.8.8.8"],
         "operations": [{"provider": "otx", "operation": "indicator_general", "entity": "8.8.8.8"}]},
        {"step_id": "s3", "providers": ["abuseipdb"], "entities": ["8.8.8.8"],
         "operations": [{"provider": "abuseipdb", "operation": "check", "entity": "8.8.8.8"}]},
    ]}
    norm, gaps = prepare_plan(plan, env=env, settings=settings, health=health)
    result = eng.execute(norm)
    assert result["tasks_executed"] == 3
    assert result["stats"]["observations"] > 0
    providers = {r["provider"] for r in result["provider_results"]}
    assert providers == {"kaspersky_tip", "otx", "abuseipdb"}
    merged = result["merged"]
    assert merged["counts"]["observations_out"] > 0
    assert all(o["evidence_refs"] for o in merged["observations"])
    assert all(o["provider"] in providers for o in merged["observations"])
    assert result["execution_mode"] == "read_only_acquisition"
    assert TEST_SECRET not in json.dumps(result)
    assert "SYNTHETIC_SECRET_VALUE" not in json.dumps(result)


def test_acquisition_capability_routing_and_deferred_gaps(env, settings, tmp_path, fixtures):
    by_po = {(e["provider"], e["operation"]): e["payload"] for e in fixtures}
    def handler(**kw):
        pid = kw["provider"]
        if pid == "otx":
            return _ok(by_po[("otx", "indicator_general")], provider=pid)
        if pid == "abuseipdb":
            return _ok(by_po[("abuseipdb", "check")], provider=pid)
        return _ok({"results": []}, provider=pid)
    eng, fake, health = _engine(settings, env, handler, tmp_path)
    # No providers supplied: capability routing fills providers from planner tags/status.
    plan = {"entities": ["8.8.8.8"], "capabilities": ["ioc_reputation", "infrastructure_search"], "operations": []}
    norm, gaps = prepare_plan(plan, env=env, settings=settings, health=health, profile="standard")
    ids = [p["id"] for st in norm["steps"] for p in st["providers"]]
    assert "virustotal" in ids and "abuseipdb" in ids
    cats = {g.get("reason_category") for g in norm["gaps"]}
    assert "quota_exhaustion" in cats and "permission_restriction" in cats
    # Explicit unavailable providers are preserved as gaps and not executed.
    # Phase 3C: internet_archive is now implemented; explicit capability mismatch is reported.
    plan2 = {"entities": ["example.com"], "providers": ["threatbook", "kaspersky_ff", "internet_archive", "silentpush"],
             "capabilities": ["ioc_reputation"], "operations": []}
    norm2, gaps2 = prepare_plan(plan2, env=env, settings=settings, health=health)
    cats = {g.get("reason_category") for g in norm2["gaps"]}
    assert "missing_credential" in cats
    assert "permission_restriction" in cats
    assert "deferred_to_phase3c" not in cats
    result = eng.execute(norm2)
    assert result["tasks_executed"] == 0
    assert result["stats"]["gaps"] >= 3


def test_acquisition_pagination_truncation_and_narrowing(env, settings, tmp_path, fixtures):
    payload_res = {"data": [{"id": "r1", "type": "resolution",
                             "attributes": {"host_name": "example.com", "ip_address": "93.184.216.34"}}],
                   "meta": {"cursor": "p2"}, "links": {"next": "x"}}
    calls = {"n": 0}
    def handler(**kw):
        calls["n"] += 1
        pid = kw["provider"]
        if pid == "virustotal":
            # page 2 has no cursor and a second IP
            params = kw.get("params") or {}
            if params.get("cursor") == "p2":
                return _ok({"data": [{"id": "r2", "type": "resolution",
                                      "attributes": {"host_name": "example.com", "ip_address": "93.184.216.35"}}],
                            "meta": {}}, provider=pid)
            return _ok(payload_res, provider=pid)
        return _ok({"results": [{"indicator": "8.8.8.8"}]}, provider=pid)
    eng, fake, health = _engine(settings, env, handler, tmp_path)
    plan = {"plan_id": "plan_pag", "steps": [{"step_id": "s1", "providers": ["virustotal"],
                                              "entities": ["example.com"],
                                              "operations": [{"provider": "virustotal",
                                                              "operation": "domain_resolutions",
                                                              "entity": "example.com", "options": {"limit": 2}}]}]}
    norm, _ = prepare_plan(plan, env=env, settings=settings, health=health)
    result = eng.execute(norm)
    res = result["provider_results"][0]
    assert res["status"] == "ok"
    assert res["provider_meta"]["pages"] == 2 and res["provider_meta"]["pagination_complete"] is True
    ips = [o["value"]["ip"] for o in res["observations"] if o["attribute"] == "resolution"]
    assert set(ips) == {"93.184.216.34", "93.184.216.35"}
    assert len(res["relationships"]) == 2
    # max_pages=1 -> partial + explicit incomplete_pagination gap
    eng.budgets["max_pages"] = 1
    result2 = eng.execute(norm)
    res2 = result2["provider_results"][0]
    assert res2["status"] == "partial"
    assert any(g.get("reason_category") == "incomplete_pagination" for g in result2["gaps"])
    # truncated response -> partial + truncated_response gap; narrowing retries with reduced limit.
    state = {"calls": 0}
    def narrow_handler(**kw):
        state["calls"] += 1
        if state["calls"] == 1:
            return HttpResult(provider="virustotal", method="GET", url="x", status=200, ok=True,
                              bytes_read=1024, truncated=True, text="{", json_data=None)
        return _ok({"data": [{"id": "r1", "type": "resolution",
                              "attributes": {"host_name": "example.com", "ip_address": "93.184.216.34"}}],
                    "meta": {}}, provider="virustotal")
    eng2, fake2, _ = _engine(settings, env, narrow_handler, tmp_path / "narrow")
    eng2.budgets["max_pages"] = 1
    plan_n = copy.deepcopy(plan)
    plan_n["steps"][0]["operations"][0]["options"] = {"limit": 20}
    norm_n, _ = prepare_plan(plan_n, env=env, settings=settings, health=health)
    out_n = eng2.execute(norm_n)
    rn = out_n["provider_results"][0]
    assert rn["status"] == "ok" and rn["provider_meta"]["narrowed"] is True
    assert state["calls"] >= 2


def test_acquisition_failure_short_circuit_and_cache(env, settings, tmp_path):
    state = {"calls": 0}
    def handler(**kw):
        state["calls"] += 1
        if kw["provider"] == "virustotal":
            return HttpResult(provider="virustotal", method="GET", url="x", status=429, ok=False,
                              text="rate limit", error="rate limit", rate_limited=True, attempts=1)
        return _ok({"license": {"ok": True}}, provider=kw["provider"])
    eng, fake, health = _engine(settings, env, handler, tmp_path, use_cache=True)
    plan = {"plan_id": "plan_fail", "steps": [{"step_id": "s1", "providers": ["virustotal"],
                                              "entities": ["a.example.com", "b.example.com"],
                                              "operations": [{"provider": "virustotal", "operation": "domain_report"}]}]}
    norm, _ = prepare_plan(plan, env=env, settings=settings, health=health)
    result = eng.execute(norm)
    assert result["tasks_planned"] == 2
    assert any(r["status"] == "quota_blocked" for r in result["provider_results"])
    # After first quota failure, provider is blocked; second task skipped with explicit gap.
    assert any(g.get("reason_category") in ("quota_exhaustion", "provider_unavailable") for g in result["gaps"])
    # Cache test on a healthy provider
    state2 = {"calls": 0}
    def healthy(**kw):
        state2["calls"] += 1
        return _ok({"query_status": "ok", "data": []}, provider=kw["provider"])
    eng2, fake2, health2 = _engine(settings, env, healthy, tmp_path / "cachetest", use_cache=True)
    plan2 = _structured_plan("malwarebazaar", "recent", options={})
    plan2["steps"] = [{"step_id": "s1", "providers": ["malwarebazaar"], "entities": [],
                       "operations": [{"provider": "malwarebazaar", "operation": "recent"}]}]
    norm2, _ = prepare_plan(plan2, env=env, settings=settings, health=health2)
    r1 = eng2.execute(norm2)
    r2 = eng2.execute(norm2)
    assert state2["calls"] == 1
    assert r2["cache_hits"] == 1
    assert r2["provider_results"][0]["provider_meta"].get("cache_hit") is True


def test_cli_ops_and_no_secret_leak(env):
    import subprocess, os
    proc_env = dict(os.environ)
    proc_env["HERMES_TI_CACHE_DIR"] = "/tmp/ti-phase3a-cli-test"
    out = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "ops", "--json"],
                         capture_output=True, text=True, env=proc_env, timeout=30)
    assert out.returncode == 0, out.stderr
    d = json.loads(out.stdout)
    assert d["implemented_count"] == len(ADAPTERS) and d["deferred_count"] == len(DEFERRED_TO_3B_3C)
    out2 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "ops", "--provider", "virustotal", "--json"],
                          capture_output=True, text=True, env=proc_env, timeout=30)
    assert out2.returncode == 0
    ops = json.loads(out2.stdout)["providers"][0]["operations"]
    assert any(o["operation"] == "intelligence_search" for o in ops)
    assert TEST_SECRET not in out.stdout + out.stderr + out2.stdout
