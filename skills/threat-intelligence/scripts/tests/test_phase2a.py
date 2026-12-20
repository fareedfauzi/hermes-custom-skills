import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import FIXTURES, SCRIPTS
from ti_lib.adapters import (AdapterError, AdapterRegistry, GenericProbeAdapter,
                             apply_auth, schema_summary)
from ti_lib.cache import TempCache
from ti_lib.config import Redactor, Settings
from ti_lib.health import HealthTracker, all_status
from ti_lib.http import HttpExecutor, paginate
from ti_lib.registry import BY_ID, PROVIDERS, auth_env_names, credential_status
from ti_lib.schemas import (dedupe_observations, make_error, make_evidence_ref, make_observation,
                            make_provider_result, make_query, make_relationship, merge_provider_results,
                            normalize_entity, validate_ioc, validate_observation,
                            validate_provider_result)

TEST_SECRET = "TEST_SECRET_VALUE_12345"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, obj=None, raw=None, content_type="application/json", headers=None):
        if raw is None:
            raw = json.dumps(obj or {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except BrokenPipeError:
            pass

    def _handle(self):
        state = self.server.state
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        state["paths"].append(u.path)
        state["hits"][u.path] = state["hits"].get(u.path, 0) + 1
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        state["last_headers"] = dict(self.headers)
        state["last_body"] = body.decode("utf-8", errors="replace")
        if u.path == "/ok":
            self._send(200, {"items": [{"id": 1}, {"id": 2}], "next_cursor": None, "status": "ok"})
        elif u.path == "/auth-check":
            self._send(200, {"ok": True})
        elif u.path == "/rate":
            if state["hits"][u.path] == 1:
                self._send(429, {"error": "rate limit"}, headers={"Retry-After": "0.01"})
            else:
                self._send(200, {"ok": True})
        elif u.path == "/retry500":
            if state["hits"][u.path] <= 2:
                self._send(500, {"error": "temporary"})
            else:
                self._send(200, {"ok": True})
        elif u.path == "/fail":
            self._send(500, {"error": "server failure with " + TEST_SECRET})
        elif u.path == "/authfail":
            self._send(401, raw=(FIXTURES / "error_auth.json").read_bytes())
        elif u.path == "/quota":
            self._send(422, raw=(FIXTURES / "error_quota.json").read_bytes())
        elif u.path == "/permission":
            self._send(403, {"error": "permission_denied"})
        elif u.path == "/malformed":
            self._send(200, raw=(FIXTURES / "malformed.txt").read_bytes())
        elif u.path == "/large":
            self._send(200, {"data": "x" * 200000})
        elif u.path == "/slow":
            time.sleep(0.4)
            self._send(200, {"ok": True})
        elif u.path == "/page":
            cursor = (q.get("cursor") or [None])[0]
            pages = json.loads((FIXTURES / "pagination_pages.json").read_text())
            if cursor == "p3":
                self._send(500, {"error": "page 3 failed"})
                return
            page = pages["pages"].get(cursor or "p1")
            if page is None:
                self._send(200, {"items": [], "next_cursor": None})
            else:
                self._send(200, page)
        elif u.path == "/page-partial":
            cursor = (q.get("cursor") or [None])[0]
            pages = json.loads((FIXTURES / "pagination_pages.json").read_text())
            if cursor == "p2":
                self._send(500, {"error": "partial failure"})
            else:
                self._send(200, pages["partial"].get(cursor or "p1", {"items": [], "next_cursor": None}))
        elif u.path == "/post-json":
            self._send(200, {"ok": True, "had_json": bool(body)})
        elif u.path == "/post-form":
            self._send(200, {"ok": True, "had_form": b"query=" in body})
        else:
            self._send(404, {"error": "not found"})

    do_GET = _handle
    do_POST = _handle


@pytest.fixture
def live_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.state = {"hits": {}, "paths": [], "last_headers": {}, "last_body": ""}
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}", server.state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.fixture
def runtime(tmp_path, live_server):
    base_url, state = live_server
    settings = Settings(
        concurrency=2, timeout=1.0, max_retries=2, backoff_base=0.001,
        max_retry_wait=0.05, max_bytes=500000, cache_dir=tmp_path / "cache",
        cache_ttl=3600,
    )
    redactor = Redactor({}, extra_secrets=[TEST_SECRET])
    health = HealthTracker(settings, redactor, path=tmp_path / "cache" / "health.json")
    executor = HttpExecutor(settings, redactor, health=health, sleep_fn=lambda s: None)
    return base_url, state, settings, redactor, health, executor


# ---------------- HTTP execution, auth, retries, limits ----------------

def test_auth_headers_and_never_leak_secret(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    env = {"VIRUSTOTAL_API_KEY": TEST_SECRET}
    headers, params = apply_auth(BY_ID["virustotal"], env, redactor)
    assert headers == {"x-apikey": TEST_SECRET}
    res = executor.request("virustotal", "GET", base_url + "/auth-check", headers=headers)
    assert res.ok and res.status == 200
    assert state["last_headers"].get("x-apikey") == TEST_SECRET
    assert TEST_SECRET not in json.dumps(res.summary())
    assert "?" not in res.url
    # Query-param auth: URL returned to agent must never contain the query string.
    res2 = executor.request("shodan", "GET", base_url + "/auth-check", params={"key": TEST_SECRET})
    assert res2.ok
    assert state["last_headers"]["User-Agent"] == "HermesTI/2.0"
    assert TEST_SECRET not in json.dumps(res2.summary())
    assert res2.url.endswith("/auth-check")
    # Error messages echoing a secret are redacted.
    res3 = executor.request("test", "GET", base_url + "/fail")
    assert not res3.ok
    assert TEST_SECRET not in (res3.error or "")
    assert "***REDACTED***" in (res3.error or "")


def test_retries_rate_limit_and_backoff(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    res = executor.request("test", "GET", base_url + "/rate")
    assert res.ok and res.attempts == 2
    assert state["hits"]["/rate"] == 2
    res2 = executor.request("test", "GET", base_url + "/retry500")
    assert res2.ok and res2.attempts == 3
    assert state["hits"]["/retry500"] == 3


def test_malformed_and_truncated_large_response(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    res = executor.request("test", "GET", base_url + "/malformed")
    assert res.ok and res.json_data is None and res.status == 200
    big = executor.request("test", "GET", base_url + "/large", max_bytes=1024)
    assert big.ok and big.truncated is True
    assert big.bytes_read <= 1024
    assert big.json_data is None
    assert big.bytes_read == 1024


def test_timeout_and_partial_failure(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    settings.timeout = 0.1
    settings.max_retries = 1
    res = executor.request("test", "GET", base_url + "/slow")
    assert not res.ok and res.attempts == 2
    assert "Timeout" in (res.error or "")
    # execute_many returns individual failures without raising.
    results = executor.execute_many([
        {"provider": "p1", "method": "GET", "url": base_url + "/ok"},
        {"provider": "p2", "method": "GET", "url": base_url + "/fail"},
    ])
    assert [r.provider for r in results] == ["p1", "p2"]
    assert results[0].ok and not results[1].ok


def test_quota_auth_permission_and_health(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    quota = executor.request("censys", "GET", base_url + "/quota")
    assert quota.status == 422 and quota.quota_signal and not quota.ok
    assert health.get("censys")["status"] == "quota-blocked"
    authfail = executor.request("github", "GET", base_url + "/authfail")
    assert authfail.status == 401 and authfail.auth_failed
    assert TEST_SECRET not in (authfail.error or "")
    assert health.get("github")["status"] == "unsupported"
    perm = executor.request("silentpush", "GET", base_url + "/permission")
    assert perm.status == 403 and perm.permission_denied
    assert health.get("silentpush")["status"] == "quota-blocked"
    ok = executor.request("virustotal", "GET", base_url + "/ok")
    assert ok.ok and health.get("virustotal")["status"] == "verified"


def test_post_json_and_form(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    r1 = executor.request("test", "POST", base_url + "/post-json", json_body={"query": "get_iocs"})
    assert r1.ok and r1.json_data["had_json"]
    r2 = executor.request("test", "POST", base_url + "/post-form", data={"query": "get_info"})
    assert r2.ok and r2.json_data["had_form"]


def test_pagination_fixture_complete_duplicate_and_partial(runtime):
    base_url, state, settings, redactor, health, executor = runtime
    pages = json.loads((FIXTURES / "pagination_pages.json").read_text())

    def fetch(cursor, limit):
        p = pages["pages"].get(cursor or "p1")
        if p is None:
            return {"items": [], "next_cursor": None}
        return p

    out = paginate(fetch, max_pages=5, page_limit=2)
    assert [i["id"] for i in out.items] == [1, 2, 3]
    assert out.pages == 2 and out.complete is True and out.error is None

    def fetch_dup(cursor, limit):
        return pages["duplicate_cursor"].get(cursor or "p1")

    dup = paginate(fetch_dup, max_pages=5, page_limit=2)
    assert dup.error == "duplicate_cursor" and [i["id"] for i in dup.items] == [1, 2]

    def fetch_partial(cursor, limit):
        if cursor == "p2":
            raise RuntimeError("partial page failure")
        return pages["partial"][cursor or "p1"]

    part = paginate(fetch_partial, max_pages=5, page_limit=2)
    assert part.pages == 1 and part.complete is False and "partial_failure" in part.error
    assert [i["id"] for i in part.items] == [1]

    # Bounded via live HTTP pagination endpoint (fixture data served over HTTP).
    def fetch_http(cursor, limit):
        r = executor.request("test", "GET", base_url + "/page", params={"cursor": cursor} if cursor else None)
        if not r.ok:
            raise RuntimeError(r.error)
        return r.json_data

    live = paginate(fetch_http, max_pages=2, page_limit=2)
    assert [i["id"] for i in live.items] == [1, 2, 3]
    assert live.complete is True


# ---------------- schemas, normalization, provenance, dedup ----------------

def test_ioc_validation_and_normalization():
    assert normalize_entity("8.8.8.8")["type"] == "ipv4"
    assert normalize_entity("2001:4860:4860::8888")["type"] == "ipv6"
    d = normalize_entity("Example[.]COM.")
    assert d["valid"] and d["type"] == "domain" and d["canonical"] == "example.com"
    u = normalize_entity("hxxp://Example.com/a?b=1#frag")
    assert u["type"] == "url" and u["canonical"] == "http://example.com/a?b=1"
    assert normalize_entity("A" * 32)["type"] == "md5"
    assert normalize_entity("A" * 40)["type"] == "sha1"
    assert normalize_entity("A" * 64)["type"] == "sha256"
    assert normalize_entity("cve-2024-12345")["canonical"] == "CVE-2024-12345"
    assert normalize_entity("as15169")["canonical"] == "AS15169"
    assert normalize_entity("analyst@example.com")["type"] == "email"
    bad = validate_ioc("not an indicator !!!")
    assert bad["valid"] is False


def test_dedup_preserves_unique_and_conflicting_findings():
    data = json.loads((FIXTURES / "provider_results_sample.json").read_text())
    merged = merge_provider_results(data["provider_results"])
    assert merged["counts"]["observations_in"] == 3
    assert merged["counts"]["observations_out"] == 2  # duplicate VT observation merged
    assert merged["counts"]["relationships_in"] == 1
    vt_obs = [o for o in merged["observations"] if o["provider"] == "virustotal"][0]
    assert vt_obs["_merged_count"] == 2
    assert len(vt_obs["evidence_refs"]) == 2
    assert "categories" in vt_obs["provider_fields"]
    assert "last_analysis_stats" in vt_obs["provider_fields"]
    assert vt_obs["first_seen"] == "2024-01-01T00:00:00Z"
    assert vt_obs["last_seen"] == "2026-12-20T00:00:00Z"
    finding = [f for f in merged["findings"] if f["attribute"] == "reputation"][0]
    assert finding["conflict"] is True
    assert len(finding["values"]) == 2
    assert set(finding["providers"]) == {"etugen", "virustotal"}
    assert validate_provider_result(data["provider_results"][0]) == []
    assert validate_observation(merged["observations"][0]) == []
    assert validate_observation({"provider": "x"})  # missing fields detected


def test_schema_factories_and_relationship_dedup():
    ent = normalize_entity("8.8.8.8")
    q = make_query("virustotal", ent, {"limit": 1})
    assert q["query_id"].startswith("q_")
    ref = make_evidence_ref("virustotal", q["query_id"], raw_ref="raw/x.json", digest="abc")
    o1 = make_observation("virustotal", ent, "asn", "AS15169", query_id=q["query_id"], evidence_refs=[ref])
    o2 = make_observation("virustotal", ent, "asn", "AS15169", query_id=q["query_id"], evidence_refs=[ref])
    assert len(dedupe_observations([o1, o2])) == 1
    r1 = make_relationship("example.com", "resolves_to", "93.184.216.34", provider="vt", query_id=q["query_id"])
    r2 = make_relationship("example.com", "resolves_to", "93.184.216.34", provider="vt", query_id=q["query_id"])
    merged = merge_provider_results([make_provider_result("vt", q["query_id"], relationships=[r1, r2])])
    assert len(merged["relationships"]) == 1
    assert merged["relationships"][0]["_merged_count"] == 2
    err = make_error("vt", "rate_limited", "HTTP 429", retryable=True, status_code=429)
    assert err["retryable"] and err["schema_version"] == "hermes-ti/1.0"


def test_cache_ttl_and_cleanup(tmp_path):
    cache = TempCache(tmp_path / "cache", ttl=60)
    cache.put("fresh", {"a": 1})
    cache.put("stale", {"b": 2}, ttl=0)
    time.sleep(0.02)
    assert cache.get("fresh") == {"a": 1}
    assert cache.get("stale") is None
    cache.put("stale2", {"c": 3}, ttl=0)
    time.sleep(0.02)
    out = cache.cleanup()
    assert out["removed"] >= 1 and out["kept"] >= 1
    stats = cache.stats()
    assert stats["entries"] >= 1 and stats["bytes"] >= 0


def test_default_health_state_survives_cache_cleanup(tmp_path):
    settings = Settings(cache_dir=tmp_path / "cache2", cache_ttl=3600)
    redactor = Redactor({})
    health = HealthTracker(settings, redactor)
    health._put("virustotal", "verified", "ok")
    cache = TempCache(settings.cache_dir, settings.cache_ttl)
    cache.put("result", {"x": 1})
    cache.cleanup()
    assert health.get("virustotal")["status"] == "verified"
    assert (settings.cache_dir / "health" / "health.json").exists()


def test_adapter_interface_and_summary_no_values():
    provider = BY_ID["virustotal"]
    headers, params = apply_auth(provider, {"VIRUSTOTAL_API_KEY": TEST_SECRET}, Redactor({}, extra_secrets=[TEST_SECRET]))
    assert headers["x-apikey"] == TEST_SECRET and params == {}
    summary = schema_summary({"token": TEST_SECRET, "nested": {"key": TEST_SECRET}, "items": [{"x": TEST_SECRET}]})
    assert TEST_SECRET not in json.dumps(summary)
    assert "keys" in summary and "children" in summary
    # No-probe providers must fail clearly rather than silently.
    settings = Settings(cache_dir=Path("/tmp/hermes-ti-test-cache"))
    redactor = Redactor({})
    ex = HttpExecutor(settings, redactor)
    adapter = GenericProbeAdapter(BY_ID["censys"], {}, settings, redactor, ex)
    with pytest.raises(AdapterError):
        adapter.build_request("probe")
    # Adapter registry registration path is available for Phase 3.
    reg = AdapterRegistry()
    reg.register("virustotal", GenericProbeAdapter)
    inst = reg.make("virustotal", {"VIRUSTOTAL_API_KEY": TEST_SECRET}, settings, redactor, ex)
    assert isinstance(inst, GenericProbeAdapter)
    assert inst.capabilities() == BY_ID["virustotal"]["capabilities"]


def test_registry_completeness_and_credential_classification(tmp_path):
    expected = {
        "virustotal", "etugen", "kaspersky_tip", "kaspersky_ff", "threatbook", "otx", "pulsedive", "abuseipdb",
        "shodan", "censys", "fofa", "zoomeye", "netlas", "leakix", "validin", "urlscan", "silentpush", "driftnet",
        "dnsdumpster", "malwarebazaar", "threatfox", "urlhaus", "yaraify", "triage", "hybrid_analysis",
        "malshare", "circl_hashlookup", "ransomware_live", "ransomlook", "orkl", "cyberbriefing",
        "malware_news", "twitterapi_io", "github", "internet_archive",
    }
    assert expected <= set(BY_ID)
    allowed = {"verified", "documented", "unconfigured", "quota-blocked", "unsupported"}
    for p in PROVIDERS:
        assert p["status"] in allowed
        assert p["docs"].startswith("http")
        assert p["capabilities"]
        # No credential values can live in the registry.
        assert '"api_key":' not in json.dumps(p)
        assert '"apikey":' not in json.dumps(p)
    assert credential_status(BY_ID["virustotal"], {})["state"] == "missing"
    assert credential_status(BY_ID["circl_hashlookup"], {})["state"] == "not_required"
    assert credential_status(BY_ID["shodan"], {"SHODAN_API_KEY": "x"})["state"] == "configured"
    assert credential_status(BY_ID["censys"], {"CENSYS_API_TOKEN": "a", "CENSYS_ORG_ID": "b"})["configured"]
    settings = Settings(cache_dir=tmp_path / "cache")
    redactor = Redactor({"VIRUSTOTAL_API_KEY": TEST_SECRET})
    health = HealthTracker(settings, redactor, path=tmp_path / "cache" / "health.json")
    statuses = {s["id"]: s["status"] for s in all_status({"VIRUSTOTAL_API_KEY": TEST_SECRET}, health)}
    assert statuses["virustotal"] == "verified"
    assert statuses["censys"] == "unconfigured"  # missing mandatory credentials wins
    assert statuses["kaspersky_ff"] == "unconfigured"


def test_cli_offline_never_prints_secrets(tmp_path):
    env_file = tmp_path / "test.env"
    env_file.write_text(
        f"VIRUSTOTAL_API_KEY={TEST_SECRET}\n"
        f"ETUGEN_API_KEY=ETUGEN_SECRET_ABC123\n"
        f"SHODAN_API_KEY=SHODAN_SECRET_XYZ789\n"
        f"CENSYS_API_TOKEN=CENSYS_TOKEN_123456\n"
        f"CENSYS_ORG_ID=org-test-123\n"
    )
    env = dict(os.environ)
    env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    for args in (["providers", "--json"], ["validate", "--json"], ["config"]):
        out = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "--env-path", str(env_file)] + args,
                             capture_output=True, text=True, env=env, timeout=30)
        assert out.returncode == 0, out.stderr
        combined = out.stdout + out.stderr
        for secret in (TEST_SECRET, "ETUGEN_SECRET_ABC123", "SHODAN_SECRET_XYZ789", "CENSYS_TOKEN_123456"):
            assert secret not in combined
    # Normalized output from fixture should report conflicts and not crash.
    out = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "normalize", "--input",
                          str(FIXTURES / "provider_results_sample.json"), "--summary"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    payload = json.loads(out.stdout)
    assert payload["counts"]["observations_out"] == 2
    assert payload["findings"][0]["conflict"] is True
