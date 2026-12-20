import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES, SCRIPTS
from ti_lib.config import Settings
from ti_lib.health import HealthTracker
from ti_lib.planner import (INTENT_DEFINITIONS, PROFILES, PROVIDER_CAPABILITY_TAGS,
                            build_plan, parse_request, resolve_profile)
from ti_lib.registry import PROVIDERS, auth_env_names

TEST_SECRET = "PHASE2B_DUMMY_SECRET_VALUE_98765"
MISSING_PROVIDERS = {"kaspersky_ff", "threatbook", "cyberbriefing"}
OPTIONAL_SKIP_ENV = {"PULSEDIVE_API_KEY", "RANSOMLOOK_API_KEY"}


def make_env():
    env = {}
    for p in PROVIDERS:
        if p["id"] in MISSING_PROVIDERS:
            continue
        for name in auth_env_names(p):
            if name in OPTIONAL_SKIP_ENV:
                continue
            env[name] = TEST_SECRET
    return env


@pytest.fixture
def env():
    return make_env()


@pytest.fixture
def requests_fixture():
    return {item["name"]: item["request"] for item in
            json.loads((FIXTURES / "requests_phase2b.json").read_text())}


def all_text(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


def test_profiles_and_overrides(env):
    req = "Investigate 8.8.8.8"
    plans = {name: build_plan(req, profile=name, env=env) for name in PROFILES}
    q, s, d = plans["quick"], plans["standard"], plans["deep"]
    assert q["budgets"]["providers_per_capability"] == 2
    assert s["profile"]["settings"]["providers_per_capability"] == 6
    assert d["profile"]["settings"]["providers_per_capability"] == 999
    assert q["budgets"]["max_pages"] < s["budgets"]["max_pages"] < d["budgets"]["max_pages"]
    assert q["budgets"]["timeout"] < s["budgets"]["timeout"] < d["budgets"]["timeout"]
    qprov = sum(len(st["providers"]) for st in q["steps"])
    sprov = sum(len(st["providers"]) for st in s["steps"])
    dprov = sum(len(st["providers"]) for st in d["steps"])
    assert qprov <= sprov <= dprov
    assert sum(len(st["deferred_providers"]) for st in q["steps"]) > 0
    assert sum(len(st["deferred_providers"]) for st in s["steps"]) >= 0
    # Deep selects all available providers, so no profile-deferred entries.
    assert sum(len(st["deferred_providers"]) for st in d["steps"]) == 0
    # Quick profile's deferred providers are explicit unresolved steps, not silent drops.
    assert any(u["type"] == "profile_deferred" and u["reason_category"] == "deferred_by_profile" for u in q["unresolved_steps"])
    # Overrides apply and are recorded.
    ov = build_plan(req, profile="quick", env=env,
                    overrides=["providers_per_capability=3", "max_pages=2", "timeout=12.5"])
    assert ov["profile"]["name"] == "quick"
    assert ov["profile"]["settings"]["providers_per_capability"] == 3
    assert ov["profile"]["settings"]["max_pages"] == 2
    assert ov["profile"]["settings"]["timeout"] == 12.5
    assert ov["profile"]["overrides"]["providers_per_capability"] == 3
    with pytest.raises(ValueError):
        resolve_profile("standard", ["unknown_key=1"])
    with pytest.raises(ValueError):
        resolve_profile("bogus")
    # include/exclude overrides
    inc = build_plan(req, profile="quick", env=env, overrides=["include_providers=netlas"])
    assert any(p["id"] == "netlas" for st in inc["steps"] for p in st["providers"])
    exc = build_plan(req, profile="standard", env=env, overrides=["exclude_providers=virustotal"])
    assert all(p["id"] != "virustotal" for st in exc["steps"] for p in st["providers"])
    assert any(u["type"] == "excluded_by_override" and u["provider"] == "virustotal" for u in exc["unresolved_steps"])


def test_capability_provider_selection_complementary(env):
    plan = build_plan("Investigate 8.8.8.8", profile="standard", env=env)
    step = plan["steps"][0]
    ids = [p["id"] for p in step["providers"]]
    for expected in ("virustotal", "etugen", "kaspersky_tip", "shodan", "abuseipdb"):
        assert expected in ids, expected
    assert step["providers"][0]["role"] == "primary"
    assert any(p["role"] == "complementary" for p in step["providers"])
    assert step["status"] == "planned"
    assert "ioc_reputation" in step["capability_coverage"]
    assert step["capability_coverage"]["ioc_reputation"]["blocked"]
    # Every selected provider is indeed tagged with at least one requested capability.
    for p in step["providers"]:
        assert set(p["capabilities"]) & set(step["capabilities"])
    # Capability tag coverage: all intent capabilities have at least one tagged provider.
    all_caps = set()
    for d in INTENT_DEFINITIONS.values():
        all_caps.update(d["capabilities"])
    tag_caps = set().union(*PROVIDER_CAPABILITY_TAGS.values())
    assert all_caps <= tag_caps
    for p in PROVIDERS:
        assert set(PROVIDER_CAPABILITY_TAGS.get(p["id"], set()))


def test_failure_categories_and_gaps(env):
    plan = build_plan("Use Censys and Silent Push to map exposed services for example.com and check GitHub for leaked API keys",
                      profile="standard", env=env)
    cats = {g["reason_category"] for g in plan["gaps"]}
    assert "quota_exhaustion" in cats       # Censys 0 credits
    assert "permission_restriction" in cats  # Silent Push 403 permission_denied
    assert "missing_credential" in cats      # Kaspersky FF / ThreatBook / CyberBriefing
    # Phase 3C: GitHub public endpoints are verified keyless; invalid GITHUB_TOKEN is not used.
    assert any(p["id"] == "github" for st in plan["steps"] for p in st["providers"])
    # Unsupported capability (TwitterAPI.io discontinued) via social OSINT request
    plan2 = build_plan("Research social media threats on TwitterAPI.io about a new campaign",
                       profile="standard", env=env)
    cats2 = {g["reason_category"] for g in plan2["gaps"]}
    assert "unsupported_capability" in cats2
    # Planned blocked providers are preserved even when alternatives exist.
    providers_blocked = [b["id"] for st in plan["steps"] for b in st["blocked_providers"]]
    assert "censys" in providers_blocked and "silentpush" in providers_blocked
    assert "github" not in providers_blocked
    # No fabricated provider result payloads in a plan.
    text = all_text(plan)
    assert '"observations":' not in text and '"provider_results":' not in text
    assert plan["execution_mode"] == "plan_only_phase2b"
    assert plan["recursion_policy"]["traversal_engine"] == "deferred_to_phase4"
    # Every gap carries a failure category and reason.
    for g in plan["gaps"]:
        assert g.get("reason_category") and g.get("reason")
    # Unresolved steps preserve the blocked providers.
    assert any(u.get("provider") == "censys" and u["reason_category"] == "quota_exhaustion" for u in plan["unresolved_steps"])


def test_dynamic_health_quota_state(env, tmp_path):
    settings = Settings(cache_dir=tmp_path / "cache")
    from ti_lib.config import Redactor
    health = HealthTracker(settings, Redactor(env), path=tmp_path / "cache" / "health.json")
    health._put("validin", "quota-blocked", "HTTP 429 rate limit", ttl=300)
    plan = build_plan("Investigate example.com", profile="deep", env=env, health=health)
    gaps = [g for g in plan["gaps"] if g.get("provider") == "validin"]
    assert gaps and gaps[0]["reason_category"] == "quota_exhaustion"
    assert all(p["id"] != "validin" for st in plan["steps"] for p in st["providers"])


def test_representative_requests(env, requests_fixture):
    plans = {}
    for name, req in requests_fixture.items():
        plans[name] = build_plan(req, profile="standard", env=env, as_of="2026-12-20T12:00:00Z")

    p = plans["single_ioc"]
    assert p["intent"]["types"] == ["ioc_investigation"]
    assert p["entities"][0]["canonical"] == "8.8.8.8"
    assert p["entities"][0]["type"] == "ipv4"
    assert p["steps"][0]["status"] == "planned"

    p = plans["bulk_ioc"]
    assert p["intent"]["types"] == ["bulk_ioc_investigation"]
    types = {e["type"] for e in p["entities"]}
    assert {"ipv4", "domain", "url", "sha256"} <= types
    assert "findings_table" in p["constraints"]["expected_outputs"]
    assert "bulk" in " ".join(p["steps"][0]["methods"]).lower()

    p = plans["malware_then_enrich"]
    assert "malware_analysis" in p["intent"]["types"] and "ioc_investigation" in p["intent"]["types"]
    assert any(s["skill"] == "malware-re" for s in p["skills"])
    mal_step = next(s for s in p["steps"] if s["intent"] == "malware_analysis")
    pids = {x["id"] for x in mal_step["providers"]}
    assert {"virustotal", "triage", "hybrid_analysis", "malwarebazaar", "malshare", "yaraify"} <= pids

    p = plans["geographic_sector_temporal"]
    assert "ransomware_investigation" in p["intent"]["types"]
    assert p["constraints"]["geography"] == ["Germany"]
    assert p["constraints"]["sector"] == ["healthcare"]
    assert p["constraints"]["temporal"]["days"] == 30
    assert p["constraints"]["temporal"]["raw"] == "last 30 days"
    assert p["constraints"]["temporal"]["start"].startswith("2026-11-20")
    rprov = {x["id"] for st in p["steps"] for x in st["providers"]}
    assert {"ransomware_live", "ransomlook"} <= rprov

    p = plans["sector_landscape"]
    assert "sector_investigation" in p["intent"]["types"] and "geographic_investigation" in p["intent"]["types"]
    assert p["constraints"]["geography"] == ["Singapore"]
    assert p["constraints"]["sector"] == ["finance"]
    assert p["constraints"]["temporal"]["year"] == 2026

    p = plans["ransomware"]
    assert "ransomware_investigation" in p["intent"]["types"]
    assert p["constraints"]["sector"] == ["manufacturing"]
    assert p["constraints"]["temporal"]["days"] == 90

    p = plans["phishing"]
    assert "phishing_investigation" in p["intent"]["types"]
    assert any(e["canonical"] == "secure-login-example.com" for e in p["entities"])
    pprov = {x["id"] for st in p["steps"] for x in st["providers"]}
    assert {"urlscan", "urlhaus", "virustotal"} <= pprov
    assert any(s["skill"] == "email-security" for s in p["skills"])

    p = plans["offensive_ai"]
    assert "offensive_ai_investigation" in p["intent"]["types"]
    assert any("web_search" in st["external_tools"] for st in p["steps"])
    assert p["constraints"]["temporal"] is None
    assert any(w["type"] == "missing_temporal_window" for w in p["scope_warnings"])

    p = plans["emerging_threat"]
    assert "emerging_threat_investigation" in p["intent"]["types"]
    assert p["constraints"]["temporal"]["days"] == 7

    p = plans["actor_attribution"]
    assert "attribution_investigation" in p["intent"]["types"]
    assert "attribution_assessment" in p["constraints"]["expected_outputs"]
    assert any(s.get("contract_id") == "attribution-methodology" for s in p["skills"])
    assert any(s["skill"] == "apt-report-writing" for s in p["skills"])
    assert "APT29" in p["keywords"] or "apt29" in " ".join(p["keywords"]).lower()

    p = plans["actor_ransomware"]
    assert "actor_research" in p["intent"]["types"] and "ransomware_investigation" in p["intent"]["types"]
    rprov = {x["id"] for st in p["steps"] for x in st["providers"]}
    assert {"ransomware_live", "ransomlook", "virustotal", "etugen"} <= rprov

    p = plans["dfir_enrichment"]
    assert "dfir_enrichment" in p["intent"]["types"]
    skill_names = {s["skill"] for s in p["skills"]}
    assert {"windows-dfir", "dfir-pc", "threat-hunting", "grounded-citations"} <= skill_names
    assert "detection_rules" in p["constraints"]["expected_outputs"]
    assert any(g["type"] == "skill_unavailable" and g["reason_category"] == "unavailable" for g in p["gaps"])

    p = plans["vulnerability_compound"]
    assert "vulnerability_investigation" in p["intent"]["types"]
    assert any(e["type"] == "cve" and e["canonical"] == "CVE-2024-3400" for e in p["entities"])
    assert p["constraints"]["temporal"] is None  # CVE year must not become a timeframe
    assert "vulnerability_assessment" in p["constraints"]["expected_outputs"]

    p = plans["unavailable_providers"]
    assert "repository_research" in p["intent"]["types"]
    cats = {g["reason_category"] for g in p["gaps"]}
    assert {"quota_exhaustion", "permission_restriction", "missing_credential"} <= cats
    assert any(g.get("provider") == "censys" and g["reason_category"] == "quota_exhaustion" for g in p["gaps"])
    assert any(g.get("provider") == "silentpush" and g["reason_category"] == "permission_restriction" for g in p["gaps"])
    # Alternatives still cover the capability.
    assert any(x["id"] in ("virustotal", "shodan", "fofa") for st in p["steps"] for x in st["providers"])

    p = plans["incomplete_intelligence"]
    assert "social_osint_investigation" in p["intent"]["types"] or "repository_research" in p["intent"]["types"]
    assert p["constraints"]["temporal"] is None
    assert any(w["type"] == "incomplete_request" for w in p["scope_warnings"])
    cats = {g["reason_category"] for g in p["gaps"]}
    assert "unsupported_capability" in cats and "missing_credential" in cats
    # Provider hostnames in natural language must not be treated as IOCs.
    assert all(e["type"] != "domain" for e in p["entities"])

    p = plans["evidence_validation"]
    assert p["intent"]["types"] == ["evidence_validation"]
    assert {"grounded-citations", "apt-report-writing"} <= {s["skill"] for s in p["skills"]}


def test_skill_routing_contracts(env):
    p = build_plan("Analyze malware sample 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", profile="standard", env=env)
    mal = next(s for s in p["skills"] if s["skill"] == "malware-re")
    assert mal["mode"] == "selective_load" and "static-only" in mal["contract"]
    assert any(r["path"] == "references/routing-contracts.md" for r in p["references"])
    p2 = build_plan("Produce a flash report on 8.8.8.8", profile="standard", env=env)
    assert any(s["skill"] == "apt-report-writing" for s in p2["skills"])
    assert "flash_report" in p2["constraints"]["expected_outputs"]
    p3 = build_plan("Create Sigma detection rules for 8.8.8.8", profile="standard", env=env)
    assert any(s["skill"] == "threat-hunting" for s in p3["skills"])
    assert "detection_rules" in p3["constraints"]["expected_outputs"]
    p4 = build_plan("Attribute campaign activity to APT29", profile="standard", env=env)
    attr = next(s for s in p4["skills"] if s.get("contract_id") == "attribution-methodology")
    assert attr["availability"] == "phase7_planned" and "evidence" in attr["contract"].lower()
    p5 = build_plan("Enrich DFIR evidence from host <DFIR_HOSTNAME> with IP 8.8.8.8", profile="standard", env=env)
    assert any(s["skill"] == "windows-dfir" for s in p5["skills"])
    assert any(s["skill"] == "dfir-pc" and s["availability"] == "unavailable_observed" for s in p5["skills"])
    # Progressive disclosure: single IOC plan does not load DFIR/attribution references.
    p6 = build_plan("Investigate 8.8.8.8", profile="standard", env=env)
    refs = {r["path"] for r in p6["references"]}
    assert "references/routing-contracts.md" not in refs
    assert "references/provider-registry.md" in refs
    # Plan schema completeness and deterministic id
    for key in ("schema_version", "plan_id", "intent", "entities", "constraints", "steps", "skills",
                "references", "capability_coverage", "gaps", "unresolved_steps", "completion_criteria",
                "budgets", "execution_mode", "scope_warnings", "recursion_policy"):
        assert key in p6
    assert p6["schema_version"] == "hermes-ti.plan/1.0"
    assert p6["plan_id"] == build_plan("Investigate 8.8.8.8", profile="standard", env=env)["plan_id"]
    assert p6["steps"][0]["completion_criteria"]


def test_cli_plan_profiles_and_schema(tmp_path):
    env_file = tmp_path / "test.env"
    env_map = make_env()
    env_file.write_text("\n".join(f"{k}={v}" for k, v in env_map.items()) + "\n")
    proc_env = dict(os.environ)
    proc_env["HERMES_TI_CACHE_DIR"] = str(tmp_path / "cache")
    base = [sys.executable, str(SCRIPTS / "ti.py"), "--env-path", str(env_file)]

    out = subprocess.run(base + ["plan", "--request", "Investigate 8.8.8.8", "--profile", "quick",
                                 "--no-health", "--json", "--override", "providers_per_capability=2"],
                         capture_output=True, text=True, env=proc_env, timeout=30)
    assert out.returncode == 0, out.stderr
    plan = json.loads(out.stdout)
    assert plan["profile"]["name"] == "quick"
    assert plan["profile"]["settings"]["providers_per_capability"] == 2
    assert plan["intent"]["types"] == ["ioc_investigation"]
    assert TEST_SECRET not in out.stdout + out.stderr
    # Secret-scan all CLI outputs even though env values are dummy.
    assert "PHASE2B_DUMMY_SECRET_VALUE_98765" not in out.stdout

    batch = subprocess.run(base + ["plan", "--batch-file", str(FIXTURES / "requests_phase2b.json"),
                                   "--no-health", "--json", "--output", str(tmp_path / "plans.json")],
                           capture_output=True, text=True, env=proc_env, timeout=30)
    assert batch.returncode == 0, batch.stderr
    payload = json.loads(batch.stdout)
    assert payload["count"] == 16 and (tmp_path / "plans.json").exists()
    assert all(item["plan"]["execution_mode"] == "plan_only_phase2b" for item in payload["plans"])
    assert TEST_SECRET not in batch.stdout + batch.stderr

    prof = subprocess.run(base + ["profiles", "--json"], capture_output=True, text=True, env=proc_env, timeout=30)
    assert prof.returncode == 0
    assert set(json.loads(prof.stdout)["profiles"]) == {"quick", "standard", "deep"}

    schema = subprocess.run(base + ["schema", "investigation_plan"], capture_output=True, text=True, env=proc_env, timeout=30)
    assert schema.returncode == 0 and "plan_id" in json.loads(schema.stdout)["fields"]

    bad = subprocess.run(base + ["plan", "--request", "Investigate 8.8.8.8", "--profile", "invalid"],
                         capture_output=True, text=True, env=proc_env, timeout=30)
    assert bad.returncode == 2
