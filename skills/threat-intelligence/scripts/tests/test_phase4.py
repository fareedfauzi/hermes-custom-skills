"""Phase 4 tests: workspace, recursive engine, correlation, control, checkpoints, security."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ti_lib.config import Redactor, Settings
from ti_lib.correlation import (TECHNICAL_ENTITY_TYPES, WORKSPACE_ENTITY_TYPES, capabilities_for_type,
                                entity_id_for, extract_entity_candidates_from_observation,
                                extract_text_leads, normalize_workspace_entity)
from ti_lib.health import HealthTracker
from ti_lib.investigation import (INVESTIGATION_PROFILES, INVESTIGATION_SCHEMA, InvestigationEngine,
                                  resolve_investigation_profile, validate_llm_leads)
from ti_lib.providers import ADAPTERS
from ti_lib.registry import PROVIDERS
from ti_lib.schemas import (SCHEMA_VERSION, make_observation, make_provider_result, make_relationship,
                            normalize_entity, utc_now)
from ti_lib.workspace import WORKSPACE_SCHEMA, Workspace, validate_workspace

HERE = Path(__file__).parent
SCRIPTS = HERE.parent
SECRET = "PHASE4_DUMMY_SECRET_987654"
OTHER_ENTITY = "203.0.113.55"


def make_env(omit=()):
    env = {}
    for p in PROVIDERS:
        a = p.get("auth") or {}
        names = ([a.get("env")] if a.get("env") else []) + list((a.get("query_env") or {}).values())
        for n in names:
            if n and n not in omit:
                env[n] = SECRET
    for n in omit:
        env.pop(n, None)
    env["GITHUB_TOKEN"] = "INVALID_PHASE4_GITHUB_TOKEN"
    return env


def _settings(tmp_path):
    return Settings(cache_dir=tmp_path / "cache", max_pages=1, page_limit=20, timeout=5.0, cache_ttl=300,
                    max_nodes=20)


def _health(settings, env, tmp_path):
    return HealthTracker(settings, Redactor(env), path=tmp_path / "cache" / "health" / "health.json")


def _plan_complete_single():
    return {
        "plan_id": "plan_single_complete",
        "steps": [{
            "step_id": "S1", "providers": [{"id": "virustotal"}],
            "entities": [{"schema_version": SCHEMA_VERSION, "type": "ipv4", "value": "203.0.113.10",
                          "canonical": "203.0.113.10", "valid": True, "reason": ""}],
            "capabilities": capabilities_for_type("ipv4"),
        }],
    }


def _empty_result(plan, *, tasks_planned=0, tasks_executed=0, gaps=None, provider_results=None):
    return {
        "plan_id": plan.get("plan_id"), "started_at": utc_now(), "completed_at": utc_now(),
        "elapsed_ms": 1, "tasks_planned": tasks_planned, "tasks_executed": tasks_executed,
        "cache_hits": 0, "provider_results": provider_results or [], "provider_summary": {},
        "gaps": gaps or [], "stats": {"observations": 0, "relationships": 0, "gaps": len(gaps or [])},
    }


def _result_with_obs(plan, provider_results, *, tasks_planned=1, tasks_executed=1, gaps=None):
    res = _empty_result(plan, tasks_planned=tasks_planned, tasks_executed=tasks_executed, gaps=gaps,
                        provider_results=provider_results)
    res["stats"]["observations"] = sum(len(pr.get("observations") or []) for pr in provider_results)
    res["stats"]["relationships"] = sum(len(pr.get("relationships") or []) for pr in provider_results)
    return res


class FakeAcquirer:
    def __init__(self, handler=None, interrupt_on_call=None):
        self.calls = []
        self.handler = handler
        self.interrupt_on_call = interrupt_on_call

    def __call__(self, plan, budgets=None, concurrency=None):
        self.calls.append({"plan": copy.deepcopy(plan), "budgets": dict(budgets or {}), "concurrency": concurrency})
        if self.interrupt_on_call is not None and len(self.calls) == self.interrupt_on_call:
            raise KeyboardInterrupt()
        if self.handler is not None:
            return self.handler(plan, budgets, concurrency)
        return _empty_result(plan, tasks_planned=0, tasks_executed=0)


def _make_engine(tmp_path, handler=None, *, omit=(), overrides=None, plan_builder=None, acquire=None,
                 workspace_path=None, profile="quick", clock=None, use_cache=False):
    env = make_env(omit)
    settings = _settings(tmp_path)
    red = Redactor(env, extra_secrets=[SECRET, "INVALID_PHASE4_GITHUB_TOKEN"])
    health = _health(settings, env, tmp_path)
    acquire_fn = acquire or FakeAcquirer(handler=handler)
    eng = InvestigationEngine(settings, env, red, health, profile=profile, overrides=overrides,
                              workspace_path=workspace_path, use_cache=use_cache, plan_builder=plan_builder,
                              acquire_fn=acquire_fn, clock=clock)
    return eng, acquire_fn


def _step_entities(plan):
    out = []
    for st in plan.get("steps", []):
        for e in st.get("entities") or []:
            if isinstance(e, dict) and e.get("canonical"):
                out.append(e["canonical"])
    return out


def _step_queries(plan):
    out = []
    for st in plan.get("steps", []):
        opts = st.get("options") or {}
        if opts.get("query"):
            out.append(opts["query"])
    return out


# ---------------------------------------------------------------------------
# Workspace schema / resolution / correlation
# ---------------------------------------------------------------------------

def test_workspace_schema_resolution_indexes_and_persistence(tmp_path):
    plan = {"plan_id": "p1", "constraints": {"geography": ["Malaysia"], "sector": ["healthcare"]},
            "intent": {"types": ["cti_osint_investigation"]}, "keywords": ["Malaysia"]}
    ws = Workspace.create("Research Malaysia threat landscape", plan, profile="quick", profile_settings={}, budgets={})
    assert validate_workspace(ws.data) == []
    # Technical canonical resolution: defanged/case/IDN variants collapse; provider hosts rejected.
    e1 = ws.get_or_create_entity("EVIL[.]Example[.]COM", "domain", provider="p1")
    e2 = ws.get_or_create_entity("evil.example.com", "domain", provider="p2")
    assert e1 and e2 and e1["entity_id"] == e2["entity_id"]
    assert "EVIL.Example.COM" in e1["aliases"]
    assert ws.get_or_create_entity("api.shodan.io", "domain") is None  # provider infrastructure host
    assert ws.get_or_create_entity("not a domain", "domain") is None
    # Same label with different type must not merge.
    actor = ws.get_or_create_entity("Storm-3358", "actor")
    actor_alias = ws.get_or_create_entity("Storm 3358", "actor")
    assert actor["entity_id"] != actor_alias["entity_id"]
    # Stable IDs
    assert e1["entity_id"] == entity_id_for("domain", "evil.example.com")
    # Observations: exact duplicate collapsed; same event across providers preserved independently.
    ent_a = normalize_entity("evil.example.com")
    o1 = make_observation("prov_a", ent_a, "reputation_verdict", "malicious", observation_type="enrichment",
                          confidence="high", query_id="q1", verdict="malicious",
                          provider_fields={"url": "https://example.org/report"})
    o2 = make_observation("prov_b", ent_a, "reputation_verdict", "benign", observation_type="enrichment",
                          confidence="medium", query_id="q2", verdict="benign")
    o3 = make_observation("prov_c", ent_a, "reputation_verdict", "malicious", observation_type="enrichment",
                          confidence="medium", query_id="q3", verdict="malicious")
    id1 = ws.add_observation(o1, iteration=1, depth=1)
    id1_dup = ws.add_observation(o1, iteration=1, depth=1)
    id2 = ws.add_observation(o2, iteration=1, depth=1)
    id3 = ws.add_observation(o3, iteration=1, depth=1)
    assert id1 == id1_dup
    assert ws.data["stats"]["duplicate_observations"] == 1
    assert len(ws.data["observations"]) == 3
    # Relationships: observed cross-provider support; cycle detection; derived never identity.
    rel_ab = make_relationship(ent_a, "mentions", normalize_entity("203.0.113.10"), provider="prov_a", query_id="q1")
    ws.add_relationship(rel_ab, iteration=1)
    ws.add_relationship({**rel_ab, "provider": "prov_b"}, iteration=1)
    ws.add_relationship(make_relationship(normalize_entity("203.0.113.10"), "communicates_with", ent_a,
                                          provider="prov_c", query_id="q3"), iteration=1)
    # Guard: derived identity/attribution edges are refused.
    bad = ws._store_relationship(actor, actor_alias, "same_actor", origin="derived", tentative=True)
    assert bad is None
    assert ws._store_relationship(actor, actor_alias, "alias", origin="observed", provider="prov_a") is not None
    ws.refresh_correlation()
    # Contradiction preserved with all conflicting values/providers.
    contras = list(ws.data["contradictions"].values())
    assert len(contras) == 1
    c = contras[0]
    assert c["status"] == "unresolved" and c["attribute"] == "verdict"
    assert {v["value"] for v in c["values"]} == {"malicious", "benign"}
    assert {"prov_a", "prov_b", "prov_c"} <= set(c["providers"])
    # Cross-provider relationship validated; derived relations exist but no actor identity inference.
    rel = next(r for r in ws.data["relationships"].values()
               if r["source"]["canonical"] == "evil.example.com" and r["relation"] == "mentions")
    assert rel["validation"] == "cross_provider_supported" and rel["supporting_source_count"] == 2
    assert all(r.get("origin") == "observed" or r.get("tentative") is True for r in ws.data["relationships"].values())
    assert not any(r.get("relation") in ("same_actor", "same_as", "attributed_to", "equivalent_actor")
                   for r in ws.data["relationships"].values())
    # Cycles detected and reported (A->B and B->A observed).
    assert len(ws.data["cycles"]) >= 1
    # Derived cluster is tentative and never asserts identity.
    assert ws.data["activity_clusters"]
    assert all(cl.get("tentative") and cl.get("identity_inference") is False for cl in ws.data["activity_clusters"])
    # Unique events/dedup grouping preserves source independence.
    assert len(ws.data["events"]) == 2  # one unique event per (entity, attribute, value)
    mal_event = next(ev for ev in ws.data["events"].values() if ev["value"] == "malicious")
    assert mal_event["deduplicated_sources"] is True
    assert {"prov_a", "prov_c"} <= set(mal_event["providers"])
    assert len(mal_event["providers"]) >= 2 and len(mal_event["observation_ids"]) >= 2
    # History preserves distinct values
    assert any(h.get("historical_change") for h in ws.data["attribute_history"].values())
    # Persistence + inspect/navigation
    p = tmp_path / "ws.json"
    ws.save(p, reason="test")
    loaded = Workspace.load(p)
    assert loaded.data["schema_version"] == WORKSPACE_SCHEMA
    assert loaded.data["workspace_id"] == ws.data["workspace_id"]
    assert loaded.inspect("summary")["counts"]["contradictions"] == 1
    assert loaded.inspect("contradictions")["count"] == 1
    assert loaded.inspect("cycles")["count"] >= 1
    evidence_list = loaded.inspect("evidence")["evidence"]
    assert evidence_list
    ev_bundle = loaded.inspect("evidence", id=evidence_list[0]["evidence_id"])
    assert "observations" in ev_bundle and "evidence" in ev_bundle
    assert loaded.inspect("acquisitions")["count"] == 0
    assert loaded.indexes["entities_by_id"]
    assert loaded.indexes["observations_by_entity"]


def test_duplicate_entities_conflicts_and_irrelevant_leads(tmp_path):
    ws = Workspace.create("test", {"constraints": {}, "intent": {"types": ["ioc_investigation"]}}, profile="quick",
                          profile_settings={}, budgets={})
    # Same canonical via uppercase/refanged input collapses; different actor names do not merge.
    a = ws.get_or_create_entity("EVIL.EXAMPLE.COM", "domain")
    b = ws.get_or_create_entity("evil[.]example[.]com", "domain")
    assert a["entity_id"] == b["entity_id"]
    one = ws.get_or_create_entity("Actor One", "actor")
    two = ws.get_or_create_entity("Actor Two", "actor")
    ip = ws.get_or_create_entity("203.0.113.10", "ipv4")
    # Shared infrastructure/malware/alias relations do not merge actors into a common identity.
    ws.add_relationship(make_relationship(normalize_entity("203.0.113.10"), "used_by", normalize_entity("Actor One"),
                                          provider="p1", query_id="q"), iteration=1)
    ws.add_relationship(make_relationship(normalize_entity("203.0.113.10"), "used_by", normalize_entity("Actor Two"),
                                          provider="p2", query_id="q"), iteration=1)
    ws.add_relationship({"source": {"type": "actor", "canonical": "actor one"},
                         "target": {"type": "actor", "canonical": "actor alias"},
                         "relation": "alias", "provider": "p1", "origin": "observed"}, iteration=1)
    ws.refresh_correlation()
    assert "Actor One" in ws.data["entities"][one["entity_id"]]["value"] or one["canonical"] == "actor one"
    assert one["entity_id"] != two["entity_id"]
    assert ws.data["alias_claims"]
    assert not any(r.get("relation") in ("same_actor", "same_as", "equivalent_actor", "attributed_to")
                   for r in ws.data["relationships"].values())
    # Irrelevant lead filtering and duplicate lead merge
    low = ws.add_lead({"kind": "keyword", "type": "keyword", "value": "sports", "query": "sports",
                       "capabilities": ["threat_news"], "depth": 1, "score": 0.1, "status": "filtered_out",
                       "status_reason": "below_relevance_threshold"})
    assert low and low["status"] == "filtered_out"
    l1 = ws.add_lead({"kind": "domain", "type": "domain", "value": "evil.example.com",
                      "capabilities": ["ioc_reputation"], "depth": 1, "score": 0.8})
    l2 = ws.add_lead({"kind": "domain", "type": "domain", "value": "EVIL.EXAMPLE.COM",
                      "capabilities": ["infrastructure_search"], "depth": 1, "score": 0.9})
    assert l1["lead_id"] == l2["lead_id"]
    assert set(l1["capabilities"]) == {"ioc_reputation", "infrastructure_search"}
    assert ws.data["stats"]["duplicate_leads"] >= 1
    assert ws.add_lead({"kind": "domain", "type": "domain", "value": "api.shodan.io"}) is None
    # Extract candidates from structured/untreated text, ignoring secrets.
    obs = make_observation("p1", normalize_entity("203.0.113.10"), "report",
                           {"summary": "Malaysia healthcare Operation ShadowGate used TestLoader malware at evil[.]example[.]com CVE-2025-1234",
                            "secret_token": SECRET}, observation_type="enrichment", confidence="medium")
    cands = extract_entity_candidates_from_observation(obs)
    types = {c["type"] for c in cands}
    assert {"ipv4", "domain", "campaign", "malware_family", "cve"} <= types
    assert SECRET not in json.dumps(cands)


# ---------------------------------------------------------------------------
# Recursive investigation scenarios
# ---------------------------------------------------------------------------

def test_recursive_single_ioc_and_bulk_investigations(tmp_path):
    def handler(plan, budgets, concurrency):
        ents = _step_entities(plan)
        queries = _step_queries(plan)
        prs = []
        if "203.0.113.10" in ents:
            e = normalize_entity("203.0.113.10")
            o = make_observation("fake", e, "enrichment",
                                 {"domain": "evil.example.com", "actor": "Storm-3358",
                                  "excerpt": "Report links 203.0.113.10 to evil.example.com and Storm-3358"},
                                 observation_type="enrichment", confidence="medium", query_id="q1")
            r = make_relationship(e, "resolves_to", normalize_entity("evil.example.com"), provider="fake", query_id="q1")
            prs.append(make_provider_result("fake", "q1", status="ok", observations=[o], relationships=[r]))
        if "evil.example.com" in ents or any("evil.example.com" in q for q in queries) or \
                any("Storm-3358" in q for q in queries) or any("203.0.113.10" in q for q in queries):
            e = normalize_entity("evil.example.com")
            o = make_observation("fake", e, "malware",
                                 {"ip_address": "198.51.100.9" if "198.51.100.9" not in ents else None,
                                  "excerpt": "evil.example.com hosts TestLoader malware infrastructure"},
                                 observation_type="enrichment", confidence="medium", query_id="q2")
            if o["value"].get("ip_address") is None:
                o = make_observation("fake", e, "enrichment", {"note": "terminal"}, observation_type="enrichment",
                                     confidence="medium", query_id="q2")
            prs.append(make_provider_result("fake", "q2", status="ok", observations=[o]))
        if "198.51.100.9" in ents or any("198.51.100.9" in q for q in queries):
            e = normalize_entity("198.51.100.9")
            o = make_observation("fake", e, "enrichment", {"note": "terminal"}, observation_type="enrichment",
                                 confidence="medium", query_id="q3")
            prs.append(make_provider_result("fake", "q3", status="ok", observations=[o]))
        if not prs:
            e = normalize_entity("203.0.113.10")
            prs.append(make_provider_result("fake", "q0", status="ok",
                                            observations=[make_observation("fake", e, "enrichment", {"note": "terminal"},
                                                                          observation_type="enrichment",
                                                                          confidence="medium", query_id="q0")]))
        return _result_with_obs(plan, prs, tasks_planned=max(1, len(prs)), tasks_executed=max(1, len(prs)))

    ws_path = tmp_path / "single.json"
    eng, fake = _make_engine(tmp_path, handler, workspace_path=ws_path,
                             overrides=["max_depth=2", "max_iterations=4", "max_tasks=12",
                                        "max_tasks_per_iteration=6", "max_leads_per_iteration=6"])
    res = eng.run("Investigate 203.0.113.10", workspace_path=ws_path)
    assert res["schema_version"] == INVESTIGATION_SCHEMA
    assert res["status"] in ("completed", "partial")
    assert len(eng.workspace.data["entities"]) >= 4
    s = res["summary"]["counts"]
    assert s["observations"] >= 3
    assert s["relationships"] >= 1
    assert s["contradictions"] == 0
    assert len(fake.calls) >= 2
    # Initial entity must not be re-queried with the same capabilities.
    initial_calls = [c for c in fake.calls if "203.0.113.10" in _step_entities(c["plan"])]
    assert len(initial_calls) == 1
    # No silent drops: every non-duplicate lead is completed or explicitly filtered/deferred/blocked.
    assert all(l["status"] in ("completed", "duplicate", "filtered_out", "deferred", "blocked")
               for l in eng.workspace.list_leads())
    # Resuming a completed workspace performs no further acquisition calls.
    before = len(fake.calls)
    res2 = eng.run(None, workspace_path=ws_path, resume=True)
    assert res2["already_completed"] is True and len(fake.calls) == before
    # Bulk IOC recursive investigation
    def bulk_handler(plan, budgets, concurrency):
        ents = _step_entities(plan)
        prs = []
        for canon in ents:
            e = normalize_entity(canon)
            if not e.get("valid"):
                continue
            val = {"note": "terminal"}
            if e["type"] == "ipv4":
                val = {"domain": "bulk-related.example.com", "excerpt": "bulk IOC 203.0.113.10 infrastructure"}
            if e["type"] == "domain" and canon == "bulk-related.example.com":
                val = {"actor": "BulkActor", "excerpt": "bulk-related.example.com linked to BulkActor"}
            prs.append(make_provider_result("fake", f"q_{canon}", status="ok",
                                            observations=[make_observation("fake", e, "enrichment", val,
                                                                          observation_type="enrichment",
                                                                          confidence="medium", query_id=f"q_{canon}")]))
        return _result_with_obs(plan, prs, tasks_planned=max(1, len(prs)), tasks_executed=max(1, len(prs)))

    eng2, fake2 = _make_engine(tmp_path, bulk_handler, workspace_path=tmp_path / "bulk.json",
                               overrides=["max_depth=1", "max_iterations=3", "max_tasks=10",
                                          "max_tasks_per_iteration=5", "max_leads_per_iteration=5"])
    resb = eng2.run("Enrich these IOCs in bulk: 203.0.113.10, evil.example.com", workspace_path=tmp_path / "bulk.json")
    assert resb["status"] in ("completed", "partial", "deferred")
    assert len(fake2.calls) >= 1
    first_ents = _step_entities(fake2.calls[0]["plan"])
    assert {"203.0.113.10", "evil.example.com"} <= set(first_ents)


def test_malware_campaign_and_vulnerability_ransomware_research(tmp_path):
    seen = {"queries": [], "entities": []}

    def handler(plan, budgets, concurrency):
        ents = _step_entities(plan)
        queries = _step_queries(plan)
        if not queries:
            queries = [str(plan.get("request") or "")] + [str(k) for k in (plan.get("keywords") or [])]
        seen["queries"].extend(queries)
        seen["entities"].extend(ents)
        prs = []
        if any(e.upper().startswith("CVE-") for e in ents):
            e = normalize_entity("CVE-2024-3400")
            o = make_observation("fake", e, "advisory",
                                 {"campaign": "Operation ShadowGate", "actor": "Storm-3358",
                                  "malware_family": "TestLoader", "tool": "Cobalt Strike", "ttp": "T1059",
                                  "excerpt": "CVE-2024-3400 exploited in Operation ShadowGate"},
                                 observation_type="enrichment", confidence="high", query_id="qcve")
            prs.append(make_provider_result("fake", "qcve", status="ok", observations=[o]))
        if any("ShadowGate" in (q or "") or "TestLoader" in (q or "") for q in queries) or \
                "operation shadowgate" in [e.casefold() for e in ents] or "testloader" in [e.casefold() for e in ents]:
            e = normalize_entity(ents[0]) if ents else normalize_entity("operation shadowgate")
            o = make_observation("fake", normalize_entity("evil.example.com"), "campaign_report",
                                 {"actor": "Storm-3358", "campaign": "Operation ShadowGate",
                                  "malware_family": "TestLoader", "tool": "Cobalt Strike", "ttp": "T1071.001",
                                  "excerpt": "Operation ShadowGate actors use TestLoader and Cobalt Strike T1071.001"},
                                 observation_type="enrichment", confidence="medium", query_id="qcamp")
            prs.append(make_provider_result("fake", "qcamp", status="ok", observations=[o]))
        if any("ransomware" in q.lower() or "Germany" in q for q in queries):
            o = make_observation("fake", normalize_entity("lockbit3.example"), "ransomware_victim_claim",
                                 {"actor": "LockBit", "country": "DE", "sector": "Healthcare",
                                  "excerpt": "LockBit claims healthcare victim in Germany"},
                                 observation_type="criminal_claim", confidence="low", query_id="qr")
            prs.append(make_provider_result("fake", "qr", status="ok", observations=[o]))
        if not prs:
            # Generic response for any follow-up query to terminate cleanly.
            o = make_observation("fake", normalize_entity("203.0.113.10"), "enrichment",
                                 {"note": "terminal"}, observation_type="enrichment", confidence="medium",
                                 query_id="qt")
            prs.append(make_provider_result("fake", "qt", status="ok", observations=[o]))
        return _result_with_obs(plan, prs, tasks_planned=max(1, len(prs)), tasks_executed=max(1, len(prs)))

    eng, fake = _make_engine(tmp_path, handler, workspace_path=tmp_path / "malware.json",
                             overrides=["max_depth=2", "max_iterations=4", "max_tasks=15",
                                        "max_tasks_per_iteration=6", "max_leads_per_iteration=6"])
    res = eng.run("Research malware campaign Operation ShadowGate using TestLoader", workspace_path=tmp_path / "malware.json")
    assert res["status"] in ("completed", "partial", "deferred")
    lead_types = {l["type"] for l in eng.workspace.list_leads()}
    assert {"actor", "campaign", "malware_family", "tool", "ttp"} & lead_types or "campaign" in lead_types
    assert len(fake.calls) >= 1
    # Malware/actor/campaign observations may produce derived co-occurrence but never actor identity edges.
    assert not any(r.get("relation") in ("same_actor", "same_as", "attributed_to")
                   for r in eng.workspace.data["relationships"].values())

    engv, fakev = _make_engine(tmp_path, handler, workspace_path=tmp_path / "cve.json",
                               overrides=["max_depth=1", "max_iterations=3", "max_tasks=8",
                                          "max_tasks_per_iteration=4", "max_leads_per_iteration=5"])
    resv = engv.run("Investigate CVE-2024-3400 exploitation", workspace_path=tmp_path / "cve.json")
    assert resv["status"] in ("completed", "partial", "deferred")
    assert any(l["type"] == "cve" for l in engv.workspace.list_leads()) or "CVE-2024-3400" in seen["entities"]
    assert any(l["type"] in ("campaign", "actor", "malware_family", "ttp", "tool")
               for l in engv.workspace.list_leads())

    engr, faker = _make_engine(tmp_path, handler, workspace_path=tmp_path / "ransom.json",
                               overrides=["max_depth=1", "max_iterations=3", "max_tasks=8",
                                          "max_tasks_per_iteration=4", "max_leads_per_iteration=5"])
    resr = engr.run("Investigate ransomware attacks on healthcare in Germany last 30 days",
                    workspace_path=tmp_path / "ransom.json")
    assert resr["status"] in ("completed", "partial", "deferred")
    assert "Germany" in engr.workspace.data["constraints"].get("geography", [])
    assert "healthcare" in engr.workspace.data["constraints"].get("sector", [])
    assert engr.workspace.data["constraints"]["temporal"]["days"] == 30


def test_geographic_sector_temporal_multilingual_landscape(tmp_path):
    def handler(plan, budgets, concurrency):
        queries = _step_queries(plan)
        opts_constraints = [(st.get("options") or {}).get("constraints") or {} for st in plan.get("steps", [])]
        # Propagate constraints into observations/excerpts
        o = make_observation("fake", normalize_entity("malaysia-threat.example.com"), "cti_article",
                             {"summary": "Malaysia healthcare and finance sectors targeted by Storm-3358 TestLoader",
                              "actor": "Storm-3358", "excerpt": "Malaysia healthcare finance operation ShadowGate"},
                             observation_type="cti_article", confidence="medium", query_id="qgeo")
        return _result_with_obs(plan, [make_provider_result("fake", "qgeo", status="ok", observations=[o])],
                                tasks_planned=1, tasks_executed=1)

    eng, fake = _make_engine(tmp_path, handler, workspace_path=tmp_path / "geo.json",
                             overrides=["max_depth=2", "max_iterations=4", "max_tasks=10",
                                        "max_tasks_per_iteration=4", "max_leads_per_iteration=4"])
    res = eng.run("Research the Malaysia threat landscape for healthcare and finance over the last 30 days "
                  "using Malay-language CTI reports and RSS feeds", workspace_path=tmp_path / "geo.json")
    ws = eng.workspace
    assert "Malaysia" in ws.data["constraints"]["geography"]
    assert {"healthcare", "finance"} <= set(ws.data["constraints"]["sector"])
    assert ws.data["constraints"]["temporal"]["days"] == 30
    assert "ms" in ws.data["constraints"].get("languages", [])
    assert res["status"] in ("completed", "partial", "deferred")
    assert len(ws.data["entities"]) >= 1
    assert ws.data.get("adaptive_state", {}).get("batch_size", 0) >= 1
    # Follow-up plans propagate the workspace constraints.
    followups = [c for c in fake.calls if c["plan"].get("plan_id", "").startswith("phase4_iter_")]
    for c in followups:
        for st in c["plan"].get("steps", []):
            cons = (st.get("options") or {}).get("constraints") or {}
            assert cons.get("geography") == ["Malaysia"]
            assert cons.get("temporal", {}).get("days") == 30


def test_partial_blocked_budget_exhaustion_and_time_limits(tmp_path):
    # Partial: incomplete provider response + observations; gaps preserved.
    def partial_handler(plan, budgets, concurrency):
        e = normalize_entity("203.0.113.10")
        o = make_observation("fake", e, "enrichment", {"note": "partial result"}, observation_type="enrichment",
                             confidence="medium", query_id="qp")
        pr = make_provider_result("fake", "qp", status="partial", observations=[o])
        gaps = [{"type": "incomplete_response", "provider": "fake", "operation": "x",
                 "reason_category": "truncated_response", "reason": "response truncated",
                 "impact": "partial observations only"}]
        return _result_with_obs(plan, [pr], gaps=gaps)

    engp, _ = _make_engine(tmp_path, partial_handler, workspace_path=tmp_path / "partial.json")
    planp = _plan_complete_single()
    engp.plan_builder = lambda req, **kw: planp
    resp = engp.run("Investigate 203.0.113.10", workspace_path=tmp_path / "partial.json", plan=planp)
    # Passes prepare_plan directly as structured plan; finalize sees gaps + observations -> partial
    assert resp["status"] == "partial"
    assert any(g.get("reason_category") == "truncated_response" for g in resp["gaps"])

    # Blocked: all providers unavailable, zero tasks/observations.
    def blocked_handler(plan, budgets, concurrency):
        gaps = [{"type": "provider_unavailable", "provider": "kaspersky_ff",
                 "reason_category": "missing_credential", "reason": "KASPERSKYFF_API_KEY missing",
                 "impact": "provider skipped"}]
        return _empty_result(plan, tasks_planned=0, tasks_executed=0, gaps=gaps)

    engb, fakeb = _make_engine(tmp_path, blocked_handler, omit=["KASPERSKYFF_API_KEY"],
                               workspace_path=tmp_path / "blocked.json")
    planb = {"plan_id": "pblocked", "steps": [{"step_id": "S1", "providers": [{"id": "kaspersky_ff"}],
                                               "entities": ["203.0.113.10"], "capabilities": ["ioc_reputation"]}]}
    resb = engb.run("Investigate 203.0.113.10", workspace_path=tmp_path / "blocked.json", plan=planb)
    assert resb["status"] == "blocked"
    assert any(g.get("reason_category") == "missing_credential" for g in resb["gaps"])
    assert len(resb["iterations"]) <= 1

    # Budget exhaustion must never be reported as completed; unresolved leads retained.
    def growth_handler(plan, budgets, concurrency):
        ents = _step_entities(plan)
        e = normalize_entity("203.0.113.10")
        val = {"domain": "growth.example.com", "excerpt": "new domain growth.example.com and actor GrowthActor"}
        if "growth.example.com" in ents:
            val = {"actor": "GrowthActor2", "excerpt": "growth.example.com linked to GrowthActor2"}
        if "growthactor2" in [x.casefold() for x in ents]:
            val = {"note": "terminal"}
        o = make_observation("fake", e, "enrichment", val, observation_type="enrichment", confidence="high",
                             query_id="qg")
        return _result_with_obs(plan, [make_provider_result("fake", "qg", status="ok", observations=[o])])

    engg, fakeg = _make_engine(tmp_path, growth_handler, workspace_path=tmp_path / "budget.json",
                               overrides=["max_depth=2", "max_iterations=5", "max_tasks=1",
                                          "max_tasks_per_iteration=1", "max_leads_per_iteration=3"])
    resg = engg.run("Investigate 203.0.113.10", workspace_path=tmp_path / "budget.json")
    assert resg["status"] == "deferred"
    assert resg["completion"]["budget_exhausted"] is True
    assert resg["completion"]["complete"] is False
    assert resg["completion"]["unresolved_relevant_leads"] >= 1
    assert len(fakeg.calls) == 1  # initial plan only; no budget-violating follow-up calls

    # Max-depth deferred leads preserved
    enggd, fakegd = _make_engine(tmp_path, growth_handler, workspace_path=tmp_path / "depth.json",
                                 overrides=["max_depth=1", "max_iterations=4", "max_tasks=10",
                                            "max_tasks_per_iteration=4", "max_leads_per_iteration=4"])
    resd = enggd.run("Investigate 203.0.113.10", workspace_path=tmp_path / "depth.json")
    assert resd["status"] == "deferred"
    assert any(l["status"] == "deferred" and l.get("status_reason") in ("max_depth", "adaptive_depth_limit")
               for l in enggd.workspace.list_leads())
    assert any(l["status"] == "deferred" for l in resd["unresolved_leads"])

    # Zero time budget stops before initial plan; resume works.
    engt, faket = _make_engine(tmp_path, growth_handler, workspace_path=tmp_path / "time.json",
                               overrides=["time_budget_seconds=0", "max_depth=1", "max_iterations=2",
                                          "max_tasks=5", "max_tasks_per_iteration=3"])
    rest = engt.run("Investigate 203.0.113.10", workspace_path=tmp_path / "time.json")
    assert rest["status"] == "deferred" and rest["stop_reason"] == "time_budget"
    assert len(faket.calls) == 0
    # Resume with explicit positive time budget
    engt2, faket2 = _make_engine(tmp_path, growth_handler, workspace_path=tmp_path / "time.json",
                                 overrides=["time_budget_seconds=30", "max_depth=1", "max_iterations=2",
                                            "max_tasks=5", "max_tasks_per_iteration=3"])
    rest2 = engt2.run(None, workspace_path=tmp_path / "time.json", resume=True,
                      overrides=["time_budget_seconds=30", "max_depth=1", "max_iterations=2",
                                 "max_tasks=5", "max_tasks_per_iteration=3"])
    assert len(faket2.calls) >= 1
    assert rest2["stop_reason"] != "time_budget" or rest2["status"] != "deferred"


def test_checkpoint_interruption_recovery_and_resume(tmp_path):
    state = {"throws": True}

    def handler(plan, budgets, concurrency):
        e = normalize_entity("203.0.113.10")
        o = make_observation("fake", e, "enrichment",
                             {"domain": "resume.example.com", "excerpt": "resume.example.com actor ResumeActor"},
                             observation_type="enrichment", confidence="high", query_id="qr")
        if "resume.example.com" in _step_entities(plan):
            o = make_observation("fake", normalize_entity("resume.example.com"), "enrichment",
                                 {"note": "terminal"}, observation_type="enrichment", confidence="high",
                                 query_id="qr2")
        return _result_with_obs(plan, [make_provider_result("fake", "qr", status="ok", observations=[o])])

    ws_path = tmp_path / "recover.json"
    # First call initial succeeds, second follow-up call raises KeyboardInterrupt.
    acquire1 = FakeAcquirer(handler=handler, interrupt_on_call=2)
    eng1, _ = _make_engine(tmp_path, workspace_path=ws_path, acquire=acquire1,
                           overrides=["max_depth=2", "max_iterations=4", "max_tasks=10",
                                      "max_tasks_per_iteration=4", "max_leads_per_iteration=4"])
    res1 = eng1.run("Investigate 203.0.113.10", workspace_path=ws_path)
    assert res1["status"] == "deferred" and res1["stop_reason"] == "interrupted"
    assert len(acquire1.calls) == 2
    assert ws_path.exists()
    saved = Workspace.load(ws_path)
    assert saved.data["initial_plan_executed"] is True
    assert saved.data["checkpoint"]["seq"] >= 1
    completed_count = sum(1 for l in saved.data["leads"].values() if l["status"] == "completed")
    # Resume: must not rerun initial plan; previously completed leads/results preserved; no repeated initial task.
    acquire2 = FakeAcquirer(handler=handler)
    eng2 = InvestigationEngine(_settings(tmp_path), make_env(), Redactor(make_env(), extra_secrets=[SECRET]),
                               _health(_settings(tmp_path), make_env(), tmp_path), profile="quick",
                               overrides=["max_depth=2", "max_iterations=4", "max_tasks=10",
                                          "max_tasks_per_iteration=4", "max_leads_per_iteration=4"],
                               workspace_path=ws_path, use_cache=False, acquire_fn=acquire2)
    res2 = eng2.run(None, workspace_path=ws_path, resume=True,
                    overrides=["max_depth=2", "max_iterations=4", "max_tasks=10",
                               "max_tasks_per_iteration=4", "max_leads_per_iteration=4"])
    assert acquire2.calls, "resume should execute pending follow-up work"
    assert all(c["plan"].get("plan_id", "").startswith("phase4_iter_") for c in acquire2.calls), \
        "resume must not re-execute the initial plan"
    assert res2["status"] in ("completed", "partial", "deferred")
    assert len(eng2.workspace.data["acquisition_history"]) >= 2
    # Completed acquisitions preserved (observation count did not reset)
    assert len(eng2.workspace.data["observations"]) >= 1
    # Idempotent completed resume
    if res2["status"] == "completed":
        acquire3 = FakeAcquirer(handler=handler)
        eng3, _ = _make_engine(tmp_path, workspace_path=ws_path, acquire=acquire3,
                               overrides=["max_depth=2", "max_iterations=4", "max_tasks=10",
                                          "max_tasks_per_iteration=4", "max_leads_per_iteration=4"])
        res3 = eng3.run(None, workspace_path=ws_path, resume=True)
        assert res3.get("already_completed") is True
        assert len(acquire3.calls) == 0


def test_cross_provider_correlation_events_contradictions_cycles(tmp_path):
    def handler(plan, budgets, concurrency):
        e = normalize_entity("evil.example.com")
        ent_actor_a = normalize_entity("Actor Alpha")
        # Two providers same event/value -> dedup group; conflicting verdict from another provider -> contradiction.
        oa = make_observation("prov_a", e, "reputation_verdict", "malicious", observation_type="enrichment",
                              confidence="high", query_id="qa", verdict="malicious",
                              provider_fields={"url": "https://provider-a.example/report"})
        ob = make_observation("prov_b", e, "reputation_verdict", "benign", observation_type="enrichment",
                              confidence="medium", query_id="qb", verdict="benign")
        oc = make_observation("prov_c", e, "reputation_verdict", "malicious", observation_type="enrichment",
                              confidence="medium", query_id="qc", verdict="malicious")
        # Same observed relation from two providers -> cross_provider_supported
        rel1 = make_relationship(e, "communicates_with", normalize_entity("203.0.113.10"), provider="prov_a", query_id="qa")
        rel2 = make_relationship(e, "communicates_with", normalize_entity("203.0.113.10"), provider="prov_b", query_id="qb")
        rel3 = make_relationship(normalize_entity("203.0.113.10"), "mentions", e, provider="prov_c", query_id="qc")
        prs = [make_provider_result("prov_a", "qa", status="ok", observations=[oa], relationships=[rel1]),
               make_provider_result("prov_b", "qb", status="ok", observations=[ob], relationships=[rel2]),
               make_provider_result("prov_c", "qc", status="ok", observations=[oc], relationships=[rel3])]
        return _result_with_obs(plan, prs, tasks_planned=3, tasks_executed=3)

    plan = {"plan_id": "pcorr", "steps": [{"step_id": "S1", "providers": [{"id": "virustotal"}],
                                           "entities": ["evil.example.com"],
                                           "capabilities": capabilities_for_type("domain")}]}
    eng, fake = _make_engine(tmp_path, handler, workspace_path=tmp_path / "corr.json",
                             overrides=["max_depth=0", "max_iterations=1", "max_tasks=5"])
    res = eng.run("Investigate evil.example.com", workspace_path=tmp_path / "corr.json", plan=plan)
    ws = eng.workspace
    # 3 unique observations preserved; no collapse of conflicting evidence
    assert len(ws.data["observations"]) == 3
    assert len(ws.data["events"]) >= 2
    assert len(ws.data["contradictions"]) == 1
    c = next(iter(ws.data["contradictions"].values()))
    assert c["status"] == "unresolved"
    assert {v["value"] for v in c["values"]} == {"malicious", "benign"}
    assert {"prov_a", "prov_b", "prov_c"} <= set(c["providers"])
    rel = next(r for r in ws.data["relationships"].values() if r["relation"] == "communicates_with")
    assert rel["validation"] == "cross_provider_supported"
    assert rel["supporting_source_count"] == 2
    assert ws.data["cycles"]
    assert res["status"] in ("partial", "completed", "deferred")
    assert len(res["contradictions"]) == 1


def test_llm_lead_validation_negative_controls_and_adaptive_control(tmp_path):
    # Structured validation rejects unknown fields/types/capabilities and identity-equivalence inputs.
    raw = [
        {"schema_version": "hermes-ti.llm-lead/1.0", "id": "l1", "type": "actor", "value": "ContextActor",
         "query": "ContextActor Malaysia", "capabilities": ["threat_actor_intel", "cti_article_intel"],
         "rationale": "article context", "confidence": "high"},
        {"type": "ipv4", "value": "198.51.100.77", "capabilities": ["ioc_reputation"], "confidence": "medium"},
        {"type": "actor", "value": "Bad", "same_actor": "Actor One"},
        {"type": "domain", "value": "internal.local"},
        {"type": "bogus", "value": "x"},
        {"type": "domain", "value": "ok.example.com", "capabilities": ["not_a_capability"]},
    ]
    accepted, errors = validate_llm_leads(raw, max_leads=10)
    assert len(accepted) == 2
    assert len(errors) == 4
    assert any("same_actor" in e["error"] for e in errors)
    with pytest.raises(ValueError):
        validate_llm_leads({"leads": "not-a-list"})
    with pytest.raises(ValueError):
        validate_llm_leads([{"type": "actor", "value": "X"}] * 50, max_leads=5)

    # Engine executes only accepted LLM leads and records rejected intake; invalid leads never reach acquisition.
    def handler(plan, budgets, concurrency):
        ents = _step_entities(plan)
        queries = _step_queries(plan)
        if any("ContextActor" in (q or "") for q in queries) or any("contextactor" in e.casefold() for e in ents):
            o = make_observation("fake", normalize_entity("203.0.113.10"), "enrichment", {"note": "llm follow-up"},
                                 observation_type="enrichment", confidence="medium", query_id="qllm")
        else:
            o = make_observation("fake", normalize_entity("203.0.113.10"), "enrichment", {"note": "terminal"},
                                 observation_type="enrichment", confidence="medium", query_id="q0")
        return _result_with_obs(plan, [make_provider_result("fake", "qllm", status="ok", observations=[o])])

    eng, fake = _make_engine(tmp_path, handler, workspace_path=tmp_path / "llm.json",
                             overrides=["max_depth=2", "max_iterations=3", "max_tasks=8",
                                        "max_tasks_per_iteration=4", "max_leads_per_iteration=4",
                                        "max_llm_leads=10"])
    plan = _plan_complete_single()
    res = eng.run("Investigate 203.0.113.10", workspace_path=tmp_path / "llm.json", plan=plan,
                  llm_leads={"schema_version": "hermes-ti.llm-lead/1.0", "leads": raw})
    intake = res["llm_lead_intake"][-1]
    assert intake["accepted"] == 2 and intake["rejected"] == 4
    assert any(g.get("reason_category") == "invalid_input" for g in res["gaps"])
    # Negative control: shared infrastructure/malware/alias does not yield actor identity edges even when suggested.
    ws = eng.workspace
    one = ws.get_or_create_entity("Actor One", "actor")
    two = ws.get_or_create_entity("Actor Two", "actor")
    ws._store_relationship(one, two, "same_actor", origin="derived", tentative=True)
    ws._store_relationship(one, two, "attributed_to", origin="derived", tentative=True)
    ws.add_relationship(make_relationship(normalize_entity("203.0.113.10"), "used_by", normalize_entity("Actor One"),
                                          provider="p1", query_id="q"), iteration=1)
    ws.add_relationship(make_relationship(normalize_entity("203.0.113.10"), "used_by", normalize_entity("Actor Two"),
                                          provider="p2", query_id="q"), iteration=1)
    ws.refresh_correlation()
    assert not any(r.get("relation") in ("same_actor", "same_as", "attributed_to", "equivalent_actor")
                   for r in ws.data["relationships"].values())
    assert one["entity_id"] != two["entity_id"]
    assert all(cl.get("identity_inference") is False for cl in ws.data["activity_clusters"])

    # Adaptive breadth reduces on incomplete/low-novelty result and is recorded.
    def weak_handler(plan, budgets, concurrency):
        e = normalize_entity("203.0.113.10")
        o = make_observation("fake", e, "enrichment", {"note": "unchanged"}, observation_type="enrichment",
                             confidence="low", query_id="qw")
        gaps = [{"type": "incomplete_response", "provider": "fake", "reason_category": "truncated_response",
                 "reason": "partial", "impact": "partial"}]
        return _result_with_obs(plan, [make_provider_result("fake", "qw", status="partial", observations=[o])],
                                tasks_planned=1, tasks_executed=1, gaps=gaps)

    engw, _ = _make_engine(tmp_path, weak_handler, workspace_path=tmp_path / "adaptive.json",
                           overrides=["max_depth=1", "max_iterations=3", "max_tasks=4",
                                      "max_tasks_per_iteration=2", "max_leads_per_iteration=4"])
    engw.run("Investigate 203.0.113.10", workspace_path=tmp_path / "adaptive.json", plan=_plan_complete_single())
    ad = engw.workspace.data["adaptive_state"]
    assert ad["completeness"] == 1.0 and ad["gaps"] >= 1
    assert ad["batch_size"] <= 4



def test_fair_budget_ingestion_and_explicit_lead_overflow(tmp_path):
    def handler(plan, budgets, concurrency):
        ip = normalize_entity("203.0.113.10")
        prs = []
        for pname in ("prov_a", "prov_b", "prov_c"):
            obs, rels = [], []
            for i in range(10):
                dom = f"lead-{pname.replace('_', '-')}-{i}.example.com"
                obs.append(make_observation(pname, ip, "enrichment", {"domain": dom},
                                            observation_type="enrichment", confidence="high",
                                            query_id=f"q_{pname}_{i}"))
                rels.append(make_relationship(ip, "contacts", normalize_entity(dom), provider=pname,
                                              query_id=f"q_{pname}_{i}"))
            prs.append(make_provider_result(pname, f"q_{pname}", status="ok", observations=obs, relationships=rels))
        return _result_with_obs(plan, prs, tasks_planned=3, tasks_executed=3)

    eng, fake = _make_engine(tmp_path, handler, workspace_path=tmp_path / "fair.json",
                             overrides=["max_depth=1", "max_iterations=2", "max_tasks=4",
                                        "max_tasks_per_iteration=2", "max_leads=3", "max_entities=50",
                                        "max_observations=6", "max_relationships=3"])
    res = eng.run("Investigate 203.0.113.10", workspace_path=tmp_path / "fair.json", plan=_plan_complete_single())
    ws = eng.workspace
    assert len(ws.data["observations"]) == 6
    provs = {o["provider"] for o in ws.data["observations"].values()}
    assert provs == {"prov_a", "prov_b", "prov_c"}  # provider-fair selection, not first-provider starvation
    counts = {p: sum(1 for o in ws.data["observations"].values() if o["provider"] == p) for p in provs}
    assert counts == {"prov_a": 2, "prov_b": 2, "prov_c": 2}
    assert len(ws.data["relationships"]) <= 5  # 3 observed + bounded derived
    observed_providers = {pr["provider"] for r in ws.data["relationships"].values()
                          for pr in r.get("provider_records", [])}
    assert observed_providers == {"prov_a", "prov_b", "prov_c"}
    gap_types = {g.get("type"): g for g in ws.data["gaps"]}
    assert "observation_budget" in gap_types and "provider-fair" in gap_types["observation_budget"]["reason"]
    assert "relationship_budget" in gap_types and "provider-fair" in gap_types["relationship_budget"]["reason"]
    assert "lead_budget_overflow" in gap_types
    assert res["status"] == "deferred" and res["completion"]["complete"] is False
    assert res["completion"]["budget_exhausted"] is True
    assert res["completion"]["lead_budget_overflow_candidates"] > 0
    assert res["lead_overflow"]["count"] == res["completion"]["lead_budget_overflow_candidates"]
    assert len(ws.data["leads"]) <= 6  # actionable cap + small filtered allowance, never unbounded
    assert len(ws.data["leads"]) <= 4  # max_leads=3 actionable plus at most small filtered; no explosive growth


def test_profiles_overrides_and_cli_workspace_navigation(tmp_path):
    # Profiles and overrides validation
    q = resolve_investigation_profile("quick")
    s = resolve_investigation_profile("standard", ["max_depth=3", "max_entities=30", "relevance_threshold=0.4",
                                                   "concurrency=2", "max_pages=2", "max_bytes=2000000",
                                                   "max_relationships=900"])
    d = resolve_investigation_profile("deep")
    assert q["settings"]["max_depth"] < d["settings"]["max_depth"]
    assert s["settings"]["max_depth"] == 3 and s["settings"]["relevance_threshold"] == 0.4
    assert s["settings"]["concurrency"] == 2 and s["settings"]["max_pages"] == 2
    assert s["settings"]["max_relationships"] == 900
    with pytest.raises(ValueError):
        resolve_investigation_profile("bogus")
    with pytest.raises(ValueError):
        resolve_investigation_profile("quick", ["unknown_key=1"])
    with pytest.raises(ValueError):
        resolve_investigation_profile("quick", ["max_depth=-1"])
    with pytest.raises(ValueError):
        resolve_investigation_profile("quick", ["relevance_threshold=2"])
    # Budgets passed to acquisition honor overrides
    eng, fake = _make_engine(tmp_path, workspace_path=tmp_path / "budgets.json",
                             overrides=["max_pages=2", "page_limit=7", "timeout=12", "max_bytes=222222",
                                        "concurrency=3", "max_tasks_per_iteration=3", "max_depth=0"])
    eng.run("Investigate 203.0.113.10", workspace_path=tmp_path / "budgets.json", plan=_plan_complete_single())
    b = fake.calls[0]["budgets"]
    assert b["max_pages"] == 2 and b["page_limit"] == 7 and b["timeout"] == 12.0
    assert b["max_bytes"] == 222222 and b["concurrency"] == 3
    assert fake.calls[0]["concurrency"] == 3

    # CLI: inspect workspace summary/leads/evidence/gaps; investigate zero-time-budget path creates checkpoint without network.
    ws_path = tmp_path / "cli_ws.json"
    ws = Workspace.create("CLI test", {"plan_id": "pcli", "constraints": {}, "intent": {"types": ["ioc_investigation"]}},
                          profile="quick", profile_settings={}, budgets={})
    ws.add_lead({"kind": "domain", "type": "domain", "value": "cli.example.com", "capabilities": ["ioc_reputation"],
                 "depth": 1, "score": 0.8, "status": "deferred", "status_reason": "interruption"})
    ws.add_gap({"type": "provider_unavailable", "reason_category": "missing_credential", "reason": "test gap"})
    ws.save(ws_path, reason="cli")
    proc = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "workspace", "--file", str(ws_path),
                           "--inspect", "summary", "--json"], cwd=str(SCRIPTS), capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["workspace_id"] == ws.data["workspace_id"]
    assert summary["unresolved_leads"]["count"] == 1
    proc2 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "workspace", "--file", str(ws_path),
                            "--inspect", "unresolved", "--json"], cwd=str(SCRIPTS), capture_output=True, text=True, timeout=30)
    assert proc2.returncode == 0, proc2.stderr
    unresolved = json.loads(proc2.stdout)
    assert unresolved["count"] == 1 and unresolved["unresolved_leads"][0]["value"] == "cli.example.com"
    proc3 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "schema", "workspace"],
                           cwd=str(SCRIPTS), capture_output=True, text=True, timeout=30)
    assert proc3.returncode == 0, proc3.stderr
    schema = json.loads(proc3.stdout)
    assert "workspace_id" in json.dumps(schema)
    # investigate with time_budget_seconds=0: no provider calls; deferred checkpoint
    ws_cli = tmp_path / "investigate_cli.json"
    proc4 = subprocess.run([sys.executable, str(SCRIPTS / "ti.py"), "investigate", "--request",
                            "Investigate 203.0.113.10", "--workspace", str(ws_cli),
                            "--profile", "quick", "--override", "time_budget_seconds=0", "--no-cache", "--json"],
                           cwd=str(SCRIPTS), capture_output=True, text=True, timeout=60)
    assert proc4.returncode == 0, proc4.stderr
    out = json.loads(proc4.stdout)
    assert out["status"] == "deferred" and out["stop_reason"] == "time_budget"
    assert ws_cli.exists()
