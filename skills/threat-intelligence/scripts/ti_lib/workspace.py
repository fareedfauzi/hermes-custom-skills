"""Phase 4 lightweight per-case investigation workspace.

JSON-only, deterministic indexes, no graph database and no persistent bulk intelligence
storage. The workspace preserves entities, unique observations, evidence references,
relationships (observed/derived/tentative), acquisition history, leads, contradictions,
gaps and checkpoints with stable IDs and provenance.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
from collections import Counter
from pathlib import Path

from . import correlation as corr
from .correlation import (WORKSPACE_ENTITY_TYPES, canonical_value_key, conflict_semantic_key,
                          entity_id_for, normalize_workspace_entity, observation_event_key)
from .schemas import SCHEMA_VERSION, make_evidence_ref, utc_now

WORKSPACE_SCHEMA = "hermes-ti.workspace/1.0"
TERMINAL_STATUSES = {"completed", "partial", "blocked", "deferred"}
PROVIDER_ENTITY_TYPE_MAP = {
    "cti_report": "article", "cti_article": "article", "archive_item": "article",
    "archive_item_metadata": "article", "threat_actor_profile": "actor", "threat_actor": "actor",
    "malware": "malware_family", "attack_object": "ttp", "detection_rule": "tool",
    "lolbin": "tool", "lolbins": "tool", "driver": "tool", "hijacklib": "tool", "gtfobin": "tool",
    "repository": "article", "repository_file": "article", "github_repository": "article",
    "github_issue": "article", "github_commit": "article", "github_release": "article",
    "github_content": "article", "archived_url": "article", "archive_item": "article",
    "offensive_ai_infrastructure_summary": "article", "orkl_metadata": "article", "ioc": "keyword",
}


def _json_hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode()).hexdigest()


def _ws_entity_from_provider(ws: "Workspace", raw) -> dict | None:
    """Map provider entity objects (technical or pseudo-typed) to workspace entities."""
    if isinstance(raw, dict):
        raw_type = str(raw.get("type") or "").strip().lower()
        val = raw.get("canonical") or raw.get("value")
        if val is None:
            return None
    elif isinstance(raw, str):
        raw_type, val = "", raw
    else:
        return None
    raw_s = str(val).strip()
    if not raw_s:
        return None
    if raw_type in WORKSPACE_ENTITY_TYPES:
        return ws.get_or_create_entity(raw_s, raw_type)
    # Try a technical indicator first for pseudo types (e.g. type=ioc with domain value).
    tech = normalize_workspace_entity(raw_s, None)
    if tech.get("valid"):
        return ws.get_or_create_entity(tech["canonical"], tech["type"])
    mapped = PROVIDER_ENTITY_TYPE_MAP.get(raw_type, "keyword")
    return ws.get_or_create_entity(raw_s, mapped)


class Workspace:
    def __init__(self, data: dict | None = None):
        if data is None:
            data = self._empty()
        self.data = data
        for key, default in self._empty().items():
            self.data.setdefault(key, default)
        self.indexes: dict = {}
        self.rebuild_indexes()

    @staticmethod
    def _empty() -> dict:
        now = utc_now()
        return {
            "schema_version": WORKSPACE_SCHEMA,
            "workspace_id": None, "case_id": None, "created_at": now, "updated_at": now,
            "request": "", "profile": {}, "budgets": {},
            "status": "running", "stop_reason": None, "completion": {},
            "constraints": {}, "intents": [], "keywords": [],
            "initial_plan": None, "initial_plan_executed": False,
            "entities": {}, "aliases": {}, "observations": {}, "evidence": {},
            "relationships": {}, "acquisition_history": [],
            "leads": {}, "contradictions": {}, "gaps": [], "cycles": [],
            "claims": {}, "lineage": {}, "validation_runs": [],
            "assessments": {}, "reasoning_history": {}, "reasoning_rejections": [],
            "reasoning_runs": [],
            "integration_sources": {}, "cross_skill_evidence": {}, "integrated_findings": {},
            "integration_iocs": {}, "integration_timeline": {}, "integration_enrichment": {},
            "integration_correlations": {}, "integration_handoffs": {}, "integration_routes": {},
            "integration_research": {}, "integration_contradictions": {}, "integration_runs": [],
            "integration_state": {"visited_routes": [], "loop_guard": {}, "checkpoints": []},
            "attribution_features": {}, "attribution_comparisons": {}, "attribution_candidates": {},
            "attribution_clusters": {}, "attribution_events": {}, "attribution_assessments": {},
            "attribution_history": {}, "attribution_rejections": [], "attribution_runs": [],
            "attribution_research": {}, "attribution_aliases": {}, "attribution_state": {},
            "reports": {}, "report_history": {}, "report_rejections": [], "report_runs": [],
            "report_exports": {}, "report_render_runs": [],
            "detections": {}, "detection_history": {}, "detection_rejections": [], "detection_runs": [],
            "attack_mappings": [], "attack_lookups": {},
            "handling": {"tlp": "TLP:UNKNOWN", "restrictions": [], "disclosure_boundaries": [],
                         "basis": "workspace-default"},
            "events": {}, "attribute_history": {}, "activity_clusters": [],
            "visited_queries": {}, "queried_entity_capabilities": {},
            "llm_lead_intake": [],
            "iterations": [], "adaptive_state": {},
            "checkpoint": {"seq": 0, "saved_at": None, "last_iteration": 0, "resumable": False},
            "stats": {"duplicate_observations": 0, "duplicate_leads": 0, "duplicate_relationships": 0,
                      "acquisition_runs": 0, "tasks_executed": 0, "tasks_planned": 0, "cache_hits": 0},
        }

    @classmethod
    def create(cls, request: str, plan: dict, *, profile: str, profile_settings: dict,
               budgets: dict, analysis_id: str | None = None) -> "Workspace":
        now = utc_now()
        ws = cls()
        seed = {"request": request, "plan_id": (plan or {}).get("plan_id"), "created_at": now[:19]}
        ws.data["workspace_id"] = "ws_" + _json_hash(seed)[:16]
        ws.data["case_id"] = analysis_id or ws.data["workspace_id"]
        ws.data["created_at"] = now
        ws.data["updated_at"] = now
        ws.data["request"] = request
        ws.data["profile"] = {"name": profile, "settings": profile_settings}
        ws.data["budgets"] = dict(budgets)
        ws.data["initial_plan"] = copy.deepcopy(plan) if plan is not None else None
        ws.data["constraints"] = copy.deepcopy((plan or {}).get("constraints") or {})
        ws.data["intents"] = list(((plan or {}).get("intent") or {}).get("types") or [])
        ws.data["keywords"] = list((plan or {}).get("keywords") or [])
        ws.data["status"] = "running"
        ws.rebuild_indexes()
        return ws

    # ---------------- persistence / indexes ----------------
    @classmethod
    def load(cls, path: str | Path) -> "Workspace":
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema_version") != WORKSPACE_SCHEMA:
            raise ValueError("invalid workspace schema")
        return cls(data)

    def save(self, path: str | Path, *, reason: str | None = None) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        now = utc_now()
        self.data["updated_at"] = now
        self.data.setdefault("checkpoint", {})
        self.data["checkpoint"].update({"seq": int(self.data["checkpoint"].get("seq") or 0) + 1,
                                        "saved_at": now, "last_iteration": self.data.get("iteration", 0),
                                        "resumable": self.data.get("status") not in ("completed",),
                                        "reason": reason})
        self.rebuild_indexes()
        payload = json.dumps(self.data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
        fd, tmp = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return p

    def rebuild_indexes(self) -> None:
        d = self.data
        d.setdefault("entities", {})
        d.setdefault("observations", {})
        d.setdefault("relationships", {})
        d.setdefault("leads", {})
        d.setdefault("evidence", {})
        d.setdefault("claims", {})
        d.setdefault("lineage", {})
        d.setdefault("validation_runs", [])
        d.setdefault("assessments", {})
        d.setdefault("reasoning_history", {})
        d.setdefault("reasoning_rejections", [])
        d.setdefault("reasoning_runs", [])
        d.setdefault("integration_sources", {})
        d.setdefault("cross_skill_evidence", {})
        d.setdefault("integrated_findings", {})
        d.setdefault("integration_iocs", {})
        d.setdefault("integration_timeline", {})
        d.setdefault("integration_enrichment", {})
        d.setdefault("integration_correlations", {})
        d.setdefault("integration_handoffs", {})
        d.setdefault("integration_routes", {})
        d.setdefault("integration_research", {})
        d.setdefault("integration_contradictions", {})
        d.setdefault("integration_runs", [])
        d.setdefault("integration_state", {"visited_routes": [], "loop_guard": {}, "checkpoints": []})
        d.setdefault("attribution_features", {})
        d.setdefault("attribution_comparisons", {})
        d.setdefault("attribution_candidates", {})
        d.setdefault("attribution_clusters", {})
        d.setdefault("attribution_events", {})
        d.setdefault("attribution_assessments", {})
        d.setdefault("attribution_history", {})
        d.setdefault("attribution_rejections", [])
        d.setdefault("attribution_runs", [])
        d.setdefault("attribution_research", {})
        d.setdefault("attribution_aliases", {})
        d.setdefault("attribution_state", {})
        d.setdefault("reports", {})
        d.setdefault("report_history", {})
        d.setdefault("report_rejections", [])
        d.setdefault("report_runs", [])
        d.setdefault("report_exports", {})
        d.setdefault("report_render_runs", [])
        d.setdefault("detections", {})
        d.setdefault("detection_history", {})
        d.setdefault("detection_rejections", [])
        d.setdefault("detection_runs", [])
        d.setdefault("attack_mappings", [])
        d.setdefault("attack_lookups", {})
        d.setdefault("handling", {"tlp": "TLP:UNKNOWN", "restrictions": [], "disclosure_boundaries": [],
                                  "basis": "workspace-default"})
        d.setdefault("contradictions", {})
        d.setdefault("gaps", [])
        d.setdefault("cycles", [])
        self.indexes = {
            "entities_by_id": d["entities"],
            "entities_by_type": {},
            "observations_by_id": d["observations"],
            "observations_by_entity": {},
            "relationships_by_id": d["relationships"],
            "relationships_by_source": {},
            "relationships_by_target": {},
            "evidence_by_id": d["evidence"],
            "leads_by_id": d["leads"],
            "leads_by_status": {},
            "claims_by_id": d["claims"],
            "claims_by_status": {},
            "claims_by_validation_status": {},
            "claims_by_entity": {},
            "claims_by_observation": {},
            "claims_by_evidence": {},
            "claims_by_relationship": {},
            "lineage_by_id": d["lineage"],
            "assessments_by_id": d.get("assessments", {}),
            "assessments_by_level": {},
            "assessments_by_profile": {},
            "integration_sources_by_skill": {},
            "cross_skill_evidence_by_skill": {},
            "cross_skill_evidence_by_kind": {},
            "integrated_findings_by_skill": {},
            "integrated_findings_by_label": {},
            "integration_iocs_by_type": {},
            "attribution_features_by_category": {},
            "attribution_candidates_by_type": {},
            "contradictions_by_id": d["contradictions"],
            "gaps_by_category": {},
            "acquisition_by_iteration": {},
        }
        for eid, ent in sorted(d["entities"].items()):
            self.indexes["entities_by_type"].setdefault(ent.get("type", "unknown"), []).append(eid)
        for oid, obs in sorted(d["observations"].items()):
            eid = obs.get("entity_id")
            if eid:
                self.indexes["observations_by_entity"].setdefault(eid, []).append(oid)
        for rid, rel in sorted(d["relationships"].items()):
            sid = rel.get("source_entity_id")
            tid = rel.get("target_entity_id")
            if sid:
                self.indexes["relationships_by_source"].setdefault(sid, []).append(rid)
            if tid:
                self.indexes["relationships_by_target"].setdefault(tid, []).append(rid)
        for lid, lead in sorted(d["leads"].items()):
            self.indexes["leads_by_status"].setdefault(lead.get("status", "pending"), []).append(lid)
        for g in d["gaps"]:
            self.indexes["gaps_by_category"].setdefault(g.get("reason_category", "unknown"), []).append(g)
        for aid, a in sorted((d.get("assessments") or {}).items()):
            self.indexes["assessments_by_level"].setdefault(a.get("intelligence_level", "unknown"), []).append(aid)
            self.indexes["assessments_by_profile"].setdefault(a.get("method_profile", "unknown"), []).append(aid)
        for cid, claim in sorted(d["claims"].items()):
            self.indexes["claims_by_status"].setdefault(claim.get("status", "unknown"), []).append(cid)
            self.indexes["claims_by_validation_status"].setdefault(claim.get("validation_status", "unknown"), []).append(cid)
            for ent in claim.get("entity_refs") or []:
                self.indexes["claims_by_entity"].setdefault(str(ent), []).append(cid)
            for ev in claim.get("evidence") or []:
                if ev.get("observation_id"):
                    self.indexes["claims_by_observation"].setdefault(ev["observation_id"], []).append(cid)
                if ev.get("evidence_id"):
                    self.indexes["claims_by_evidence"].setdefault(ev["evidence_id"], []).append(cid)
                if ev.get("relationship_id"):
                    self.indexes["claims_by_relationship"].setdefault(ev["relationship_id"], []).append(cid)
        for acq in d["acquisition_history"]:
            self.indexes["acquisition_by_iteration"].setdefault(acq.get("iteration"), []).append(acq.get("run_id"))
        for sid, s in sorted((d.get("integration_sources") or {}).items()):
            self.indexes["integration_sources_by_skill"].setdefault(s.get("skill", "unknown"), []).append(sid)
        for xid, x in sorted((d.get("cross_skill_evidence") or {}).items()):
            self.indexes["cross_skill_evidence_by_skill"].setdefault(x.get("skill", "unknown"), []).append(xid)
            self.indexes["cross_skill_evidence_by_kind"].setdefault(x.get("kind", "unknown"), []).append(xid)
        for fid, f in sorted((d.get("integrated_findings") or {}).items()):
            self.indexes["integrated_findings_by_skill"].setdefault(f.get("source_skill", "unknown"), []).append(fid)
            self.indexes["integrated_findings_by_label"].setdefault(f.get("finding_label", "unknown"), []).append(fid)
        for iid, i in sorted((d.get("integration_iocs") or {}).items()):
            self.indexes["integration_iocs_by_type"].setdefault(i.get("type", "unknown"), []).append(iid)
        for fid, f in sorted((d.get("attribution_features") or {}).items()):
            self.indexes["attribution_features_by_category"].setdefault(f.get("category", "unknown"), []).append(fid)
        for cid, c in sorted((d.get("attribution_candidates") or {}).items()):
            self.indexes["attribution_candidates_by_type"].setdefault(c.get("candidate_type", "unknown"), []).append(cid)

    # ---------------- entities ----------------
    def get_or_create_entity(self, value: str, type_hint: str | None = None, *, depth: int | None = None,
                             provider: str | None = None, source: str | None = None,
                             observed_at: str | None = None) -> dict | None:
        ent = normalize_workspace_entity(value, type_hint)
        if not ent.get("valid"):
            return None
        etype, canonical = ent["type"], ent["canonical"]
        eid = entity_id_for(etype, canonical)
        rec = self.data["entities"].get(eid)
        if rec is None:
            rec = {
                "schema_version": SCHEMA_VERSION, "entity_id": eid, "type": etype, "canonical": canonical,
                "value": ent["value"], "aliases": [], "first_seen": observed_at or utc_now(),
                "last_seen": observed_at or utc_now(), "providers": [], "observation_ids": [],
                "relationship_ids": [], "depths": [], "sources": [],
            }
            self.data["entities"][eid] = rec
        if ent["value"] != canonical and ent["value"] not in rec["aliases"]:
            rec["aliases"].append(ent["value"][:160])
            self.data["aliases"][f"{etype}:{ent['value'].casefold()[:160]}"] = {"entity_id": eid, "type": etype,
                                                                              "canonical": canonical,
                                                                              "source": "canonicalization"}
        if observed_at:
            try:
                if str(observed_at) < str(rec.get("first_seen") or ""):
                    rec["first_seen"] = str(observed_at)
                if str(observed_at) > str(rec.get("last_seen") or ""):
                    rec["last_seen"] = str(observed_at)
            except Exception:
                pass
        if depth is not None and depth not in rec["depths"]:
            rec["depths"].append(depth)
            rec["depths"] = sorted(rec["depths"])[:20]
        if provider and provider not in rec["providers"]:
            rec["providers"].append(provider)
            rec["providers"] = sorted(rec["providers"])[:80]
        if source and source not in rec["sources"]:
            rec["sources"].append(source)
            rec["sources"] = rec["sources"][-80:]
        self.data["entities"][eid] = rec
        return rec

    def find_entity(self, value: str, type_hint: str | None = None) -> dict | None:
        ent = normalize_workspace_entity(value, type_hint)
        if not ent.get("valid"):
            return None
        return self.data["entities"].get(entity_id_for(ent["type"], ent["canonical"]))

    # ---------------- evidence / observations / relationships ----------------
    def add_evidence_ref(self, ref: dict | None, *, observation_id: str | None = None) -> str | None:
        if not isinstance(ref, dict):
            return None
        provider = str(ref.get("provider") or "unknown")
        digest = ref.get("digest") or ref.get("raw_ref") or ref.get("query_id") or observation_id or ""
        seed = {"provider": provider, "query_id": ref.get("query_id"), "digest": digest}
        evid = "ev_" + _json_hash(seed)[:16]
        existing = self.data["evidence"].get(evid)
        if existing is None:
            existing = {
                "evidence_id": evid, "schema_version": SCHEMA_VERSION, "provider": provider,
                "query_id": ref.get("query_id"), "observed_at": ref.get("observed_at") or utc_now(),
                "first_ingested_at": utc_now(), "raw_ref": ref.get("raw_ref"), "digest": ref.get("digest"),
                "contract": ref.get("contract"), "observation_ids": [], "providers": [provider],
            }
            self.data["evidence"][evid] = existing
        if observation_id and observation_id not in existing["observation_ids"]:
            existing["observation_ids"].append(observation_id)
        if observation_id:
            existing["observation_ids"] = sorted(set(existing["observation_ids"]))[:200]
        if provider not in existing["providers"]:
            existing["providers"].append(provider)
        return evid

    def add_observation(self, obs: dict, *, iteration: int = 0, depth: int = 0,
                        lead_id: str | None = None) -> str | None:
        if not isinstance(obs, dict) or not obs.get("observation_id"):
            return None
        rec = copy.deepcopy(obs)
        ent_rec = _ws_entity_from_provider(self, obs.get("entity"))
        if ent_rec:
            rec["entity_id"] = ent_rec["entity_id"]
            # Lightweight embedded entity reference (full entity record lives in entities index/evidence).
            rec["entity"] = {"schema_version": SCHEMA_VERSION, "type": ent_rec["type"], "value": ent_rec["value"],
                             "canonical": ent_rec["canonical"], "valid": True, "reason": ""}
            prov = obs.get("provider")
            if prov and prov not in ent_rec.get("providers", []):
                ent_rec["providers"] = sorted(set(ent_rec.get("providers", [])) | {prov})[:80]
            ent_rec["observation_ids"].append(rec["observation_id"])
            ent_rec["observation_ids"] = sorted(set(ent_rec["observation_ids"]))[:2000]
        rec["iteration"] = iteration
        rec["depth"] = depth
        if lead_id:
            rec["lead_id"] = lead_id
        rec["ingested_at"] = utc_now()
        # Stable unique observation key; identical content duplicate is collapsed, different content preserved.
        oid = str(obs["observation_id"])
        existing = self.data["observations"].get(oid)
        sig_fields = ("provider", "query_id", "attribute", "value", "observation_type", "verdict",
                      "first_seen", "last_seen", "provider_fields")
        if existing is not None:
            if canonical_value_key({k: existing.get(k) for k in sig_fields}) == \
                    canonical_value_key({k: obs.get(k) for k in sig_fields}):
                self.data["stats"]["duplicate_observations"] = int(self.data["stats"].get("duplicate_observations", 0)) + 1
                return oid
            oid = oid + "_" + hashlib.sha256(canonical_value_key(obs.get("value")).encode()).hexdigest()[:8]
            rec["observation_id"] = oid
        self.data["observations"][oid] = rec
        evids = []
        for ref in obs.get("evidence_refs") or []:
            ev = self.add_evidence_ref(ref, observation_id=oid)
            if ev:
                evids.append(ev)
        if not evids:
            ev = self.add_evidence_ref({"provider": obs.get("provider"), "query_id": obs.get("query_id"),
                                        "observed_at": obs.get("retrieved_at"), "digest": oid}, observation_id=oid)
            if ev:
                evids.append(ev)
        rec["evidence_ids"] = sorted(set(evids))
        return oid

    def _store_relationship(self, source_rec: dict, target_rec: dict, relation: str, *, provider: str | None = None,
                            provider_records: list[dict] | None = None, origin: str = "observed",
                            tentative: bool = False, confidence: str | None = None,
                            evidence_refs: list[dict] | None = None, provider_fields: dict | None = None,
                            basis: str | None = None, recompute: bool = False) -> dict:
        if origin != "observed" and relation in ("same_actor", "same_as", "actor_identity", "equivalent_actor",
                                                 "alias", "alias_of", "has_alias", "aka", "attributed_to"):
            # Negative control: shared infrastructure/malware/tools/aliases must never be automatically
            # equated to a common actor identity or attributed actor.
            return None
        src_type, src_can = source_rec["type"], source_rec["canonical"]
        tgt_type, tgt_can = target_rec["type"], target_rec["canonical"]
        rid = "wsrel_" + hashlib.sha256(f"{src_type}|{src_can}|{relation}|{tgt_type}|{tgt_can}".encode()).hexdigest()[:16]
        existing = self.data["relationships"].get(rid)
        recs = list(provider_records or [])
        if provider and not recs:
            recs.append({"provider": provider, "relation": relation, "confidence": confidence,
                         "evidence_refs": evidence_refs or [], "provider_fields": provider_fields or {}})
        evids = []
        for ref in (evidence_refs or []):
            ev = self.add_evidence_ref(ref)
            if ev:
                evids.append(ev)
        if existing is None:
            existing = {
                "schema_version": SCHEMA_VERSION, "relationship_id": rid,
                "source_entity_id": source_rec["entity_id"], "target_entity_id": target_rec["entity_id"],
                "source": {"type": src_type, "canonical": src_can}, "relation": relation,
                "target": {"type": tgt_type, "canonical": tgt_can}, "origin": origin,
                "tentative": bool(tentative), "provider_records": [], "evidence_ids": [],
                "basis": basis, "first_seen": utc_now(), "last_seen": utc_now(),
            }
            self.data["relationships"][rid] = existing
        # Never downgrade an observed relationship to derived if evidence supports it.
        if origin == "observed":
            existing["origin"] = "observed"
            existing["tentative"] = False
        elif existing.get("origin") not in ("observed",):
            existing["origin"] = origin
            existing["tentative"] = bool(tentative or existing.get("tentative", False))
        for pr in recs:
            cand = {"provider": pr.get("provider"), "relation": pr.get("relation", relation),
                    "confidence": pr.get("confidence", confidence),
                    "evidence_refs": pr.get("evidence_refs") or [], "provider_fields": pr.get("provider_fields") or {}}
            key = canonical_value_key({k: cand.get(k) for k in ("provider", "relation", "confidence")})
            sigs = {canonical_value_key({"p": x.get("provider"), "r": x.get("relation"), "c": x.get("confidence")})
                    for x in existing["provider_records"]}
            if key not in sigs:
                existing["provider_records"].append(cand)
            else:
                self.data["stats"]["duplicate_relationships"] = int(self.data["stats"].get("duplicate_relationships", 0)) + 1
        existing["evidence_ids"] = sorted(set(existing.get("evidence_ids", []) + [e for e in evids if e]))
        existing["providers"] = sorted({str(x.get("provider")) for x in existing["provider_records"] if x.get("provider")})
        existing["last_seen"] = utc_now()
        if src_type in WORKSPACE_ENTITY_TYPES:
            self.data["entities"][source_rec["entity_id"]]["relationship_ids"] = sorted(set(
                self.data["entities"][source_rec["entity_id"]].get("relationship_ids", []) + [rid]))[:2000]
        if tgt_type in WORKSPACE_ENTITY_TYPES:
            self.data["entities"][target_rec["entity_id"]]["relationship_ids"] = sorted(set(
                self.data["entities"][target_rec["entity_id"]].get("relationship_ids", []) + [rid]))[:2000]
        if recompute:
            self.refresh_correlation(store_leads=False)
        return existing

    def add_relationship(self, rel: dict, *, iteration: int = 0, depth: int = 0,
                         recompute: bool = False) -> dict | None:
        if not isinstance(rel, dict):
            return None
        src = _ws_entity_from_provider(self, rel.get("source"))
        tgt = _ws_entity_from_provider(self, rel.get("target"))
        if not src or not tgt:
            return None
        relation = str(rel.get("relation") or rel.get("predicate") or "related_to")[:80]
        origin = str(rel.get("origin") or "observed")
        return self._store_relationship(
            src, tgt, relation, provider=rel.get("provider"), origin=origin,
            tentative=bool(rel.get("tentative", origin in ("derived", "tentative"))),
            confidence=rel.get("confidence"), evidence_refs=rel.get("evidence_refs") or [],
            provider_fields=rel.get("provider_fields") or {}, basis=rel.get("basis"), recompute=recompute)

    def add_gap(self, gap: dict, *, source: str | None = None) -> None:
        if not isinstance(gap, dict):
            return
        g = copy.deepcopy(gap)
        g.setdefault("source", source or "phase4")
        g.setdefault("observed_at", utc_now())
        g.setdefault("status", "open")
        key = canonical_value_key({k: g.get(k) for k in ("step_id", "type", "provider", "operation", "capability",
                                                         "reason_category", "reason", "status")})
        for ex in self.data["gaps"]:
            if canonical_value_key({k: ex.get(k) for k in ("step_id", "type", "provider", "operation", "capability",
                                                           "reason_category", "reason", "status")}) == key:
                ex["occurrences"] = int(ex.get("occurrences") or 1) + 1
                return
        g["occurrences"] = 1
        self.data["gaps"].append(g)

    # ---------------- leads ----------------
    def add_lead(self, lead: dict, *, max_leads_storage: int = 5000) -> dict | None:
        if not isinstance(lead, dict):
            return None
        kind = str(lead.get("kind") or lead.get("type") or "keyword").lower()
        value = str(lead.get("value") or "").strip()
        if not value:
            return None
        hint = lead.get("entity_type") or (kind if kind in WORKSPACE_ENTITY_TYPES else lead.get("type"))
        ent = normalize_workspace_entity(value, hint if hint in WORKSPACE_ENTITY_TYPES else None) \
            if kind not in ("keyword", "llm_context") else normalize_workspace_entity(value, "keyword")
        if not ent.get("valid"):
            # allow keyword/context leads even when not an entity, but still normalized bounded text
            if kind in ("keyword", "llm_context", "article", "incident"):
                ent = normalize_workspace_entity(value, "keyword" if kind in ("keyword", "llm_context") else kind)
            if not ent.get("valid"):
                return None
        canonical = ent["canonical"]
        lead_key = f"{kind}:{ent['type']}:{canonical}"
        if lead.get("source_kind") == "llm":
            lead_key += ":" + str(lead.get("llm_id") or "llm")
        lid = "lead_" + hashlib.sha256(lead_key.encode()).hexdigest()[:16]
        existing = self.data["leads"].get(lid)
        now = utc_now()
        if existing is not None:
            self.data["stats"]["duplicate_leads"] = int(self.data["stats"].get("duplicate_leads", 0)) + 1
            # merge provenance/capabilities while preserving max score and prior status
            for c in lead.get("capabilities") or []:
                if c not in existing["capabilities"]:
                    existing["capabilities"].append(c)
            for ev in (lead.get("provenance") or {}).get("evidence_ids") or []:
                if ev not in existing["provenance"]["evidence_ids"]:
                    existing["provenance"]["evidence_ids"].append(ev)
            for oid in (lead.get("provenance") or {}).get("observation_ids") or []:
                if oid not in existing["provenance"]["observation_ids"]:
                    existing["provenance"]["observation_ids"].append(oid)
            existing["score"] = max(float(existing.get("score") or 0.0), float(lead.get("score") or 0.0))
            existing["relevance"] = max(float(existing.get("relevance") or 0.0), float(lead.get("relevance") or 0.0))
            existing["updated_at"] = now
            return existing
        if len(self.data["leads"]) >= max_leads_storage:
            self.add_gap({"type": "workspace_lead_storage_cap", "reason_category": "budget_limited",
                          "reason": f"max workspace lead storage {max_leads_storage} reached",
                          "impact": "additional lead not stored; investigation must be treated as deferred",
                          "provider": None})
            return None
        rec = {
            "schema_version": "hermes-ti.lead/1.0", "lead_id": lid, "kind": kind, "type": ent["type"],
            "value": value[:300], "canonical": canonical, "entity_id": entity_id_for(ent["type"], canonical),
            "query": str(lead.get("query") or value)[:300], "capabilities": list(dict.fromkeys(lead.get("capabilities") or [])),
            "depth": int(lead.get("depth") or 1), "score": float(lead.get("score") or 0.0),
            "relevance": float(lead.get("relevance") or lead.get("score") or 0.0),
            "priority_score": float(lead.get("priority_score") or lead.get("score") or 0.0),
            "status": str(lead.get("status") or "pending"), "status_reason": lead.get("status_reason"),
            "source": copy.deepcopy(lead.get("source") or {}),
            "provenance": copy.deepcopy(lead.get("provenance") or {"evidence_ids": [], "observation_ids": [],
                                                                   "providers": []}),
            "rationale": str(lead.get("rationale") or "")[:500],
            "created_at": now, "updated_at": now, "attempts": 0,
        }
        rec["provenance"].setdefault("evidence_ids", [])
        rec["provenance"].setdefault("observation_ids", [])
        rec["provenance"].setdefault("providers", [])
        self.data["leads"][lid] = rec
        return rec

    # ---------------- correlation refresh ----------------
    def refresh_correlation(self, *, window_days: float = 30.0, store_leads: bool = False) -> None:
        d = self.data
        obs = [o for o in d["observations"].values() if isinstance(o, dict)]
        # 1) Event dedup / grouping
        events: dict[str, dict] = {}
        for o in obs:
            key = "evt_" + observation_event_key(o)
            ev = events.get(key)
            if ev is None:
                ev = {"event_id": key, "entity_id": o.get("entity_id"),
                      "entity": {"type": (o.get("entity") or {}).get("type"),
                                 "canonical": (o.get("entity") or {}).get("canonical")},
                      "attribute": o.get("attribute"), "observation_type": o.get("observation_type"),
                      "observation_ids": [],                      "providers": [], "observation_count": 0,
                      "first_observed": o.get("retrieved_at"), "last_observed": o.get("retrieved_at"),
                      "value": _bounded_ws_value(o.get("value"))}
                events[key] = ev
            if o.get("observation_id") not in ev["observation_ids"]:
                ev["observation_ids"].append(o.get("observation_id"))
            if o.get("provider") and o["provider"] not in ev["providers"]:
                ev["providers"].append(o["provider"])
            ev["observation_count"] = len(ev["observation_ids"])
            for fld in ("retrieved_at", "first_seen", "last_seen"):
                v = o.get(fld)
                if isinstance(v, str) and v:
                    if not ev.get("first_observed") or v < ev["first_observed"]:
                        ev["first_observed"] = v
                    if not ev.get("last_observed") or v > ev["last_observed"]:
                        ev["last_observed"] = v
        for ev in events.values():
            ev["observation_ids"] = sorted(ev["observation_ids"])
            ev["providers"] = sorted(ev["providers"])
            ev["deduplicated_sources"] = len(ev["providers"]) > 1 or ev["observation_count"] > 1
        d["events"] = {k: events[k] for k in sorted(events)}

        # 2) Attribute history
        hist: dict[str, dict] = {}
        for o in obs:
            eid = o.get("entity_id")
            if not eid:
                continue
            attr = str(o.get("attribute") or "value")
            key = f"{eid}|{attr}"
            rec = hist.setdefault(key, {"entity_id": eid, "entity": {"type": (o.get("entity") or {}).get("type"),
                                                                       "canonical": (o.get("entity") or {}).get("canonical")},
                                        "attribute": attr, "entries": [], "distinct_values": []})
            val = o.get("value")
            vkey = "h_" + hashlib.sha256(canonical_value_key(val).encode()).hexdigest()[:16]
            if len(rec["entries"]) < 50:
                rec["entries"].append({"observation_id": o.get("observation_id"), "provider": o.get("provider"),
                                       "value": _bounded_ws_value(val),
                                       "retrieved_at": o.get("retrieved_at"), "first_seen": o.get("first_seen"),
                                       "last_seen": o.get("last_seen")})
            if vkey not in rec["distinct_values"]:
                rec["distinct_values"].append(vkey)
        for key, rec in hist.items():
            rec["entries"] = sorted(rec["entries"], key=lambda x: str(x.get("retrieved_at") or ""))
            rec["historical_change"] = len(rec["distinct_values"]) > 1
        d["attribute_history"] = {k: hist[k] for k in sorted(hist)}

        # 3) Contradictions: categorical conflicts across observations; preserve all values.
        groups: dict[str, dict] = {}
        for o in obs:
            eid = o.get("entity_id")
            if not eid:
                continue
            sem, sv = conflict_semantic_key(o)
            if not sem or sv is None:
                continue
            key = f"{eid}|{sem}"
            grp = groups.setdefault(key, {"entity_id": eid, "semantic_attribute": sem,
                                          "entity": {"type": (o.get("entity") or {}).get("type"),
                                                     "canonical": (o.get("entity") or {}).get("canonical")},
                                          "values": {}, "providers": set(), "evidence_ids": set()})
            normv = " ".join(sv.strip().casefold().replace("_", " ").replace("-", " ").split())
            grp["values"].setdefault(normv, {"value": sv, "provider_values": []})
            if not any(x.get("observation_id") == o.get("observation_id") for x in grp["values"][normv]["provider_values"]):
                grp["values"][normv]["provider_values"].append(
                    {"provider": o.get("provider"), "observation_id": o.get("observation_id"),
                     "retrieved_at": o.get("retrieved_at"), "value": sv})
            grp["providers"].add(str(o.get("provider")))
            for ev in o.get("evidence_ids") or []:
                grp["evidence_ids"].add(ev)
        new_contradictions = {}
        for key, grp in groups.items():
            if len(grp["values"]) <= 1:
                continue
            cid = "con_" + hashlib.sha256(key.encode()).hexdigest()[:16]
            prev = d["contradictions"].get(cid) or {}
            vals = []
            for normv in sorted(grp["values"]):
                vrec = grp["values"][normv]
                vals.append({"normalized_value": normv, "value": vrec["value"],
                             "observations": sorted(vrec["provider_values"], key=lambda x: str(x.get("provider")))})
            new_contradictions[cid] = {
                "schema_version": "hermes-ti.contradiction/1.0", "contradiction_id": cid,
                "type": "conflicting_observations", "status": "unresolved",
                "resolution": "unresolved; conflicting observations preserved",
                "entity_id": grp["entity_id"], "entity": grp["entity"],
                "attribute": grp["semantic_attribute"], "values": vals,
                "providers": sorted(grp["providers"]), "supporting_source_count": len(grp["providers"]),
                "evidence_ids": sorted(grp["evidence_ids"]),
                "first_detected": prev.get("first_detected") or utc_now(), "last_detected": utc_now(),
            }
        d["contradictions"] = new_contradictions

        # 4) Relationship validation (source independence)
        for rel in d["relationships"].values():
            providers = sorted({str(x.get("provider")) for x in rel.get("provider_records") or [] if x.get("provider")})
            rel["providers"] = providers
            rel["supporting_source_count"] = len(providers)
            if rel.get("origin") == "observed":
                rel["validation"] = "cross_provider_supported" if len(providers) >= 2 else "single_source"
            else:
                rel["validation"] = "tentative_derived"
                rel["tentative"] = True
        # Alias claims preserved explicitly; aliases never merge actor/entity identity
        d["alias_claims"] = sorted([
            {"relationship_id": rid, "alias": rel["target"]["canonical"], "source_entity_id": rel.get("source_entity_id"),
             "target_entity_id": rel.get("target_entity_id"), "providers": rel.get("providers", []),
             "origin": rel.get("origin"), "validation": rel.get("validation")}
            for rid, rel in d["relationships"].items()
            if rel.get("relation") in ("alias", "alias_of", "has_alias", "aka") and rel.get("origin") == "observed"
        ], key=lambda x: (x["relationship_id"], x["alias"]))[:500]
        # 5) Derived clusters / derived tentative co-occurrence; never actor identity edges.
        clusters, derived = corr.derive_clusters(obs, list(d["relationships"].values()), window_days=window_days)
        d["activity_clusters"] = clusters
        for dr in derived:
            s = _ws_entity_from_provider(self, dr["source"])
            t = _ws_entity_from_provider(self, dr["target"])
            if not s or not t:
                continue
            evidence = []
            if dr.get("evidence_scope"):
                prov, _, qid = dr["evidence_scope"].partition("|")
                evidence = [make_evidence_ref(prov, qid or "phase4", utc_now())]
            self._store_relationship(s, t, dr["relation"], origin="derived", tentative=True,
                                     confidence="low", evidence_refs=evidence, basis=dr.get("basis"))
        # 6) Cycle detection on relationship graph (reported; traversal also uses visited set)
        d["cycles"] = detect_cycles(d["relationships"])
        self.rebuild_indexes()

    # ---------------- inspection / summary ----------------
    def unresolved_leads(self) -> list[dict]:
        out = []
        for lead in self.data["leads"].values():
            if lead.get("status") in ("pending", "queued", "in_progress", "deferred", "blocked"):
                out.append(lead)
        return sorted(out, key=lambda x: (-float(x.get("score") or 0), x.get("depth", 0), x.get("lead_id", "")))

    def list_leads(self, status: str | None = None) -> list[dict]:
        vals = list(self.data["leads"].values())
        if status:
            vals = [x for x in vals if x.get("status") == status]
        return sorted(vals, key=lambda x: (-float(x.get("score") or 0), x.get("depth", 0), x.get("lead_id", "")))

    def list_evidence(self, *, provider: str | None = None, entity_id: str | None = None) -> list[dict]:
        out = []
        obs_ids = None
        if entity_id:
            obs_ids = set((self.data["entities"].get(entity_id) or {}).get("observation_ids") or [])
        for ev in self.data["evidence"].values():
            if provider and ev.get("provider") != provider:
                continue
            if obs_ids is not None and not (set(ev.get("observation_ids") or []) & obs_ids):
                continue
            out.append(ev)
        return sorted(out, key=lambda x: (x.get("provider", ""), x.get("evidence_id", "")))

    def get_evidence_bundle(self, evidence_id: str | None = None, *, entity_id: str | None = None,
                            lead_id: str | None = None) -> dict:
        """Evidence navigation helper: evidence refs + linked observations + linked leads."""
        evid = self.data["evidence"].get(evidence_id) if evidence_id else None
        if evid is None and evidence_id:
            raise KeyError(f"unknown evidence_id: {evidence_id}")
        evidence = [evid] if evid else self.list_evidence(entity_id=entity_id)
        obs_ids = set()
        if evid:
            obs_ids.update(evid.get("observation_ids") or [])
        elif entity_id:
            obs_ids.update((self.data["entities"].get(entity_id) or {}).get("observation_ids") or [])
        if lead_id and lead_id in self.data["leads"]:
            obs_ids.update((self.data["leads"][lead_id].get("provenance") or {}).get("observation_ids") or [])
        observations = [self.data["observations"][oid] for oid in sorted(obs_ids) if oid in self.data["observations"]]
        lead_ids = set()
        for lid, lead in self.data["leads"].items():
            if lead_id and lid == lead_id:
                lead_ids.add(lid)
                continue
            pe = set((lead.get("provenance") or {}).get("evidence_ids") or [])
            po = set((lead.get("provenance") or {}).get("observation_ids") or [])
            if evidence_id and any(e["evidence_id"] == evidence_id for e in evidence) and (evidence_id in pe or po & obs_ids):
                lead_ids.add(lid)
            elif entity_id and lead.get("entity_id") == entity_id:
                lead_ids.add(lid)
        return {"evidence": evidence, "observations": observations,
                "observation_count": len(observations),
                "leads": [self.data["leads"][lid] for lid in sorted(lead_ids)][:100]}

    def summary(self) -> dict:
        d = self.data
        ent_types = Counter(e.get("type") for e in d["entities"].values())
        lead_status = Counter(l.get("status") for l in d["leads"].values())
        rel_origin = Counter(r.get("origin") for r in d["relationships"].values())
        gap_cats = Counter(g.get("reason_category") for g in d["gaps"])
        unresolved = self.unresolved_leads()
        return {
            "schema_version": "hermes-ti.investigation-summary/1.0",
            "workspace_id": d.get("workspace_id"), "case_id": d.get("case_id"),
            "schema": d.get("schema_version"), "status": d.get("status"), "stop_reason": d.get("stop_reason"),
            "request": d.get("request"), "profile": d.get("profile", {}).get("name"),
            "iteration": d.get("iteration", len(d.get("iterations") or [])),
            "checkpoint": d.get("checkpoint"), "budgets": d.get("budgets"),
            "completion": d.get("completion"),
            "counts": {
                "entities": len(d["entities"]), "entities_by_type": dict(sorted(ent_types.items())),
                "observations": len(d["observations"]), "unique_events": len(d.get("events") or {}),
                "duplicate_observations_collapsed": int(d.get("stats", {}).get("duplicate_observations", 0)),
                "evidence": len(d["evidence"]),
                "relationships": len(d["relationships"]), "relationships_by_origin": dict(sorted(rel_origin.items())),
                "leads": len(d["leads"]), "leads_by_status": dict(sorted(lead_status.items())),
                "claims": len(d.get("claims") or {}),
                "claims_by_status": dict(sorted(Counter(c.get("status") for c in (d.get("claims") or {}).values()).items())),
                "claims_by_validation_status": dict(sorted(Counter(c.get("validation_status") for c in (d.get("claims") or {}).values()).items())),
                "lineage_records": len(d.get("lineage") or {}),
                "validation_runs": len(d.get("validation_runs") or []),
                "assessments": len(d.get("assessments") or {}),
                "reasoning_rejections": len(d.get("reasoning_rejections") or []),
                "reasoning_runs": len(d.get("reasoning_runs") or []),
                "integration_sources": len(d.get("integration_sources") or {}),
                "cross_skill_evidence": len(d.get("cross_skill_evidence") or {}),
                "integrated_findings": len(d.get("integrated_findings") or {}),
                "integrated_findings_by_label": dict(sorted(Counter(f.get("finding_label") for f in (d.get("integrated_findings") or {}).values()).items())),
                "integration_iocs": len(d.get("integration_iocs") or {}),
                "integration_correlations": len(d.get("integration_correlations") or {}),
                "integration_handoffs": len(d.get("integration_handoffs") or {}),
                "integration_routes": len(d.get("integration_routes") or {}),
                "integration_research_plans": len(d.get("integration_research") or {}),
                "attribution_features": len(d.get("attribution_features") or {}),
                "attribution_comparisons": len(d.get("attribution_comparisons") or {}),
                "attribution_candidates": len(d.get("attribution_candidates") or {}),
                "attribution_clusters": len(d.get("attribution_clusters") or {}),
                "attribution_events": len(d.get("attribution_events") or {}),
                "attribution_assessments": len(d.get("attribution_assessments") or {}),
                "attribution_rejections": len(d.get("attribution_rejections") or []),
                "reports": len(d.get("reports") or {}),
                "report_rejections": len(d.get("report_rejections") or []),
                "report_exports": len(d.get("report_exports") or {}),
                "detections": len(d.get("detections") or {}),
                "detection_rejections": len(d.get("detection_rejections") or []),
                "attack_mappings": len(d.get("attack_mappings") or []),
                "contradictions": len(d["contradictions"]),
                "integration_contradictions": len(d.get("integration_contradictions") or {}),
                "cycles": len(d.get("cycles") or []),
                "activity_clusters": len(d.get("activity_clusters") or []),
                "acquisition_runs": len(d.get("acquisition_history") or []),
                "visited_queries": len(d.get("visited_queries") or {}),
                "tasks_planned": int(d.get("stats", {}).get("tasks_planned", 0)),
                "tasks_executed": int(d.get("stats", {}).get("tasks_executed", 0)),
                "cache_hits": int(d.get("stats", {}).get("cache_hits", 0)),
            },
            "gaps": {"total": len(d["gaps"]), "by_category": dict(sorted(gap_cats.items())),
                     "open": sum(1 for g in d["gaps"] if g.get("status", "open") == "open")},
            "unresolved_leads": {
                "count": len(unresolved),
                "top": [{k: l.get(k) for k in ("lead_id", "kind", "type", "value", "canonical", "depth", "score",
                                               "status", "status_reason", "attempts")} for l in unresolved[:25]],
            },
            "contradictions_top": list(d["contradictions"].values())[:10],
            "adaptive_state": d.get("adaptive_state"), "updated_at": d.get("updated_at"),
        }

    def inspect(self, what: str = "summary", *, id: str | None = None, json_mode: bool = False) -> dict:
        what = (what or "summary").lower()
        if what == "summary":
            return self.summary()
        if what == "leads":
            if id:
                if id not in self.data["leads"]:
                    raise KeyError(f"unknown lead_id: {id}")
                return {"lead": self.data["leads"][id]}
            return {"leads": self.list_leads(), "count": len(self.data["leads"])}
        if what == "unresolved":
            leads = self.unresolved_leads()
            return {"unresolved_leads": leads, "count": len(leads)}
        if what == "gaps":
            return {"gaps": self.data["gaps"], "count": len(self.data["gaps"])}
        if what == "contradictions":
            if id:
                if id not in self.data["contradictions"]:
                    raise KeyError(f"unknown contradiction_id: {id}")
                return {"contradiction": self.data["contradictions"][id]}
            return {"contradictions": list(self.data["contradictions"].values()),
                    "count": len(self.data["contradictions"])}
        if what == "cycles":
            return {"cycles": self.data.get("cycles", []), "count": len(self.data.get("cycles", []))}
        if what == "entities":
            if id:
                if id not in self.data["entities"]:
                    raise KeyError(f"unknown entity_id: {id}")
                ent = self.data["entities"][id]
                return {"entity": ent,
                        "observations": [self.data["observations"][o] for o in ent.get("observation_ids", [])
                                         if o in self.data["observations"]],
                        "relationships": [self.data["relationships"][r] for r in ent.get("relationship_ids", [])
                                          if r in self.data["relationships"]]}
            return {"entities": list(self.data["entities"].values()), "count": len(self.data["entities"])}
        if what == "evidence":
            return self.get_evidence_bundle(id)
        if what in ("assessments", "assessment", "reasoning"):
            from .reasoning import inspect_reasoning
            if what == "assessments":
                return inspect_reasoning(self, "assessments", id)
            if what == "assessment":
                return inspect_reasoning(self, "assessment", id)
            return inspect_reasoning(self, "summary")
        if what in ("claims", "claim"):
            from .evidence import claim_bundle
            if id:
                return claim_bundle(self, id)
            return {"claims": list(self.data.get("claims", {}).values()),
                    "count": len(self.data.get("claims", {})),
                    "summary": self.data.get("claims", {})}
        if what == "lineage":
            if id:
                if id not in self.data.get("lineage", {}):
                    raise KeyError(f"unknown lineage_id: {id}")
                return {"lineage": self.data["lineage"][id]}
            return {"lineage": list(self.data.get("lineage", {}).values()),
                    "count": len(self.data.get("lineage", {}))}
        if what == "validation":
            runs = self.data.get("validation_runs") or []
            if id:
                for r in runs:
                    if r.get("run_id") == id:
                        return {"validation": r}
                raise KeyError(f"unknown validation run id: {id}")
            return {"validation": runs, "last": runs[-1] if runs else None,
                    "count": len(runs)}
        if what == "acquisitions":
            return {"acquisition_history": self.data.get("acquisition_history", []),
                    "count": len(self.data.get("acquisition_history", []))}
        if what == "plan":
            return {"initial_plan": self.data.get("initial_plan")}
        if what in ("integration", "integrations", "sources_integration", "integration_sources",
                    "cross_skill_evidence", "integrated_findings", "integration_iocs", "integration_timeline",
                    "integration_enrichment", "integration_correlations", "integration_handoffs",
                    "integration_routes", "integration_research", "integration_contradictions", "integration_validate"):
            from .integration import inspect_integration, validate_integration
            if what in ("integration", "integrations", "sources_integration", "integration_sources"):
                if what == "integration_sources" and id:
                    return inspect_integration(self, "sources", id)
                return inspect_integration(self, "summary")
            mapping = {
                "cross_skill_evidence": "sources", "integrated_findings": "findings", "integration_iocs": "iocs",
                "integration_timeline": "timeline", "integration_enrichment": "enrichment",
                "integration_correlations": "correlations", "integration_handoffs": "handoffs",
                "integration_routes": "routes", "integration_research": "research",
                "integration_contradictions": "contradictions",
            }
            if what == "integration_validate":
                return {"validation": validate_integration(self)}
            return inspect_integration(self, mapping[what], id)
        if what in ("reports", "report", "report_exports", "report_renders", "report_validation",
                    "detections", "detection", "detection_validation", "report_attack", "report_validate"):
            from .reporting import inspect_reports, validate_stored_report
            from .detection import inspect_detections
            if what in ("reports",):
                return inspect_reports(self, "summary")
            if what == "report":
                return inspect_reports(self, "report", id)
            if what == "report_exports":
                return inspect_reports(self, "exports")
            if what == "report_renders":
                return inspect_reports(self, "renders")
            if what == "report_attack":
                return inspect_reports(self, "attack")
            if what in ("report_validation", "report_validate"):
                return validate_stored_report(self, id) if id else {"validation": [{"status": r.get("validation_status")} for r in (self.data.get("reports") or {}).values()]}
            if what in ("detections", "detection", "detection_validation"):
                m = {"detections": "summary", "detection": "detection", "detection_validation": "validation"}
                return inspect_detections(self, m[what], id)
        if what in ("attribution", "attributions", "attribution_features", "attribution_comparisons",
                    "attribution_candidates", "attribution_clusters", "attribution_events",
                    "attribution_assessments", "attribution_assessment", "attribution_aliases",
                    "attribution_research", "attribution_gaps", "attribution_validate"):
            from .attribution import inspect_attribution, validate_attribution_workspace
            mapping_attr = {"attribution_features": "features", "attribution_comparisons": "comparisons",
                            "attribution_candidates": "candidates", "attribution_clusters": "clusters",
                            "attribution_events": "events", "attribution_assessments": "assessments",
                            "attribution_assessment": "assessment", "attribution_aliases": "aliases",
                            "attribution_research": "research", "attribution_gaps": "gaps"}
            if what == "attribution_validate":
                return {"validation": validate_attribution_workspace(self)}
            if what in ("attribution", "attributions"):
                return inspect_attribution(self, "summary")
            return inspect_attribution(self, mapping_attr[what], id)
        raise KeyError(f"unknown inspect target: {what}")


def _short_value(v):
    s = canonical_value_key(v)
    return s[:500] if len(s) > 500 else s


def _bounded_ws_value(v, limit: int = 400):
    if isinstance(v, str):
        return v[:limit]
    if isinstance(v, (int, float, bool, type(None))):
        return v
    s = canonical_value_key(v)
    return s[:limit] if len(s) > limit else v if isinstance(v, (dict, list)) and len(s) <= limit else s


def detect_cycles(relationships: dict, *, max_cycles: int = 20) -> list[dict]:
    """Deterministic cycle detection over workspace relationships (visited-state is primary)."""
    adj: dict[str, list[tuple[str, str, str]]] = {}
    for rid, rel in relationships.items():
        s, t = rel.get("source_entity_id"), rel.get("target_entity_id")
        if not s or not t:
            continue
        adj.setdefault(s, []).append((t, rid, rel.get("relation", "")))
    cycles = []
    seen_sigs = set()

    def dfs(start, node, path_nodes, path_edges, seen):
        if len(cycles) >= max_cycles:
            return
        for nxt, rid, reln in sorted(adj.get(node, [])):
            if nxt == start and len(path_nodes) >= 1:
                sig = (start, tuple(path_nodes), tuple(path_edges + [rid]))
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    cycles.append({"cycle_id": "cyc_" + hashlib.sha256(repr(sig).encode()).hexdigest()[:16],
                                   "nodes": list(path_nodes), "node_values": [_entity_label(relationships, e) for e in path_nodes],
                                   "edges": list(path_edges + [rid]), "relations": [
                                       (relationships.get(x) or {}).get("relation") for x in path_edges + [rid]],
                                   "length": len(path_nodes), "cycle": True})
                continue
            if nxt in seen:
                continue
            seen.add(nxt)
            dfs(start, nxt, path_nodes + [nxt], path_edges + [rid], seen)
            seen.remove(nxt)

    for start in sorted(adj):
        dfs(start, start, [start], [], {start})
    return cycles[:max_cycles]


def _entity_label(relationships: dict, eid: str) -> dict:
    for rel in relationships.values():
        if rel.get("source_entity_id") == eid:
            return rel.get("source") or {"entity_id": eid}
        if rel.get("target_entity_id") == eid:
            return rel.get("target") or {"entity_id": eid}
    return {"entity_id": eid}


def validate_workspace(data: dict) -> list[str]:
    errs = []
    if not isinstance(data, dict):
        return ["not_object"]
    for k in ("schema_version", "workspace_id", "request", "status", "entities", "observations",
              "relationships", "leads", "gaps", "acquisition_history", "checkpoint"):
        if k not in data:
            errs.append(f"missing:{k}")
    if data.get("schema_version") != WORKSPACE_SCHEMA:
        errs.append("schema_version")
    return errs
