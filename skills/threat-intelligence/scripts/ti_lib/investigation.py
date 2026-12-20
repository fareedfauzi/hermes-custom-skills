"""Phase 4 recursive, evidence-driven investigation engine.

Deterministic execution/state/validation; Hermes LLM may supply validated contextual
leads via structured input. Reuses Phase 2A–3C execution layer, registry, planner,
acquisition engine, extraction utilities and normalized schemas. No new services.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from dataclasses import replace
from pathlib import Path

from .acquisition import AcquisitionEngine, prepare_plan
from .cache import TempCache
from .config import Redactor, Settings
from .correlation import (TECHNICAL_ENTITY_TYPES, WORKSPACE_ENTITY_TYPES, capabilities_for_type,
                          entity_id_for, extract_entity_candidates_from_observation,
                          normalize_workspace_entity)
from .health import HealthTracker
from .planner import (CAPABILITY_DESCRIPTIONS, PROFILES, build_plan, route_providers_for_capabilities)
from .schemas import SCHEMA_VERSION, utc_now
from .workspace import TERMINAL_STATUSES, WORKSPACE_SCHEMA, Workspace

INVESTIGATION_SCHEMA = "hermes-ti.investigation/1.0"
LLM_LEAD_SCHEMA = "hermes-ti.llm-lead/1.0"

INVESTIGATION_PROFILES: dict[str, dict] = {
    "quick": {
        "description": "Fast bounded recursion: shallow follow-ups, small lead/entity budgets, single-page acquisitions.",
        "max_depth": 1, "max_entities": 8, "max_iterations": 3, "max_tasks": 16,
        "max_tasks_per_iteration": 8, "max_leads": 16, "max_leads_per_iteration": 4,
        "max_observations": 300, "max_relationships": 600, "concurrency": 4, "max_pages": 1, "page_limit": 20,
        "timeout": 10.0, "max_retries": 1, "max_bytes": 500_000, "time_budget_seconds": 120.0,
        "relevance_threshold": 0.45, "max_followups_per_entity": 1, "window_days": 30.0,
        "providers_per_capability": 2,
    },
    "standard": {
        "description": "Balanced recursive investigation with complementary providers and bounded follow-up depth.",
        "max_depth": 2, "max_entities": 25, "max_iterations": 6, "max_tasks": 64,
        "max_tasks_per_iteration": 20, "max_leads": 40, "max_leads_per_iteration": 8,
        "max_observations": 1500, "max_relationships": 3000, "concurrency": 4, "max_pages": 3, "page_limit": 50,
        "timeout": 30.0, "max_retries": 2, "max_bytes": 1_500_000, "time_budget_seconds": 300.0,
        "relevance_threshold": 0.35, "max_followups_per_entity": 2, "window_days": 30.0,
        "providers_per_capability": 6,
    },
    "deep": {
        "description": "Exhaustive research: all applicable verified providers, deeper recursion and larger budgets.",
        "max_depth": 3, "max_entities": 80, "max_iterations": 12, "max_tasks": 200,
        "max_tasks_per_iteration": 40, "max_leads": 120, "max_leads_per_iteration": 15,
        "max_observations": 5000, "max_relationships": 10000, "concurrency": 6, "max_pages": 10, "page_limit": 100,
        "timeout": 60.0, "max_retries": 3, "max_bytes": 3_000_000, "time_budget_seconds": 900.0,
        "relevance_threshold": 0.25, "max_followups_per_entity": 3, "window_days": 60.0,
        "providers_per_capability": 999,
    },
}
PLANNER_OVERRIDE_KEYS = {"providers_per_capability", "max_pages", "page_limit", "timeout", "max_retries",
                         "concurrency", "max_nodes", "cache_ttl", "max_bytes", "include_providers",
                         "exclude_providers"}
NON_AUTO_CONTENT_PROVIDERS = {"feed", "article", "ioc_feed"}
LLM_ALLOWED_FIELDS = {"schema_version", "id", "type", "kind", "value", "query", "capabilities", "rationale",
                      "reason", "confidence", "parent_entity", "source", "depth"}
LLM_CONFIDENCE = {"low", "medium", "high"}
STOP_LEAD_VALUES = {"unknown", "none", "n/a", "null", "malware", "actor", "campaign", "tool", "threat",
                    "attack", "operation", "report", "analysis", "intelligence", "news", "research", "advisory",
                    "incident", "malicious", "benign", "suspicious"}


def resolve_investigation_profile(name: str = "standard", overrides=None) -> dict:
    name = (name or "standard").lower()
    if name not in INVESTIGATION_PROFILES:
        raise ValueError(f"unknown investigation profile: {name} (choose quick/standard/deep)")
    settings = {**PROFILES[name], **INVESTIGATION_PROFILES[name]}
    settings.pop("description", None)
    ov_map = {}
    if overrides:
        if isinstance(overrides, dict):
            items = list(overrides.items())
        elif isinstance(overrides, (list, tuple)):
            items = []
            for item in overrides:
                if not isinstance(item, str) or "=" not in item:
                    raise ValueError(f"invalid override: {item!r} (expected key=value)")
                k, v = item.split("=", 1)
                items.append((k.strip(), v.strip()))
        else:
            raise ValueError("overrides must be a list of key=value or a dict")
        allowed = set(INVESTIGATION_PROFILES[name]) | PLANNER_OVERRIDE_KEYS | {
            "max_depth", "max_entities", "max_iterations", "max_tasks", "max_tasks_per_iteration",
            "max_leads", "max_leads_per_iteration", "max_observations", "max_relationships", "time_budget_seconds",
            "relevance_threshold", "max_followups_per_entity", "window_days", "max_llm_leads",
        }
        for k, v in items:
            if k not in allowed:
                raise ValueError(f"unknown override: {k}")
            if k in ("include_providers", "exclude_providers"):
                val = [x.strip() for x in str(v).split(",") if x.strip()]
                ov_map[k] = val
                settings[k] = val
            elif k in ("providers_per_capability", "max_depth", "max_entities", "max_iterations", "max_tasks",
                       "max_tasks_per_iteration", "max_leads", "max_leads_per_iteration",
                       "max_observations", "max_relationships", "concurrency", "max_pages", "page_limit", "max_retries",
                       "max_followups_per_entity", "max_llm_leads", "max_nodes", "cache_ttl"):
                try:
                    val = int(v)
                except (TypeError, ValueError):
                    raise ValueError(f"override {k} must be an integer")
                if k == "max_depth" and not 0 <= val <= 10:
                    raise ValueError("max_depth must be between 0 and 10")
                if k in ("max_entities", "max_iterations", "max_tasks", "max_tasks_per_iteration", "max_leads",
                         "max_leads_per_iteration", "max_observations", "max_relationships", "max_pages",
                         "page_limit", "max_followups_per_entity", "max_llm_leads") and val < 1:
                    raise ValueError(f"{k} must be >= 1")
                if k in ("concurrency", "providers_per_capability") and val < 1:
                    raise ValueError(f"{k} must be >= 1")
                if k in ("timeout",) and val < 1:
                    raise ValueError("timeout must be >= 1")
                if k in ("max_retries", "cache_ttl", "max_nodes") and val < 0:
                    raise ValueError(f"{k} must be >= 0")
                settings[k] = val
                ov_map[k] = val
            elif k in ("timeout", "time_budget_seconds", "relevance_threshold", "window_days"):
                try:
                    val = float(v)
                except (TypeError, ValueError):
                    raise ValueError(f"override {k} must be numeric")
                if k == "relevance_threshold" and not 0.0 <= val <= 1.0:
                    raise ValueError("relevance_threshold must be between 0 and 1")
                if k in ("time_budget_seconds", "window_days") and val < 0:
                    raise ValueError(f"{k} must be >= 0")
                if k == "timeout" and val < 1:
                    raise ValueError("timeout must be >= 1")
                settings[k] = val
                ov_map[k] = val
            elif k == "max_bytes":
                try:
                    val = int(v)
                except (TypeError, ValueError):
                    raise ValueError("max_bytes must be an integer")
                if val < 1024:
                    raise ValueError("max_bytes must be >= 1024")
                settings[k] = val
                ov_map[k] = val
            else:
                settings[k] = v
                ov_map[k] = v
    settings.setdefault("max_llm_leads", 40)
    settings.setdefault("max_relationships", max(100, int(settings.get("max_observations") or 1500) * 2))
    settings.setdefault("include_providers", [])
    settings.setdefault("exclude_providers", [])
    return {"name": name, "settings": settings, "overrides": ov_map,
            "description": INVESTIGATION_PROFILES[name]["description"]}


def planner_overrides_from_settings(settings: dict) -> list[str]:
    out = []
    for k in ("providers_per_capability", "max_pages", "page_limit", "timeout", "max_retries", "concurrency",
              "max_nodes", "cache_ttl", "max_bytes"):
        if k in settings and settings[k] is not None:
            out.append(f"{k}={settings[k]}")
    if settings.get("include_providers"):
        out.append("include_providers=" + ",".join(settings["include_providers"]))
    if settings.get("exclude_providers"):
        out.append("exclude_providers=" + ",".join(settings["exclude_providers"]))
    return out


def validate_llm_leads(raw, *, max_leads: int = 40) -> tuple[list[dict], list[dict]]:
    """Validate structured LLM-proposed contextual leads. Rejects unknown fields/types/capabilities."""
    if isinstance(raw, dict) and "leads" in raw:
        raw = raw["leads"]
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise ValueError("LLM leads input must be a JSON list or object with 'leads'")
    if len(raw) > max_leads:
        raise ValueError(f"too many LLM leads: {len(raw)} > max_llm_leads={max_leads}")
    accepted, errors = [], []
    for idx, item in enumerate(raw):
        try:
            if not isinstance(item, dict):
                raise ValueError("lead must be an object")
            unknown = set(item.keys()) - LLM_ALLOWED_FIELDS
            if unknown:
                raise ValueError("unknown fields: " + ",".join(sorted(unknown)))
            if item.get("schema_version") not in (None, LLM_LEAD_SCHEMA):
                raise ValueError("invalid schema_version")
            typ = str(item.get("type") or item.get("kind") or "").strip().lower()
            if typ not in WORKSPACE_ENTITY_TYPES and typ != "keyword":
                raise ValueError(f"unsupported type: {typ}")
            val = item.get("value")
            if not isinstance(val, str) or not val.strip():
                raise ValueError("value must be a non-empty string")
            if len(val) > 300:
                raise ValueError("value too long (max 300)")
            ent = normalize_workspace_entity(val, typ if typ != "keyword" else "keyword")
            if not ent.get("valid"):
                raise ValueError("invalid value: " + str(ent.get("reason")))
            if ent.get("type") == "domain" and ent.get("canonical", "").endswith((".internal", ".local", ".lan")):
                raise ValueError("internal domain not allowed as a lead")
            q = item.get("query", val)
            if not isinstance(q, str) or not q.strip() or len(q) > 300:
                raise ValueError("query must be a string <= 300 chars")
            caps = item.get("capabilities")
            if caps is None:
                caps = capabilities_for_type(ent["type"])
            if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
                raise ValueError("capabilities must be a list of strings")
            caps = list(dict.fromkeys(c.strip() for c in caps if c.strip()))
            if len(caps) > 12:
                raise ValueError("too many capabilities (max 12)")
            bad_caps = [c for c in caps if c not in CAPABILITY_DESCRIPTIONS]
            if bad_caps:
                raise ValueError("unknown capabilities: " + ",".join(bad_caps))
            rationale = item.get("rationale") if item.get("rationale") is not None else item.get("reason", "")
            if not isinstance(rationale, str) or len(rationale) > 800:
                raise ValueError("rationale must be a string <= 800 chars")
            conf = str(item.get("confidence") or "medium").strip().lower()
            if conf not in LLM_CONFIDENCE:
                raise ValueError("confidence must be low/medium/high")
            depth = item.get("depth", 1)
            if not isinstance(depth, int) or not 1 <= depth <= 10:
                raise ValueError("depth must be an integer 1..10")
            parent = item.get("parent_entity")
            if parent is not None and (not isinstance(parent, str) or len(parent) > 300):
                raise ValueError("parent_entity must be a string <= 300 chars")
            accepted.append({
                "schema_version": LLM_LEAD_SCHEMA, "kind": "llm_" + ("keyword" if typ == "keyword" else ent["type"]),
                "type": ent["type"], "value": ent["value"], "canonical": ent["canonical"],
                "query": q.strip(), "capabilities": caps, "depth": depth,
                "rationale": rationale.strip(), "confidence": conf,
                "parent_entity": parent, "llm_id": str(item.get("id") or f"lead_{idx}")[:80],
                "source": {"kind": "llm", "lead_index": idx, "parent_entity": parent},
                "source_kind": "llm", "status": "pending",
            })
        except Exception as exc:
            errors.append({"index": idx, "error": str(exc)})
    return accepted, errors


class InvestigationEngine:
    def __init__(self, settings: Settings, env: dict, redactor: Redactor | None = None,
                 health: HealthTracker | None = None, *, profile: str | None = "standard", overrides=None,
                 workspace_path: str | Path | None = None, use_cache: bool = True, cache=None,
                 clock=time.monotonic, plan_builder=None, acquire_fn=None, as_of=None):
        self.settings = settings
        self.env = env
        self.redactor = redactor or Redactor(env)
        self.health = health if health is not None else HealthTracker(settings, self.redactor)
        self.profile_arg = profile
        self.overrides = overrides
        self.profile_cfg = resolve_investigation_profile(profile or "standard", overrides)
        self.workspace_path = Path(workspace_path) if workspace_path else None
        self.use_cache = use_cache
        self.cache = cache if cache is not None else (TempCache(settings.cache_dir / "inv-cache", settings.cache_ttl)
                                                       if use_cache else None)
        self.clock = clock or time.monotonic
        self.plan_builder = plan_builder or build_plan
        self.acquire_fn = acquire_fn
        self.as_of = as_of
        self.workspace: Workspace | None = None
        self._run_start = 0.0
        self._settings = self.profile_cfg["settings"]
        self._planner_overrides = planner_overrides_from_settings(self._settings)

    # ---------------- helpers ----------------
    def _budget_snapshot(self) -> dict:
        s = self._settings
        keys = ("max_depth", "max_entities", "max_iterations", "max_tasks", "max_tasks_per_iteration",
                "max_leads", "max_leads_per_iteration", "max_observations", "max_relationships",
                "time_budget_seconds", "relevance_threshold", "concurrency", "max_pages", "page_limit",
                "timeout", "max_retries", "max_bytes", "max_followups_per_entity", "window_days")
        return {k: s.get(k) for k in keys if k in s}

    def _sync_workspace_profile(self, ws: Workspace) -> None:
        ws.data["profile"] = {"name": self.profile_cfg["name"], "settings": self._settings,
                              "overrides": self.profile_cfg.get("overrides") or {}}
        ws.data["budgets"] = self._budget_snapshot()

    def _remaining_time(self) -> float:
        budget = float(self._settings.get("time_budget_seconds") or 0.0)
        return max(0.0, budget - (self.clock() - self._run_start))

    def _default_path(self, ws: Workspace) -> Path:
        if self.workspace_path:
            return self.workspace_path
        return Path(self.settings.cache_dir) / "workspaces" / f"{ws.data.get('case_id') or ws.data.get('workspace_id')}.json"

    def _save(self, ws: Workspace, reason: str) -> str | None:
        try:
            p = ws.save(self._default_path(ws), reason=reason)
            return str(p)
        except Exception:
            return None

    def _policy_note(self, ws: Workspace, note: str) -> None:
        notes = ws.data.setdefault("policy_notes", [])
        if note not in notes:
            notes.append(note)

    def _provider_allowed_auto(self, pid: str, caps: list[str], query: str = "") -> bool:
        if pid in NON_AUTO_CONTENT_PROVIDERS:
            return False
        if pid == "knowledge":
            q = str(query or "").upper()
            if not (re.search(r"\b(?:T\d{4}(?:\.\d{3})?|TA\d{4}|G\d{4}|S\d{4}|C\d{4}|DS\d{4})\b", q)
                    and ("knowledge_lookup" in caps or "attack_knowledge" in caps)):
                return False
        return True

    def _sanitize_plan(self, ws: Workspace, plan: dict) -> dict:
        out = copy.deepcopy(plan)
        top_entities = copy.deepcopy(out.get("entities") or [])
        for step in out.get("steps", []):
            # Planner plans carry entities at top level; inject them into acquisition steps
            # that have no step-specific entities (existing planner-plan convention).
            if top_entities and not step.get("entities"):
                step["entities"] = copy.deepcopy(top_entities)
            opts = step.get("options") or {}
            qtext = str(opts.get("query") or opts.get("q") or " ".join(out.get("keywords") or []))
            caps = list(step.get("capabilities") or [])
            kept = []
            for pv in step.get("providers") or []:
                pid = pv.get("id") if isinstance(pv, dict) else str(pv)
                if pid and not self._provider_allowed_auto(pid, caps, qtext):
                    self._policy_note(ws, f"phase4_auto_policy: excluded provider '{pid}' requiring explicit input from automatic plan")
                    continue
                kept.append(pv)
            step["providers"] = kept
        return out

    def _query_key(self, *, kind: str, etype: str, canonical: str, query: str, capabilities: list[str]) -> str:
        seed = {"kind": kind, "type": etype, "canonical": canonical, "query": (query or "").strip().lower(),
                "capabilities": sorted(set(capabilities or []))}
        return "q_" + hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:24]

    def _lead_query_key(self, lead: dict) -> str:
        return self._query_key(kind=lead.get("kind", "keyword"), etype=lead.get("type", "keyword"),
                               canonical=lead.get("canonical", ""), query=lead.get("query", ""),
                               capabilities=lead.get("capabilities") or [])

    def _step_queries(self, step: dict) -> list[dict]:
        caps = list(step.get("capabilities") or [])
        opts = step.get("options") or {}
        out = []
        for ent in step.get("entities") or []:
            if isinstance(ent, dict) and ent.get("canonical"):
                out.append({"kind": ent.get("type", "unknown"), "type": ent.get("type", "unknown"),
                            "canonical": ent["canonical"], "query": ent["canonical"], "capabilities": caps})
        qlist = opts.get("queries") or ([opts.get("query")] if opts.get("query") else [])
        for q in qlist or []:
            if q:
                out.append({"kind": "keyword", "type": "keyword", "canonical": str(q).casefold(),
                            "query": str(q), "capabilities": caps})
        return out

    def _record_visited(self, ws: Workspace, lead_or_spec: dict, *, iteration: int, plan_id: str | None,
                        tasks_executed: int, lead_id: str | None = None) -> str:
        if "kind" in lead_or_spec:
            key = self._query_key(kind=lead_or_spec.get("kind", "keyword"),
                                  etype=lead_or_spec.get("type", "keyword"),
                                  canonical=lead_or_spec.get("canonical", ""),
                                  query=lead_or_spec.get("query", ""),
                                  capabilities=lead_or_spec.get("capabilities") or [])
        else:
            key = self._query_key(kind="keyword", etype="keyword", canonical=str(lead_or_spec).casefold(),
                                  query=str(lead_or_spec), capabilities=[])
        ws.data["visited_queries"][key] = {"query_key": key, "lead_id": lead_id, "iteration": iteration,
                                           "plan_id": plan_id, "tasks_executed": tasks_executed,
                                           "recorded_at": utc_now()}
        return key

    # ---------------- acquisition ----------------
    def _acquisition_budgets(self, ws: Workspace, iteration: int, task_budget: int) -> dict:
        s = self._settings
        return {
            "max_pages": int(s.get("max_pages") or self.settings.max_pages),
            "page_limit": int(s.get("page_limit") or self.settings.page_limit),
            "timeout": float(s.get("timeout") or self.settings.timeout),
            "max_retries": int(s.get("max_retries") if s.get("max_retries") is not None else self.settings.max_retries),
            "concurrency": int(s.get("concurrency") or self.settings.concurrency),
            "max_bytes": int(s.get("max_bytes") or self.settings.max_bytes),
            "max_entities": int(s.get("max_entities") or self.settings.max_nodes),
            "max_operations": max(1, int(task_budget)),
            "cache_ttl": int(self.settings.cache_ttl),
        }

    def _acquire(self, plan: dict, budgets: dict, concurrency: int) -> dict:
        if self.acquire_fn is not None:
            return self.acquire_fn(plan, budgets=budgets, concurrency=concurrency)
        run_settings = replace(self.settings, concurrency=concurrency, timeout=budgets["timeout"],
                               page_limit=budgets["page_limit"], max_pages=budgets["max_pages"],
                               max_bytes=budgets["max_bytes"], cache_ttl=budgets["cache_ttl"])
        engine = AcquisitionEngine(run_settings, self.env, self.redactor, self.health, budgets=budgets,
                                   use_cache=self.use_cache, cache=self.cache if self.use_cache else None)
        return engine.execute(plan, concurrency=concurrency)

    # ---------------- ingestion ----------------
    @staticmethod
    def _fair_pick(groups: dict, limit: int) -> list:
        """Round-robin select items across provider groups so a large first provider cannot starve others."""
        if limit <= 0:
            return []
        keys = list(groups.keys())
        selected = []
        idx = {k: 0 for k in keys}
        active = [k for k in keys if groups[k]]
        while active and len(selected) < limit:
            next_active = []
            for k in active:
                if len(selected) >= limit:
                    break
                items = groups[k]
                i = idx[k]
                if i < len(items):
                    selected.append(items[i])
                    idx[k] = i + 1
                    if idx[k] < len(items):
                        next_active.append(k)
            active = next_active
        return selected

    @staticmethod
    def _rel_key(provider: str | None, rel: dict) -> tuple:
        def _canon(obj):
            if isinstance(obj, dict):
                return str(obj.get("canonical") or obj.get("value") or "")
            return str(obj or "")
        return (provider or rel.get("provider"), rel.get("relation") or rel.get("predicate") or "related_to",
                _canon(rel.get("source")), _canon(rel.get("target")))

    def _ingest_result(self, ws: Workspace, result: dict, *, iteration: int, depth: int,
                       lead_map: dict[str, str] | None = None, source: str = "phase4_acquisition") -> dict:
        before_obs = len(ws.data["observations"])
        before_entities = len(ws.data["entities"])
        before_rels = len(ws.data["relationships"])
        max_obs = int(self._settings.get("max_observations") or 1500)
        max_rel = int(self._settings.get("max_relationships") or max_obs * 2)
        ingested_obs = 0
        # Fair per-provider selection preserves cross-provider coverage under observation/relationship budgets.
        obs_groups: dict[str, list] = {}
        rel_groups: dict[str, list] = {}
        total_obs_avail = 0
        total_rel_avail = 0
        for pr in result.get("provider_results") or []:
            if not isinstance(pr, dict):
                continue
            prov = str(pr.get("provider") or "unknown")
            ol = [o for o in (pr.get("observations") or []) if isinstance(o, dict)]
            rl = [r for r in (pr.get("relationships") or []) if isinstance(r, dict)]
            obs_groups.setdefault(prov, []).extend((pr, o) for o in ol)
            rel_groups.setdefault(prov, []).extend((pr, r) for r in rl)
            total_obs_avail += len(ol)
            total_rel_avail += len(rl)
        remaining_obs = max(0, max_obs - len(ws.data["observations"]))
        picked_obs = self._fair_pick(obs_groups, remaining_obs)
        selected_obs_ids = set()
        for pr, obs in picked_obs:
            lid = None
            if lead_map:
                ent = obs.get("entity") if isinstance(obs.get("entity"), dict) else {}
                lid = lead_map.get(ent.get("canonical") or "") or lead_map.get(str(obs.get("query_id") or ""))
            ws.add_observation(obs, iteration=iteration, depth=depth, lead_id=lid)
            ingested_obs += 1
            if obs.get("observation_id"):
                selected_obs_ids.add(obs.get("observation_id"))
        obs_truncated = len(picked_obs) < total_obs_avail
        if obs_truncated:
            ws.add_gap({"type": "observation_budget", "reason_category": "budget_limited",
                        "provider": None,
                        "reason": f"workspace observation budget max_observations={max_obs} reached; "
                                  f"{len(picked_obs)}/{total_obs_avail} observations retained (provider-fair selection)",
                        "impact": "remaining observations not ingested; investigation incomplete",
                        "observations_available": total_obs_avail, "observations_retained": len(picked_obs)},
                       source=source)
        remaining_rel = max(0, max_rel - len(ws.data["relationships"]))
        picked_rels = self._fair_pick(rel_groups, remaining_rel)
        selected_rel_keys = set()
        for pr, rel in picked_rels:
            prod = rel.get("provider") or pr.get("provider")
            ws.add_relationship(rel, iteration=iteration, depth=depth)
            selected_rel_keys.add(self._rel_key(prod, rel))
        rel_truncated = len(picked_rels) < total_rel_avail
        if rel_truncated:
            ws.add_gap({"type": "relationship_budget", "reason_category": "budget_limited",
                        "provider": None,
                        "reason": f"workspace relationship budget max_relationships={max_rel} reached; "
                                  f"{len(picked_rels)}/{total_rel_avail} relationships retained (provider-fair selection)",
                        "impact": "remaining relationships not ingested; investigation incomplete",
                        "relationships_available": total_rel_avail, "relationships_retained": len(picked_rels)},
                       source=source)
        # Acquisition history summary (bounded; no raw provider bodies).
        gaps = result.get("gaps") or []
        hist = {
            "run_id": "acq_" + hashlib.sha256(f"{ws.data.get('workspace_id')}|{iteration}|{result.get('plan_id')}|{utc_now()}".encode()).hexdigest()[:16],
            "iteration": iteration, "source": source, "plan_id": result.get("plan_id"),
            "started_at": result.get("started_at"), "completed_at": result.get("completed_at"),
            "elapsed_ms": result.get("elapsed_ms"), "tasks_planned": int(result.get("tasks_planned") or 0),
            "tasks_executed": int(result.get("tasks_executed") or 0), "cache_hits": int(result.get("cache_hits") or 0),
            "provider_summary": result.get("provider_summary") or {},
            "gaps": gaps[:200], "gap_count": len(gaps),
            "stats": {"observations_in": int((result.get("stats") or {}).get("observations") or 0),
                      "relationships_in": int((result.get("stats") or {}).get("relationships") or 0),
                      "observations_retained_after_budget": len(picked_obs),
                      "relationships_retained_after_budget": len(picked_rels)},
        }
        ws.data["acquisition_history"].append(hist)
        st = ws.data.setdefault("stats", {})
        st["acquisition_runs"] = int(st.get("acquisition_runs", 0)) + 1
        st["tasks_planned"] = int(st.get("tasks_planned", 0)) + int(result.get("tasks_planned") or 0)
        st["tasks_executed"] = int(st.get("tasks_executed", 0)) + int(result.get("tasks_executed") or 0)
        st["cache_hits"] = int(st.get("cache_hits", 0)) + int(result.get("cache_hits") or 0)
        for g in gaps:
            if isinstance(g, dict):
                ws.add_gap(g, source=source)
        if truncating_plan_gaps := (result.get("plan_gaps") or []):
            for g in truncating_plan_gaps:
                if isinstance(g, dict):
                    ws.add_gap(g, source=source)
        ws.refresh_correlation(window_days=float(self._settings.get("window_days") or 30.0))
        return {"observations_ingested": ingested_obs,
                "new_entities": len(ws.data["entities"]) - before_entities,
                "new_observations": len(ws.data["observations"]) - before_obs,
                "new_relationships": len(ws.data["relationships"]) - before_rels,
                "observation_budget_truncated": obs_truncated,
                "relationship_budget_truncated": rel_truncated,
                "selected_obs_ids": selected_obs_ids,
                "selected_rel_keys": selected_rel_keys,
                "tasks_planned": int(result.get("tasks_planned") or 0),
                "tasks_executed": int(result.get("tasks_executed") or 0),
                "gaps": gaps}

    # ---------------- scoring / lead creation ----------------
    def _score_candidate(self, ws: Workspace, cand: dict, obs: dict, *, depth: int, source_kind: str = "extracted",
                         confidence: str | None = None, llm_confidence: str | None = None) -> float:
        etype = cand.get("type")
        intents = set(ws.data.get("intents") or [])
        constraints = ws.data.get("constraints") or {}
        base = {
            "ipv4": 0.66, "ipv6": 0.64, "domain": 0.64, "url": 0.6, "md5": 0.66, "sha1": 0.66, "sha256": 0.68,
            "email": 0.55, "cve": 0.72, "asn": 0.52, "actor": 0.62, "campaign": 0.62, "malware_family": 0.64,
            "tool": 0.5, "ttp": 0.58, "article": 0.44, "incident": 0.5, "victimology": 0.34, "keyword": 0.4,
        }.get(etype, 0.42)
        if intents & {"ioc_investigation", "bulk_ioc_investigation", "dfir_enrichment"} and etype in TECHNICAL_ENTITY_TYPES:
            base += 0.16
        if intents & {"malware_analysis", "malware_research"} and etype in ("malware_family", "actor", "tool", "ttp") or \
                ("malware_analysis" in intents and etype in ("md5", "sha1", "sha256", "domain", "ipv4", "ipv6")):
            base += 0.12
        if intents & {"actor_research", "attribution_investigation", "campaign_research"} and etype in ("actor", "campaign", "malware_family", "tool"):
            base += 0.12
        if intents & {"vulnerability_investigation", "supply_chain_investigation"} and etype == "cve":
            base += 0.12
        if intents & {"ransomware_investigation", "geographic_investigation", "sector_investigation"} and etype in ("actor", "campaign", "malware_family", "ipv4", "domain", "url"):
            base += 0.06
        if intents & {"open_ended_investigation", "cti_osint_investigation", "emerging_threat_investigation"}:
            base += 0.03
        geo = [str(x).casefold() for x in constraints.get("geography") or []]
        sec = [str(x).casefold() for x in constraints.get("sector") or []]
        ctx = " ".join(str(cand.get(k) or "") for k in ("value", "canonical", "excerpt")).casefold()
        if (geo or sec) and any(t and t in ctx for t in geo + sec) and etype in ("keyword", "actor", "campaign", "incident", "victimology"):
            base += 0.12
        conf = (confidence or obs.get("confidence") or "").lower()
        base += {"high": 0.06, "medium": 0.02, "low": -0.05}.get(conf, 0.0)
        if source_kind == "llm":
            base += {"high": 0.1, "medium": 0.05, "low": -0.05}.get((llm_confidence or "medium").lower(), 0.0)
        otype = str(obs.get("observation_type") or "")
        verdict = str(obs.get("verdict") or "")
        if otype == "article_extraction" or verdict in ("unverified_extraction", "syndicated_reporting"):
            base -= 0.06
        # Corroboration from other providers in workspace
        ent = ws.find_entity(cand.get("canonical"), etype)
        if ent and len(set(ent.get("providers") or [])) >= 2:
            base += 0.08
        base -= min(0.12, 0.04 * max(0, depth - 1))
        return round(max(0.0, min(1.0, base)), 4)

    def _extract_and_add_leads(self, ws: Workspace, result: dict, *, iteration: int, next_depth: int,
                              parent_leads: list[dict] | None = None,
                              selected_obs_ids: set | None = None,
                              selected_rel_keys: set | None = None) -> dict:
        threshold = float(self._settings.get("relevance_threshold") or 0.35)
        max_leads = int(self._settings.get("max_leads") or 40)
        max_entities = int(self._settings.get("max_entities") or 25)
        max_depth = int(self._settings.get("max_depth") or 2)
        parent_map = {}
        for l in parent_leads or []:
            if l.get("entity_id"):
                parent_map[l["entity_id"]] = l
        added = {"created": 0, "duplicates": 0, "filtered": 0, "deferred": 0, "new_entity_leads": 0,
                 "overflow": 0, "filtered_overflow": 0}
        seen_keys = set()
        existing_lead_keys = {(l.get("kind"), l.get("canonical")) for l in ws.data["leads"].values()}
        overflow_count = 0
        overflow_examples = []
        max_filtered_leads = max(5, max_leads // 4)

        def actionable_count() -> int:
            return sum(1 for l in ws.data["leads"].values() if l.get("status") not in ("filtered_out", "duplicate"))

        def filtered_count() -> int:
            return sum(1 for l in ws.data["leads"].values() if l.get("status") in ("filtered_out", "duplicate"))

        def can_store(status: str, lead_exists: bool) -> bool:
            if lead_exists:
                return True
            if status in ("filtered_out", "duplicate"):
                return actionable_count() < max_leads and filtered_count() < max_filtered_leads
            return actionable_count() < max_leads

        def entity_budget_reached(etype: str, canonical: str) -> bool:
            lead_entity_ids = {l.get("entity_id") for l in ws.data["leads"].values()
                               if l.get("status") not in ("filtered_out", "duplicate")}
            ceid = entity_id_for(etype, canonical)
            return ceid not in lead_entity_ids and len(lead_entity_ids) >= max_entities

        def note_overflow(cand: dict, score: float):
            nonlocal overflow_count
            overflow_count += 1
            if len(overflow_examples) < 12:
                overflow_examples.append({"type": cand.get("type"), "value": cand.get("value"),
                                          "score": score})

        obs_list, rel_list = [], []
        for pr in result.get("provider_results") or []:
            prov = pr.get("provider")
            for o in pr.get("observations") or []:
                if not isinstance(o, dict):
                    continue
                if selected_obs_ids is not None and o.get("observation_id") not in selected_obs_ids:
                    continue
                obs_list.append(o)
            for r in pr.get("relationships") or []:
                if not isinstance(r, dict):
                    continue
                if selected_rel_keys is not None and self._rel_key(prov, r) not in selected_rel_keys:
                    continue
                rel_list.append(r)
        non_entity_aliases = {"alias", "aka", "alias_of", "has_alias"}
        for obs in obs_list:
            ent_ws = ws.find_entity((obs.get("entity") or {}).get("canonical") or "", (obs.get("entity") or {}).get("type"))
            c_depth = next_depth
            parent = None
            if ent_ws:
                eid = ent_ws["entity_id"]
                if eid in parent_map:
                    parent = parent_map[eid]
                    c_depth = int(parent.get("depth") or 0) + 1
            for cand in extract_entity_candidates_from_observation(obs):
                lkey = (cand["type"], cand["canonical"])
                if lkey in seen_keys:
                    continue
                seen_keys.add(lkey)
                etype, canonical = cand["type"], cand["canonical"]
                if etype in ("victimology", "keyword", "actor", "campaign", "malware_family", "tool", "ttp", "incident") \
                        and canonical in STOP_LEAD_VALUES:
                    continue
                caps = capabilities_for_type(etype)
                ent_existing = ws.find_entity(canonical, etype)
                already_caps = set((ws.data.get("queried_entity_capabilities") or {}).get(
                    ent_existing["entity_id"] if ent_existing else "", []))
                if ent_existing and etype not in ("keyword", "llm_context", "article", "incident"):
                    caps_rem = [c for c in caps if c not in already_caps]
                    if not caps_rem:
                        lead_exists = (etype, canonical) in existing_lead_keys
                        if not can_store("duplicate", lead_exists):
                            added["filtered_overflow"] += 1
                            continue
                        lead = {
                            "kind": etype, "type": etype, "value": cand["value"], "canonical": canonical,
                            "entity_type": etype, "query": cand["value"], "capabilities": caps, "depth": c_depth,
                            "score": self._score_candidate(ws, cand, obs, depth=c_depth),
                            "source": {"kind": "extracted", "provider": obs.get("provider"),
                                       "observation_id": obs.get("observation_id"),
                                       "observation_type": obs.get("observation_type"), "excerpt": cand.get("excerpt"),
                                       "parent_lead_id": (parent or {}).get("lead_id")},
                            "provenance": {"evidence_ids": obs.get("evidence_ids") or [],
                                           "observation_ids": [o for o in [obs.get("observation_id")] if o],
                                           "providers": [p for p in [obs.get("provider")] if p]},
                            "status": "duplicate", "status_reason": "capabilities_already_queried",
                        }
                        out = ws.add_lead(lead)
                        if out is not None:
                            added["duplicates"] += 1
                            existing_lead_keys.add((lead["kind"], lead["canonical"]))
                        continue
                    caps = caps_rem
                score = self._score_candidate(ws, cand, obs, depth=c_depth)
                lead_exists = (etype, canonical) in existing_lead_keys
                if score < threshold:
                    if not can_store("filtered_out", lead_exists):
                        added["filtered_overflow"] += 1
                        continue
                elif not can_store("pending", lead_exists):
                    note_overflow(cand, score)
                    continue
                is_new_entity = ent_existing is None and etype not in ("keyword", "llm_context")
                entity_budget_hit = etype not in ("keyword", "llm_context") and entity_budget_reached(etype, canonical)
                if is_new_entity:
                    ent_existing = ws.get_or_create_entity(cand["value"], etype, depth=c_depth,
                                                           provider=obs.get("provider"), source="lead_extraction",
                                                           observed_at=obs.get("retrieved_at"))
                if c_depth > max_depth:
                    status, reason = "deferred", "max_depth"
                elif score < threshold:
                    status, reason = "filtered_out", "below_relevance_threshold"
                elif entity_budget_hit:
                    status, reason = "deferred", "max_entities_budget"
                else:
                    status, reason = "pending", None
                lead = {
                    "kind": etype, "type": etype, "value": cand["value"], "canonical": canonical,
                    "entity_type": etype, "query": cand["value"], "capabilities": caps, "depth": c_depth,
                    "score": score, "relevance": score, "priority_score": score, "status": status,
                    "status_reason": reason,
                    "source": {"kind": "extracted", "provider": obs.get("provider"),
                               "observation_id": obs.get("observation_id"),
                               "observation_type": obs.get("observation_type"), "excerpt": cand.get("excerpt"),
                               "source_url": cand.get("source_url"), "parent_lead_id": (parent or {}).get("lead_id"),
                               "extraction_method": cand.get("extraction_method")},
                    "provenance": {"evidence_ids": obs.get("evidence_ids") or [],
                                   "observation_ids": [o for o in [obs.get("observation_id")] if o],
                                   "providers": [p for p in [obs.get("provider")] if p]},
                    "rationale": "deterministic extraction from acquisition evidence",
                }
                rec = ws.add_lead(lead)
                if rec:
                    added["created"] += 1
                    existing_lead_keys.add((lead["kind"], lead["canonical"]))
                    if status == "pending":
                        added["new_entity_leads"] += 1
                    elif status == "filtered_out":
                        added["filtered"] += 1
                    elif status == "deferred":
                        added["deferred"] += 1
        # Relationship-target leads (observed relationships without observation records)
        for rel in rel_list:
            if rel.get("relation") in non_entity_aliases:
                continue
            for side in ("target", "source"):
                raw = rel.get(side)
                if not isinstance(raw, dict):
                    continue
                etype = str(raw.get("type") or "").lower()
                val = raw.get("canonical") or raw.get("value")
                if not val:
                    continue
                cand_ent = normalize_workspace_entity(str(val), etype if etype in WORKSPACE_ENTITY_TYPES else None)
                if not cand_ent.get("valid") or cand_ent["type"] in ("article", "keyword", "victimology"):
                    continue
                lkey = (cand_ent["type"], cand_ent["canonical"])
                if lkey in seen_keys:
                    continue
                seen_keys.add(lkey)
                ent_existing = ws.find_entity(cand_ent["canonical"], cand_ent["type"])
                already_caps = set((ws.data.get("queried_entity_capabilities") or {}).get(
                    ent_existing["entity_id"] if ent_existing else "", []))
                caps = [c for c in capabilities_for_type(cand_ent["type"]) if c not in already_caps]
                if not caps:
                    continue
                cand = {"type": cand_ent["type"], "canonical": cand_ent["canonical"], "value": cand_ent["value"],
                        "excerpt": str(rel.get("provider_fields") or "")[:200]}
                c_depth = next_depth
                score = self._score_candidate(ws, cand, {"confidence": "medium", "observation_type": "relationship"},
                                              depth=c_depth)
                lead_exists = (cand_ent["type"], cand_ent["canonical"]) in existing_lead_keys
                if score < threshold:
                    if not can_store("filtered_out", lead_exists):
                        added["filtered_overflow"] += 1
                        continue
                elif not can_store("pending", lead_exists):
                    note_overflow(cand, score)
                    continue
                is_new_entity = ent_existing is None and cand_ent["type"] not in ("keyword", "llm_context")
                entity_budget_hit = cand_ent["type"] not in ("keyword", "llm_context") and \
                    entity_budget_reached(cand_ent["type"], cand_ent["canonical"])
                if is_new_entity:
                    ent_existing = ws.get_or_create_entity(cand_ent["value"], cand_ent["type"], depth=c_depth,
                                                           provider=rel.get("provider"), source="relationship",
                                                           observed_at=rel.get("retrieved_at"))
                if c_depth > max_depth:
                    status, reason = "deferred", "max_depth"
                elif score < threshold:
                    status, reason = "filtered_out", "below_relevance_threshold"
                elif entity_budget_hit:
                    status, reason = "deferred", "max_entities_budget"
                else:
                    status, reason = "pending", None
                lead = {
                    "kind": cand_ent["type"], "type": cand_ent["type"], "value": cand_ent["value"],
                    "canonical": cand_ent["canonical"], "entity_type": cand_ent["type"], "query": cand_ent["value"],
                    "capabilities": caps, "depth": c_depth, "score": score, "relevance": score,
                    "priority_score": score, "status": status, "status_reason": reason,
                    "source": {"kind": "relationship", "provider": rel.get("provider"),
                               "relation": rel.get("relation"), "evidence_refs": rel.get("evidence_refs") or []},
                    "provenance": {"evidence_ids": [], "observation_ids": [],
                                   "providers": [str(rel.get("provider"))] if rel.get("provider") else []},
                    "rationale": "observed relationship endpoint",
                }
                rec = ws.add_lead(lead)
                if rec:
                    added["created"] += 1
                    existing_lead_keys.add((lead["kind"], lead["canonical"]))
                    if status == "pending":
                        added["new_entity_leads"] += 1
                    elif status == "filtered_out":
                        added["filtered"] += 1
                    elif status == "deferred":
                        added["deferred"] += 1
        if overflow_count:
            ov = ws.data.setdefault("lead_overflow", {"count": 0, "examples": []})
            ov["count"] = int(ov.get("count") or 0) + overflow_count
            examples = list(ov.get("examples") or [])
            seen_ex = {(e.get("type"), e.get("value")) for e in examples}
            for ex in sorted(overflow_examples, key=lambda x: -float(x.get("score") or 0)):
                if (ex.get("type"), ex.get("value")) not in seen_ex:
                    examples.append(ex)
                    seen_ex.add((ex.get("type"), ex.get("value")))
            examples.sort(key=lambda x: -float(x.get("score") or 0))
            ov["examples"] = examples[:12]
            ws.data["stats"]["lead_overflow_candidates"] = ov["count"]
            reason = f"lead budget max_leads={max_leads} reached; {ov['count']} additional candidate leads were not individually tracked"
            impact = "unresolved candidate leads omitted from lead list; investigation deferred (not completed)"
            gap = next((g for g in ws.data["gaps"] if g.get("type") == "lead_budget_overflow"), None)
            if gap:
                gap["reason"] = reason
                gap["occurrences"] = int(gap.get("occurrences") or 1) + overflow_count
                gap["samples"] = ov["examples"]
            else:
                ws.add_gap({"type": "lead_budget_overflow", "reason_category": "budget_limited", "provider": None,
                            "reason": reason, "impact": impact, "samples": ov["examples"],
                            "lead_overflow_candidates": ov["count"]}, source="phase4_lead_budget")
            added["overflow"] = overflow_count
        return added

    # ---------------- planning follow-ups ----------------
    def _plan_followups(self, ws: Workspace, batch: list[dict], iteration: int, task_budget: int) -> tuple[dict, list[dict]]:
        steps = []
        blocked = []
        for idx, lead in enumerate(batch, start=1):
            caps = [c for c in (lead.get("capabilities") or []) if c in CAPABILITY_DESCRIPTIONS]
            if not caps:
                caps = [c for c in capabilities_for_type(lead.get("type", "keyword")) if c in CAPABILITY_DESCRIPTIONS]
            qtext = lead.get("query") or lead.get("value") or lead.get("canonical")
            # For technical entities the query is used for provider filtering only; acquisition uses entity.
            is_technical = lead.get("type") in TECHNICAL_ENTITY_TYPES and lead.get("kind") not in ("keyword", "llm_keyword")
            routed = route_providers_for_capabilities(caps, env=self.env, health=self.health,
                                                      profile=self.profile_cfg["name"],
                                                      overrides=self._planner_overrides)
            selected = [x for x in routed["selected"] if self._provider_allowed_auto(
                x["id"], caps, qtext if not is_technical else (qtext + " " + str(lead.get("value") or "")))]
            if not selected:
                blocked.append({"lead_id": lead.get("lead_id"), "reason_category": "no_available_provider",
                                "provider": None, "type": "capability_gap",
                                "reason": f"no safe available provider for lead capability(s) {','.join(caps)}",
                                "impact": "lead remained unresolved/blocked", "lead": lead.get("value")})
                continue
            step = {
                "step_id": f"L{iteration}_{idx}", "intent": "phase4_followup",
                "title": f"Follow-up for {lead.get('kind')}: {lead.get('value')}",
                "capabilities": caps, "providers": [{"id": x["id"]} for x in selected],
                "operations": None, "options": {"constraints": copy.deepcopy(ws.data.get("constraints") or {})},
                "skills": [],
            }
            if is_technical:
                ent = {"schema_version": SCHEMA_VERSION, "type": lead["type"], "value": lead.get("value"),
                       "canonical": lead.get("canonical"), "valid": True, "reason": ""}
                step["entities"] = [ent]
            else:
                step["entities"] = []
                step["options"]["query"] = str(qtext)[:300]
            steps.append(step)
        structured = {"schema_version": "hermes-ti.structured-plan/1.0",
                      "plan_id": f"phase4_iter_{iteration}",
                      "profile": {"name": self.profile_cfg["name"]},
                      "entities": [], "steps": steps, "gaps": []}
        normalized, extra_gaps = prepare_plan(structured, env=self.env, settings=self.settings, health=self.health,
                                              profile=self.profile_cfg["name"], overrides=self._planner_overrides)
        normalized["constraints"] = copy.deepcopy(ws.data.get("constraints") or {})
        normalized["request"] = f"Phase 4 follow-up iteration {iteration}"
        normalized["intent"] = {"types": ["phase4_followup"], "primary": "phase4_followup"}
        normalized["keywords"] = []
        return normalized, blocked

    # ---------------- main loop ----------------
    def add_llm_leads(self, ws: Workspace, raw) -> dict:
        max_llm = int(self._settings.get("max_llm_leads") or 40)
        accepted, errors = validate_llm_leads(raw, max_leads=max_llm)
        intake = {"received_at": utc_now(), "accepted": 0, "rejected": len(errors), "errors": errors}
        ws.data["llm_lead_intake"].append(intake)
        if errors:
            for e in errors:
                ws.add_gap({"type": "llm_lead_rejected", "reason_category": "invalid_input",
                            "reason": f"LLM lead {e.get('index')}: {e.get('error')}",
                            "impact": "proposed lead rejected; not executed", "provider": None}, source="llm_lead_validation")
        for item in accepted:
            cand = dict(item)
            etype = item["type"]
            parent_entity = None
            parent_depth = 1
            if item.get("parent_entity"):
                pe = ws.find_entity(item["parent_entity"])
                if pe:
                    parent_entity = pe
                    parent_depth = min(pe.get("depths") or [0]) + 1
            score = self._score_candidate(ws, cand, {"confidence": "medium", "observation_type": "llm_context"},
                                          depth=parent_depth, source_kind="llm", llm_confidence=item.get("confidence"))
            threshold = float(self._settings.get("relevance_threshold") or 0.35)
            status, reason = "pending", None
            if parent_depth > int(self._settings.get("max_depth") or 2):
                status, reason = "deferred", "max_depth"
            elif score < threshold:
                status, reason = "filtered_out", "below_relevance_threshold"
            elif len(ws.data["leads"]) >= int(self._settings.get("max_leads") or 40):
                status, reason = "deferred", "max_leads_budget"
            lead = {
                "kind": item["kind"], "type": etype, "value": item["value"], "canonical": item["canonical"],
                "entity_type": etype, "query": item["query"], "capabilities": item["capabilities"],
                "depth": parent_depth, "score": score, "relevance": score, "priority_score": score,
                "status": status, "status_reason": reason,
                "source": {"kind": "llm", "llm_id": item["llm_id"], "lead_index": item["source"].get("lead_index"),
                           "parent_entity_id": parent_entity["entity_id"] if parent_entity else None,
                           "llm_confidence": item["confidence"]},
                "provenance": {"evidence_ids": [], "observation_ids": [], "providers": []},
                "rationale": item.get("rationale") or "LLM-proposed contextual lead (validated structured input)",
                "source_kind": "llm", "llm_id": item["llm_id"],
            }
            rec = ws.add_lead(lead)
            if rec:
                intake["accepted"] += 1
        return intake

    def run(self, request: str | None = None, *, workspace_path: str | Path | None = None, resume: bool = False,
            plan: dict | None = None, llm_leads=None, as_of: str | None = None, profile: str | None = None,
            overrides=None) -> dict:
        if workspace_path:
            self.workspace_path = Path(workspace_path)
        if profile or overrides is not None:
            self.profile_cfg = resolve_investigation_profile(profile or self.profile_cfg["name"],
                                                             overrides if overrides is not None else self.overrides)
            self._settings = self.profile_cfg["settings"]
            self._planner_overrides = planner_overrides_from_settings(self._settings)
        self._run_start = self.clock()
        if as_of:
            self.as_of = as_of
        path = self.workspace_path
        ws = None
        if resume or (path and Path(path).exists() and not request and not plan):
            if not path or not Path(path).exists():
                raise ValueError("resume requires an existing --workspace")
            ws = Workspace.load(path)
            was_completed = ws.data.get("status") == "completed"
            stored_profile = ws.data.get("profile") or {}
            if profile is None and stored_profile.get("name"):
                sp_name = stored_profile["name"]
                self.profile_cfg = resolve_investigation_profile(sp_name, overrides if overrides is not None else None)
                if overrides is None:
                    # Preserve stored profile settings on default resume unless explicit profile/overrides supplied.
                    self.profile_cfg["settings"] = {**self.profile_cfg["settings"],
                                                    **(stored_profile.get("settings") or {})}
                    self.profile_cfg["overrides"] = stored_profile.get("overrides") or {}
                    self.profile_cfg["description"] = "restored workspace profile"
                self._settings = self.profile_cfg["settings"]
                self._planner_overrides = planner_overrides_from_settings(self._settings)
            if was_completed and llm_leads is None:
                self.workspace = ws
                return self._result(ws, elapsed_ms=0, already_completed=True)
            self._sync_workspace_profile(ws)
            ws.data["status"] = "running"
            ws.data["stop_reason"] = None
            # Reset transient / resumable deferred leads; preserve completed and filtered leads.
            reset_reasons = {"interrupted", "acquisition_error", "time_budget", "task_budget", "iteration_budget",
                             "lead_batch_cap", "entity_budget", "max_leads_budget", "max_entities_budget",
                             "max_depth", "adaptive_depth_limit", "followup_budget", "observation_budget"}
            for lead in ws.data["leads"].values():
                if lead.get("status") in ("in_progress", "queued"):
                    lead["status"] = "pending"
                    lead["status_reason"] = "resumed_after_interruption"
                elif lead.get("status") == "deferred" and lead.get("status_reason") in reset_reasons:
                    if lead.get("status_reason") == "max_depth":
                        if int(lead.get("depth") or 0) <= int(self._settings.get("max_depth") or 2):
                            lead["status"] = "pending"
                            lead["status_reason"] = None
                    else:
                        lead["status"] = "pending"
                        lead["status_reason"] = None
            if ws.data.get("status") == "completed":
                # idempotent return: no API calls
                pass
        else:
            if plan is None:
                if not request:
                    raise ValueError("required: request or plan")
                plan = self.plan_builder(request, profile=self.profile_cfg["name"],
                                         overrides=self._planner_overrides, env=self.env, settings=self.settings,
                                         health=self.health, as_of=self.as_of)
            else:
                plan, _pg = prepare_plan(plan, env=self.env, settings=self.settings, health=self.health,
                                         profile=self.profile_cfg["name"], overrides=self._planner_overrides)
            if not request:
                request = str(plan.get("request") or plan.get("plan_id") or "investigation")
            ws = Workspace.create(request, plan, profile=self.profile_cfg["name"],
                                  profile_settings=self._settings, budgets={
                                      "max_depth": self._settings["max_depth"], "max_entities": self._settings["max_entities"],
                                      "max_iterations": self._settings["max_iterations"], "max_tasks": self._settings["max_tasks"],
                                      "max_leads": self._settings["max_leads"], "max_observations": self._settings["max_observations"],
                                      "max_relationships": self._settings["max_relationships"],
                                      "time_budget_seconds": self._settings["time_budget_seconds"],
                                      "relevance_threshold": self._settings["relevance_threshold"],
                                  })
            self._sync_workspace_profile(ws)
            ws.data["initial_plan"] = copy.deepcopy(plan)
            if not ws.data.get("initial_plan_executed"):
                pass
        self.workspace = ws
        if llm_leads is not None:
            self.add_llm_leads(ws, llm_leads)
        # Execute initial plan once.
        if not ws.data.get("initial_plan_executed"):
            if self._remaining_time() <= 0:
                ws.data["stop_reason"] = "time_budget"
                for l in ws.data["leads"].values():
                    if l.get("status") == "pending":
                        l["status"] = "deferred"
                        l["status_reason"] = "time_budget"
                self._finalize(ws, stop_reason="time_budget")
                self._save(ws, "time_budget_before_initial")
                return self._result(ws)
            raw_plan = ws.data.get("initial_plan") or {}
            init_plan = self._sanitize_plan(ws, raw_plan)
            # Record initial step queries as visited only after successful execution/ingest.
            task_budget = max(1, min(int(self._settings.get("max_tasks") or 1),
                                     int(self._settings.get("max_tasks_per_iteration") or 1)))
            budgets = self._acquisition_budgets(ws, 0, task_budget)
            for step in init_plan.get("steps", []):
                for spec in self._step_queries(step):
                    qk = self._query_key_for_spec(spec)
                    if qk not in ws.data["visited_queries"]:
                        ws.data["visited_queries"][qk] = {"query_key": qk, "lead_id": None, "iteration": 0,
                                                           "plan_id": init_plan.get("plan_id"), "tasks_executed": 0,
                                                           "recorded_at": utc_now(), "status": "queued_initial"}
            try:
                result = self._acquire(init_plan, budgets, budgets["concurrency"])
            except KeyboardInterrupt:
                for spec in self._step_queries_all(init_plan):
                    ws.data["visited_queries"].pop(spec, None)
                ws.data["stop_reason"] = "interrupted"
                self._finalize(ws, stop_reason="interrupted")
                self._save(ws, "interrupted_initial")
                return self._result(ws)
            except Exception as exc:
                for spec in self._step_queries_all(init_plan):
                    ws.data["visited_queries"].pop(spec, None)
                msg = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                ws.add_gap({"type": "phase4_engine_error", "reason_category": "adapter_error", "reason": msg,
                            "impact": "initial acquisition failed; investigation resumable", "provider": None},
                           source="phase4")
                ws.data["stop_reason"] = "acquisition_error"
                self._finalize(ws, stop_reason="acquisition_error")
                self._save(ws, "initial_error")
                return self._result(ws)
            ingest = self._ingest_result(ws, result, iteration=0, depth=0, source="initial_plan")
            for g in init_plan.get("gaps") or []:
                if isinstance(g, dict):
                    ws.add_gap(g, source="planner")
            ws.data["initial_plan_executed"] = True
            ws.data["iteration"] = 0
            # Mark initial visited queries executed and record entity capabilities attempted.
            if int(result.get("tasks_executed") or 0) == 0:
                for k, v in list(ws.data["visited_queries"].items()):
                    if v.get("status") == "queued_initial":
                        ws.data["visited_queries"].pop(k, None)
            if int(result.get("tasks_executed") or 0) > 0:
                for step in init_plan.get("steps", []):
                    caps = list(step.get("capabilities") or [])
                    opts = step.get("options") or {}
                    qs = opts.get("queries") or ([opts.get("query")] if opts.get("query") else [])
                    for spec in self._step_queries(step):
                        qk = self._query_key_for_spec(spec)
                        if qk in ws.data["visited_queries"]:
                            ws.data["visited_queries"][qk]["tasks_executed"] = int(result.get("tasks_executed") or 0)
                            ws.data["visited_queries"][qk]["status"] = "executed"
                    for ent in step.get("entities") or []:
                        if isinstance(ent, dict) and ent.get("canonical"):
                            wsent = ws.find_entity(ent["canonical"], ent.get("type"))
                            if wsent:
                                cur = set((ws.data["queried_entity_capabilities"] or {}).get(wsent["entity_id"], []))
                                cur.update(caps)
                                ws.data.setdefault("queried_entity_capabilities", {})[wsent["entity_id"]] = sorted(cur)
            self._extract_and_add_leads(ws, result, iteration=0, next_depth=1, parent_leads=[],
                                        selected_obs_ids=ingest.get("selected_obs_ids"),
                                        selected_rel_keys=ingest.get("selected_rel_keys"))
            self._update_adaptive(ws, 0, result, ingest, [])
            ws.data.setdefault("iterations", []).append({"iteration": 0, "phase": "initial_plan",
                                                          "tasks_planned": ingest["tasks_planned"],
                                                          "tasks_executed": ingest["tasks_executed"],
                                                          "observations_ingested": ingest["observations_ingested"],
                                                          "new_entities": ingest["new_entities"], "gaps": len(ingest["gaps"]),
                                                          "completed_at": utc_now()})
            self._save(ws, "after_initial")

        # Recursive loop.
        stop_reason = None
        max_iterations = int(self._settings.get("max_iterations") or 1)
        max_depth = int(self._settings.get("max_depth") or 0)
        while True:
            iteration = int(ws.data.get("iteration") or 0)
            if self._remaining_time() <= 0:
                stop_reason = "time_budget"
                break
            if iteration >= max_iterations:
                if any(l.get("status") == "pending" for l in ws.data["leads"].values()):
                    stop_reason = "iteration_budget"
                break
            eff_depth = int((ws.data.get("adaptive_state") or {}).get("effective_max_depth") or max_depth)
            pending = [l for l in ws.list_leads() if l.get("status") == "pending"]
            if not pending:
                break
            # Mark depth-relevant pending leads beyond effective depth deferred; leave filtered/completed untouched.
            eligible = []
            for l in pending:
                if int(l.get("depth") or 0) > min(max_depth, eff_depth):
                    l["status"] = "deferred"
                    l["status_reason"] = "adaptive_depth_limit" if int(l.get("depth") or 0) <= max_depth else "max_depth"
                    continue
                # Duplicate query prevention (visited state).
                qk = self._lead_query_key(l)
                if qk in ws.data["visited_queries"]:
                    l["status"] = "duplicate"
                    l["status_reason"] = "duplicate_query"
                    continue
                # Already queried all capabilities for this entity?
                if l.get("entity_id") and l.get("type") in WORKSPACE_ENTITY_TYPES and l.get("kind") not in ("keyword", "llm_keyword"):
                    done = set((ws.data.get("queried_entity_capabilities") or {}).get(l["entity_id"], []))
                    rem = [c for c in (l.get("capabilities") or []) if c not in done]
                    if not rem:
                        l["status"] = "duplicate"
                        l["status_reason"] = "duplicate_query"
                        continue
                    if len(rem) != len(l.get("capabilities") or []):
                        l["capabilities"] = rem
                # Per-entity follow-up round budget
                if l.get("entity_id"):
                    counts = ws.data.setdefault("entity_expansion_counts", {})
                    if int(counts.get(l["entity_id"], 0)) >= int(self._settings.get("max_followups_per_entity") or 2):
                        l["status"] = "deferred"
                        l["status_reason"] = "followup_budget"
                        continue
                eligible.append(l)
            if not eligible:
                # If only deferred/blocked/no pending remain, loop ends.
                pending_now = [l for l in ws.list_leads() if l.get("status") == "pending"]
                if not pending_now:
                    break
                continue
            adaptive = ws.data.get("adaptive_state") or {}
            batch_limit = int(adaptive.get("batch_size") or self._settings.get("max_leads_per_iteration") or 8)
            batch_limit = max(1, min(batch_limit, int(self._settings.get("max_leads_per_iteration") or 8),
                                     int(self._settings.get("max_leads") or 40)))
            eligible.sort(key=lambda x: (-float(x.get("score") or 0), int(x.get("depth") or 0), x.get("lead_id", "")))
            batch = eligible[:batch_limit]
            remaining_tasks = int(self._settings.get("max_tasks") or 1) - int((ws.data.get("stats") or {}).get("tasks_executed", 0))
            if remaining_tasks <= 0:
                stop_reason = "task_budget"
                break
            iteration += 1
            ws.data["iteration"] = iteration
            task_budget = max(1, min(int(self._settings.get("max_tasks_per_iteration") or 8), remaining_tasks))
            plan, blocked_specs = self._plan_followups(ws, batch, iteration, task_budget)
            for g in plan.get("gaps") or []:
                if isinstance(g, dict):
                    ws.add_gap(g, source="planner")
            blocked_by_lead = {b.get("lead_id"): b for b in blocked_specs}
            for l in batch:
                if l.get("lead_id") in blocked_by_lead:
                    l["status"] = "blocked"
                    l["status_reason"] = "no_available_provider"
                    ws.add_gap({**{k: v for k, v in blocked_by_lead[l["lead_id"]].items() if k != "lead"},
                                "source": "phase4_lead_planning"}, source="phase4_lead_planning")
                    continue
                l["status"] = "in_progress"
                l["attempts"] = int(l.get("attempts") or 0) + 1
            active_batch = [l for l in batch if l.get("status") == "in_progress"]
            if not active_batch or not plan.get("steps"):
                for l in active_batch:
                    l["status"] = "deferred"
                    l["status_reason"] = "no_tasks_scheduled"
                self._save(ws, f"iter_{iteration}_no_tasks")
                continue
            budgets = self._acquisition_budgets(ws, iteration, task_budget)
            lead_map = {l.get("canonical"): l.get("lead_id") for l in active_batch if l.get("canonical")}
            try:
                result = self._acquire(plan, budgets, budgets["concurrency"])
            except KeyboardInterrupt:
                for l in active_batch:
                    l["status"] = "pending"
                    l["status_reason"] = "interrupted"
                ws.data["stop_reason"] = "interrupted"
                self._finalize(ws, stop_reason="interrupted")
                self._save(ws, f"iter_{iteration}_interrupted")
                return self._result(ws)
            except Exception as exc:
                msg = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                ws.add_gap({"type": "phase4_engine_error", "reason_category": "adapter_error", "reason": msg,
                            "impact": "follow-up acquisition raised; investigation resumable", "provider": None},
                           source="phase4")
                for l in active_batch:
                    l["status"] = "deferred"
                    l["status_reason"] = "acquisition_error"
                ws.data["stop_reason"] = "acquisition_error"
                self._finalize(ws, stop_reason="acquisition_error")
                self._save(ws, f"iter_{iteration}_error")
                return self._result(ws)
            ingest = self._ingest_result(ws, result, iteration=iteration, depth=iteration, lead_map=lead_map,
                                         source=f"phase4_iteration_{iteration}")
            budget_limited = any((g.get("reason_category") == "budget_limited") for g in (result.get("gaps") or [])) \
                or ingest.get("observation_budget_truncated") or ingest.get("relationship_budget_truncated")
            limit_reason = ("observation_budget" if ingest.get("observation_budget_truncated") else
                            "relationship_budget" if ingest.get("relationship_budget_truncated") else "task_budget")
            tasks_exec = int(result.get("tasks_executed") or 0)
            tasks_planned = int(result.get("tasks_planned") or 0)
            for l in active_batch:
                qk = self._record_visited(ws, l, iteration=iteration, plan_id=result.get("plan_id"),
                                          tasks_executed=tasks_exec, lead_id=l.get("lead_id"))
                if budget_limited:
                    l["status"] = "deferred"
                    l["status_reason"] = limit_reason
                    ws.data["visited_queries"].pop(qk, None)
                elif tasks_exec == 0:
                    l["status"] = "blocked"
                    l["status_reason"] = "no_tasks_executed" if tasks_planned else "no_tasks_planned"
                else:
                    l["status"] = "completed"
                    l["status_reason"] = "acquired" if ingest["observations_ingested"] else "no_results"
                    if l.get("entity_id") and l.get("type") in WORKSPACE_ENTITY_TYPES:
                        cur = set((ws.data.get("queried_entity_capabilities") or {}).get(l["entity_id"], []))
                        cur.update(l.get("capabilities") or [])
                        ws.data.setdefault("queried_entity_capabilities", {})[l["entity_id"]] = sorted(cur)
                        counts = ws.data.setdefault("entity_expansion_counts", {})
                        counts[l["entity_id"]] = int(counts.get(l["entity_id"], 0)) + 1
                l["updated_at"] = utc_now()
            self._extract_and_add_leads(ws, result, iteration=iteration, next_depth=iteration + 1,
                                        parent_leads=active_batch,
                                        selected_obs_ids=ingest.get("selected_obs_ids"),
                                        selected_rel_keys=ingest.get("selected_rel_keys"))
            self._update_adaptive(ws, iteration, result, ingest, active_batch)
            ws.data.setdefault("iterations", []).append({
                "iteration": iteration, "phase": "followup", "leads": [l.get("lead_id") for l in active_batch],
                "tasks_planned": tasks_planned, "tasks_executed": tasks_exec,
                "observations_ingested": ingest["observations_ingested"], "new_entities": ingest["new_entities"],
                "gaps": len(ingest["gaps"]), "budget_limited": bool(budget_limited),
                "completed_at": utc_now(),
            })
            if budget_limited:
                self._save(ws, f"iter_{iteration}_budget_limited")
                stop_reason = limit_reason
                break
            self._save(ws, f"after_iteration_{iteration}")
        # If stop_reason not set but pending/deferred leads remain -> deferred/budget; else finalize computes.
        self._finalize(ws, stop_reason=stop_reason)
        self._save(ws, "final" if ws.data["status"] == "completed" else f"final_{ws.data['status']}")
        return self._result(ws)

    def _query_key_for_spec(self, spec: dict) -> str:
        return self._query_key(kind=spec.get("kind", "keyword"), etype=spec.get("type", "keyword"),
                               canonical=spec.get("canonical", ""), query=spec.get("query", ""),
                               capabilities=spec.get("capabilities") or [])

    def _step_queries_all(self, plan: dict) -> list[str]:
        keys = []
        for step in plan.get("steps", []):
            for spec in self._step_queries(step):
                keys.append(self._query_key_for_spec(spec))
        return keys

    def _update_adaptive(self, ws: Workspace, iteration: int, result: dict, ingest: dict, batch: list[dict]) -> None:
        planned = int(result.get("tasks_planned") or 0)
        executed = int(result.get("tasks_executed") or 0)
        completeness = round(executed / planned, 3) if planned else (1.0 if executed == 0 else 0.0)
        new_obs = int(ingest.get("new_observations") or 0)
        new_ent = int(ingest.get("new_entities") or 0)
        novelty = round(new_ent / max(1, new_obs), 3)
        gaps = len(ingest.get("gaps") or [])
        avg_score = round(sum(float(l.get("score") or 0) for l in batch) / len(batch), 3) if batch else 0.0
        base = int(self._settings.get("max_leads_per_iteration") or 8)
        max_depth = int(self._settings.get("max_depth") or 2)
        max_batch = max(1, min(int(self._settings.get("max_leads") or 40), base * 2))
        prev = ws.data.get("adaptive_state") or {}
        eff_depth = int(prev.get("effective_max_depth") or max_depth)
        batch_size = int(prev.get("batch_size") or base)
        reason = "steady"
        if planned and executed == 0:
            batch_size = 1
            eff_depth = min(eff_depth, iteration)
            reason = "previous_iteration_blocked; reduced breadth/depth"
        elif gaps or completeness < 1.0 or novelty < 0.15:
            batch_size = max(1, batch_size - 1)
            eff_depth = min(eff_depth, iteration) if (completeness < 0.5 and novelty < 0.15) else eff_depth
            reason = "incomplete/gaps or low novelty; reduced breadth"
        elif avg_score >= 0.6 and novelty >= 0.4:
            batch_size = min(max_batch, batch_size + 1)
            eff_depth = max_depth
            reason = "high relevance/novelty; increased breadth"
        else:
            batch_size = min(base, max(1, batch_size))
            eff_depth = max_depth
            reason = "steady relevance/completeness"
        ws.data["adaptive_state"] = {
            "iteration": iteration, "batch_size": int(batch_size), "effective_max_depth": int(max(0, eff_depth)),
            "max_depth": max_depth, "novelty_ratio": novelty, "completeness": completeness,
            "gaps": gaps, "avg_lead_score": avg_score, "reason": reason,
        }

    def _finalize(self, ws: Workspace, *, stop_reason: str | None = None) -> None:
        d = ws.data
        # Convert leftover pending/queued/in_progress leads to explicit deferred records.
        unresolved_pending = 0
        for l in d["leads"].values():
            if l.get("status") in ("pending", "queued", "in_progress"):
                l["status"] = "deferred"
                l["status_reason"] = ("interrupted" if stop_reason == "interrupted" else
                                      stop_reason or "traversal_stopped")
                unresolved_pending += 1
        unresolved = ws.unresolved_leads()
        deferred = [l for l in unresolved if l.get("status") == "deferred"]
        blocked = [l for l in unresolved if l.get("status") == "blocked"]
        open_gaps = [g for g in d["gaps"] if g.get("status", "open") == "open"]
        obs_count = len(d["observations"])
        if stop_reason in ("interrupted", "acquisition_error", "time_budget", "task_budget", "iteration_budget",
                           "entity_budget", "lead_budget", "observation_budget", "relationship_budget",
                           "max_iterations"):
            status = "deferred"
            if stop_reason is None:
                stop_reason = "traversal_stopped"
        elif deferred or any(l.get("status") == "pending" for l in d["leads"].values()):
            status = "deferred"
            stop_reason = stop_reason or "pending_relevant_leads"
        elif blocked:
            if obs_count == 0 and int((d.get("stats") or {}).get("tasks_executed", 0)) == 0:
                status = "blocked"
                stop_reason = stop_reason or "blocked_providers_or_capabilities"
            else:
                status = "partial"
                stop_reason = stop_reason or "some_leads_blocked"
        elif open_gaps:
            if obs_count == 0 and int((d.get("stats") or {}).get("tasks_executed", 0)) == 0:
                status = "blocked"
                stop_reason = stop_reason or "acquisition_blocked_or_no_results"
            else:
                status = "partial"
                stop_reason = stop_reason or "acquisition_gaps"
        else:
            status = "completed"
            stop_reason = stop_reason or "no_remaining_eligible_leads"
        ov = int((d.get("lead_overflow") or {}).get("count") or 0)
        if ov > 0 and status != "deferred":
            status = "deferred"
            if stop_reason not in ("time_budget", "task_budget", "iteration_budget", "observation_budget",
                                   "relationship_budget", "interrupted", "acquisition_error"):
                stop_reason = "lead_budget"
        d["status"] = status
        d["stop_reason"] = stop_reason
        d["completion"] = {
            "status": status, "stop_reason": stop_reason, "complete": status == "completed",
            "budget_exhausted": stop_reason in ("time_budget", "task_budget", "iteration_budget", "entity_budget",
                                                "lead_budget", "observation_budget", "relationship_budget",
                                                "max_iterations"),
            "interrupted": stop_reason == "interrupted",
            "unresolved_relevant_leads": len(unresolved) + ov,
            "deferred_leads": len(deferred), "blocked_leads": len(blocked),
            "lead_budget_overflow_candidates": ov,
            "open_gaps": len(open_gaps), "contradictions": len(d["contradictions"]),
            "tasks_planned": int((d.get("stats") or {}).get("tasks_planned", 0)),
            "tasks_executed": int((d.get("stats") or {}).get("tasks_executed", 0)),
            "criteria": "completed only when no unresolved relevant leads (including overflow candidates) remain and no budget/time/interruption stop or open acquisition gaps",
        }
        d["updated_at"] = utc_now()

    def _result(self, ws: Workspace, *, elapsed_ms: int | None = None, already_completed: bool = False) -> dict:
        summary = ws.summary()
        return {
            "schema_version": INVESTIGATION_SCHEMA,
            "workspace_id": ws.data.get("workspace_id"), "workspace_path": str(self._default_path(ws)),
            "status": ws.data.get("status"), "stop_reason": ws.data.get("stop_reason"),
            "completion": ws.data.get("completion"),
            "already_completed": already_completed,
            "summary": summary,
            "unresolved_leads": ws.unresolved_leads()[:100],
            "contradictions": list(ws.data["contradictions"].values())[:100],
            "gaps": ws.data["gaps"][:200],
            "lead_overflow": ws.data.get("lead_overflow"),
            "adaptive_state": ws.data.get("adaptive_state"),
            "iterations": ws.data.get("iterations", []),
            "llm_lead_intake": ws.data.get("llm_lead_intake", []),
            "elapsed_ms": elapsed_ms if elapsed_ms is not None else int(max(0.0, self.clock() - self._run_start) * 1000),
            "workspace_schema": WORKSPACE_SCHEMA,
        }
