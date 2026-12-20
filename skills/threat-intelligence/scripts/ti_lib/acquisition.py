"""Phase 3A unified read-only intelligence acquisition engine."""
from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path

from .adapters import AdapterRegistry, GenericProbeAdapter
from .config import Redactor, Settings
from .health import HealthTracker
from .http import HttpExecutor
from .planner import ENTITY_CAPABILITIES, PROVIDER_ORDER, _provider_state, route_providers_for_capabilities
from .providers import ADAPTERS, DEFERRED_TO_3B_3C, adapter_class, register_adapters
from .registry import BY_ID, PROVIDERS, credential_status
from .schemas import (SCHEMA_VERSION, make_error, make_provider_result, merge_provider_results,
                      normalize_entity, utc_now)

ACQUISITION_SCHEMA = "hermes-ti.acquisition/1.0"
PAGINATION_KEYS = {"cursor", "page", "page_token", "start", "offset", "skip", "search_after"}
NARROW_KEYS = ("limit", "size", "page_size", "pagesize", "count")


def _normalize_entities(raw) -> list[dict]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    seen = set()
    for item in raw:
        if isinstance(item, dict) and item.get("canonical") and item.get("valid"):
            ent = item
        elif isinstance(item, dict) and item.get("value"):
            ent = normalize_entity(str(item["value"]), item.get("type"))
        elif isinstance(item, str):
            ent = normalize_entity(item)
        else:
            continue
        if not ent.get("valid"):
            continue
        key = (ent["type"], ent["canonical"])
        if key not in seen:
            seen.add(key)
            out.append(ent)
    return out


def prepare_plan(plan: dict, *, env: dict, settings: Settings, health: HealthTracker | None = None,
                 profile: str = "standard", overrides=None) -> tuple[dict, list[dict]]:
    """Accept a Phase 2B planner plan or a structured LLM-supplied plan.

    Structured plan shape:
      {entities: [...], providers: [id...], capabilities: [...],
       options: {...}, operations: [{provider, operation, entity?, query?, options?}],
       steps: [{intent, entities, providers, capabilities, operations, options}]}
    """
    if not isinstance(plan, dict):
        raise ValueError("plan must be a JSON object")
    schema = str(plan.get("schema_version") or "")
    if schema.startswith("hermes-ti.plan/"):
        # Planner plan: ensure entity objects are normalized; preserve steps/providers/gaps.
        out = copy.deepcopy(plan)
        for st in out.get("steps", []):
            st["entities"] = _normalize_entities(st.get("entities"))
            if "providers" not in st:
                st["providers"] = []
        return out, []

    extra_gaps: list[dict] = []
    top_entities = _normalize_entities(plan.get("entities"))
    raw_steps = plan.get("steps")
    if not raw_steps:
        raw_steps = [{
            "step_id": "S1", "intent": plan.get("intent", "structured_plan"),
            "entities": plan.get("entities"),
            "providers": plan.get("providers"),
            "capabilities": plan.get("capabilities"),
            "operations": plan.get("operations"),
            "options": plan.get("options"),
            "query": plan.get("query"), "queries": plan.get("queries"),
        }]
    steps = []
    for idx, rs in enumerate(raw_steps or [], start=1):
        if not isinstance(rs, dict):
            continue
        step_entities = _normalize_entities(rs.get("entities")) or top_entities
        caps = list(rs.get("capabilities") or plan.get("capabilities") or [])
        if not caps:
            for e in step_entities:
                for c in ENTITY_CAPABILITIES.get(e["type"], []):
                    if c not in caps:
                        caps.append(c)
        opts = dict(plan.get("options") or {})
        if isinstance(rs.get("options"), dict):
            opts.update(rs["options"])
        if rs.get("query"):
            opts["query"] = rs["query"]
        if rs.get("queries"):
            opts["queries"] = rs["queries"]
        raw_providers = rs.get("providers")
        if raw_providers is None:
            raw_providers = plan.get("providers")
        providers = []
        if raw_providers:
            for rp in raw_providers:
                p_ops = None
                p_opts = {}
                if isinstance(rp, str):
                    pid = rp
                elif isinstance(rp, dict):
                    pid = rp.get("id") or rp.get("provider")
                    p_ops = rp.get("operations")
                    p_opts = rp.get("options") or {}
                else:
                    continue
                if not pid:
                    continue
                if pid in DEFERRED_TO_3B_3C:
                    extra_gaps.append({"step_id": rs.get("step_id") or f"S{idx}", "type": "adapter_deferred",
                                       "provider": pid, "reason_category": "deferred_to_phase3c",
                                       "reason": "adapter deferred to Phase 3B/3C",
                                       "impact": "no acquisition performed for this provider"})
                    providers.append({"id": pid, "role": "primary" if not providers else "complementary",
                                      "status": "deferred", "available": False,
                                      "reason_category": "deferred_to_phase3c",
                                      "capabilities": caps, "operations": p_ops, "options": p_opts})
                    continue
                if pid not in BY_ID:
                    extra_gaps.append({"step_id": rs.get("step_id") or f"S{idx}", "type": "provider_unavailable",
                                       "provider": pid, "reason_category": "unsupported_capability",
                                       "reason": "unknown provider id", "impact": "provider skipped"})
                    continue
                if pid not in ADAPTERS:
                    extra_gaps.append({"step_id": rs.get("step_id") or f"S{idx}", "type": "adapter_not_implemented",
                                       "provider": pid, "reason_category": "unsupported_capability",
                                       "reason": "no Phase 3A adapter implemented", "impact": "provider skipped"})
                    providers.append({"id": pid, "role": "primary" if not providers else "complementary",
                                      "status": "unsupported", "available": False,
                                      "reason_category": "unsupported_capability",
                                      "capabilities": caps, "operations": p_ops, "options": p_opts})
                    continue
                st = _provider_state(BY_ID[pid], env, health)
                if not st["available"]:
                    extra_gaps.append({"step_id": rs.get("step_id") or f"S{idx}", "type": "provider_unavailable",
                                       "provider": pid, "status": st["status"],
                                       "reason_category": st["reason_category"], "reason": st["reason"],
                                       "impact": "provider skipped"})
                providers.append({"id": pid, "role": "primary" if not providers else "complementary",
                                  "status": st["status"], "available": st["available"],
                                  "reason_category": st["reason_category"], "reason": st["reason"],
                                  "credential": st["credential"], "capabilities": caps,
                                  "operations": p_ops, "options": p_opts})
        else:
            if not caps:
                extra_gaps.append({"step_id": rs.get("step_id") or f"S{idx}", "type": "capability_gap",
                                   "reason_category": "missing_capabilities",
                                   "reason": "no capabilities/entities supplied for structured plan step",
                                   "impact": "no providers routed"})
            else:
                routed = route_providers_for_capabilities(caps, env=env, health=health, profile=profile,
                                                          overrides=overrides)
                extra_gaps.extend(routed["gaps"])
                for i, x in enumerate(routed["selected"]):
                    providers.append({"id": x["id"], "role": "primary" if i == 0 else "complementary",
                                      "status": x["status"], "available": True,
                                      "capabilities": x["capabilities"], "operations": None, "options": {}})
        steps.append({
            "step_id": rs.get("step_id") or f"S{idx}", "intent": rs.get("intent", "structured_plan"),
            "title": rs.get("title", "Structured acquisition step"),
            "capabilities": caps, "entities": step_entities, "providers": providers,
            "operations": rs.get("operations") or plan.get("operations"),
            "options": opts, "skills": rs.get("skills", []),
        })
    seed = json.dumps({"entities": [(e["type"], e["canonical"]) for e in top_entities],
                       "steps": [s.get("step_id") for s in steps]}, sort_keys=True)
    plan_id = plan.get("plan_id") or ("plan_" + hashlib.sha256(seed.encode()).hexdigest()[:20])
    normalized = {
        "schema_version": "hermes-ti.structured-plan/1.0", "plan_id": plan_id,
        "profile": {"name": profile}, "entities": top_entities, "steps": steps,
        "gaps": extra_gaps, "intent": {"types": [s.get("intent") for s in steps]},
    }
    return normalized, extra_gaps


def _narrow_options(options: dict) -> dict | None:
    for k in NARROW_KEYS:
        v = options.get(k)
        if isinstance(v, (int, float)) and v > 5:
            return {k: max(1, int(v) // 2)}
    return None


def _combine_pages(results: list[dict], *, operation: str, entity: dict | None, options: dict,
                   pagination_complete: bool, truncated: bool, narrowed: bool) -> dict:
    obs, rels, errors = [], [], []
    statuses = []
    provider = results[0].get("provider") if results else "unknown"
    query_id = results[0].get("query_id") if results else "unknown"
    for r in results:
        obs.extend(r.get("observations") or [])
        rels.extend(r.get("relationships") or [])
        if r.get("error"):
            errors.append(r["error"])
        statuses.append(r.get("status", "ok"))
    if any(s == "quota_blocked" for s in statuses):
        status = "quota_blocked"
    elif any(s == "unsupported" for s in statuses):
        status = "unsupported"
    elif any(s == "partial" for s in statuses) or truncated or not pagination_complete or any(s == "error" for s in statuses):
        if any(s == "ok" for s in statuses) or obs or rels:
            status = "partial"
        elif any(s == "error" for s in statuses):
            status = "error"
        else:
            status = "partial"
    else:
        status = "ok"
    error = errors[0] if errors else None
    if not pagination_complete and error is None:
        error = make_error(provider, "partial_failure", "pagination incomplete (max_pages reached)", retryable=True,
                           query_id=query_id, details={"pagination_complete": False})
    page_meta: dict = {}
    for r in results:
        pm = r.get("provider_meta") or {}
        for k, v in pm.items():
            if k not in page_meta:
                page_meta[k] = v
            elif k == "output_capped":
                page_meta[k] = bool(page_meta[k] or v)
            elif isinstance(v, list) and isinstance(page_meta.get(k), list) and len(v) > len(page_meta[k]):
                page_meta[k] = v
    meta = {
        **page_meta,
        "operation": operation,
        "entity": entity.get("canonical") if entity else None,
        "pages": len(results),
        "pagination_complete": pagination_complete,
        "truncated": truncated,
        "narrowed": narrowed,
    }
    return make_provider_result(provider, query_id, status=status, observations=obs, relationships=rels,
                                error=error, provider_meta=meta)


class AcquisitionEngine:
    def __init__(self, settings: Settings, env: dict, redactor: Redactor, health: HealthTracker,
                 *, budgets: dict | None = None, use_cache: bool = True, cache=None):
        self.settings = settings
        self.env = env
        self.redactor = redactor
        self.health = health
        self.budgets = budgets or {}
        self.use_cache = use_cache
        self.cache = cache
        self.executor = HttpExecutor(settings, redactor, health=health)
        self.registry = AdapterRegistry()
        register_adapters(self.registry)
        self._lock = threading.Lock()
        self.failed_providers: dict[str, str] = {}
        self.cache_hits = 0

    def _adapter(self, pid: str):
        cls = ADAPTERS.get(pid)
        if not cls:
            return None
        return self.registry.make(pid, self.env, self.settings, self.redactor, self.executor)

    def _provider_blocked(self, pid: str) -> str | None:
        with self._lock:
            if pid in self.failed_providers:
                return self.failed_providers[pid]
        dyn = self.health.get(pid)
        if dyn and dyn.get("status") in ("quota-blocked", "unsupported"):
            if dyn.get("reason_category"):
                return dyn["reason_category"]
            low = str(dyn.get("reason") or "").lower()
            if dyn.get("status") == "quota-blocked":
                return "permission_restriction" if any(x in low for x in ("permission", "403", "entitlement")) else "quota_exhaustion"
            if any(x in low for x in ("401", "invalid", "bad credentials", "auth")):
                return "invalid_authentication"
            return "unsupported_capability"
        return None

    def _cache_key(self, provider: str, operation: str, entity: dict | None, options: dict) -> str:
        filtered = {k: v for k, v in options.items() if k not in PAGINATION_KEYS}
        seed = json.dumps({"provider": provider, "operation": operation,
                           "entity": entity.get("canonical") if entity else None,
                           "type": entity.get("type") if entity else None,
                           "options": filtered}, sort_keys=True, default=str)
        return "acq_" + hashlib.sha256(seed.encode()).hexdigest()[:24]

    def build_tasks(self, plan: dict, only_providers: set[str] | None = None) -> tuple[list[dict], list[dict]]:
        tasks: list[dict] = []
        gaps: list[dict] = []
        seen: dict[str, dict] = {}
        max_entities = int(self.budgets.get("max_entities") or self.settings.max_nodes or 50)
        max_operations = int(self.budgets.get("max_operations") or 200)
        for step in plan.get("steps", []):
            step_id = step.get("step_id", "S?")
            entities = _normalize_entities(step.get("entities"))
            if len(entities) > max_entities:
                gaps.append({"step_id": step_id, "type": "budget_truncated", "provider": None,
                             "reason_category": "budget_limited",
                             "reason": f"entity count {len(entities)} exceeds max_entities={max_entities}",
                             "impact": "remaining entities not acquired; explicit budget gap"})
                entities = entities[:max_entities]
            caps = step.get("capabilities") or []
            options = dict(step.get("options") or {})
            step_ops = step.get("operations")
            for prov in step.get("providers", []):
                pid = prov.get("id") if isinstance(prov, dict) else str(prov)
                if not pid:
                    continue
                if only_providers is not None and pid not in only_providers:
                    continue
                if pid in DEFERRED_TO_3B_3C:
                    gaps.append({"step_id": step_id, "type": "adapter_deferred", "provider": pid,
                                 "reason_category": "deferred_to_phase3c",
                                 "reason": "adapter deferred to Phase 3B/3C",
                                 "impact": "no acquisition performed"})
                    continue
                if pid not in ADAPTERS:
                    gaps.append({"step_id": step_id, "type": "adapter_not_implemented", "provider": pid,
                                 "reason_category": "unsupported_capability",
                                 "reason": "no Phase 3A adapter implemented", "impact": "provider skipped"})
                    continue
                if pid not in BY_ID:
                    gaps.append({"step_id": step_id, "type": "provider_unavailable", "provider": pid,
                                 "reason_category": "unsupported_capability", "reason": "unknown provider",
                                 "impact": "provider skipped"})
                    continue
                blocked = self._provider_blocked(pid)
                if blocked:
                    gaps.append({"step_id": step_id, "type": "provider_unavailable", "provider": pid,
                                 "reason_category": blocked, "reason": "provider blocked by health/prior failure",
                                 "impact": "provider skipped"})
                    continue
                st = _provider_state(BY_ID[pid], self.env, self.health)
                if not st["available"]:
                    gaps.append({"step_id": step_id, "type": "provider_unavailable", "provider": pid,
                                 "status": st["status"], "reason_category": st["reason_category"],
                                 "reason": st["reason"], "impact": "provider skipped"})
                    continue
                adapter = self._adapter(pid)
                if adapter is None:
                    gaps.append({"step_id": step_id, "type": "adapter_not_implemented", "provider": pid,
                                 "reason_category": "unsupported_capability", "reason": "adapter unavailable",
                                 "impact": "provider skipped"})
                    continue
                explicit_specs: list[dict] = []
                if isinstance(prov, dict):
                    p_ops = prov.get("operations")
                    if p_ops:
                        for op in (p_ops if isinstance(p_ops, list) else [p_ops]):
                            if isinstance(op, str):
                                explicit_specs.append({"operation": op})
                            elif isinstance(op, dict):
                                explicit_specs.append(dict(op))
                    if prov.get("options"):
                        # provider-specific options merge into task options below
                        pass
                if step_ops:
                    for spec in (step_ops if isinstance(step_ops, list) else [step_ops]):
                        if isinstance(spec, str):
                            explicit_specs.append({"operation": spec})
                        elif isinstance(spec, dict):
                            if spec.get("provider") and spec.get("provider") != pid:
                                continue
                            explicit_specs.append(dict(spec))
                provider_opts = dict(options)
                if isinstance(prov, dict) and isinstance(prov.get("options"), dict):
                    provider_opts.update(prov["options"])
                if plan.get("constraints") and "constraints" not in provider_opts:
                    provider_opts["constraints"] = plan.get("constraints")

                def _add_task(operation: str, entity: dict | None, opts: dict):
                    nonlocal tasks
                    if len(tasks) >= max_operations:
                        gaps.append({"step_id": step_id, "type": "budget_truncated", "provider": pid,
                                     "operation": operation, "reason_category": "budget_limited",
                                     "reason": f"task budget max_operations={max_operations} reached",
                                     "impact": "remaining acquisition tasks not scheduled"})
                        return
                    key_opts = {k: v for k, v in opts.items() if k not in PAGINATION_KEYS}
                    key = json.dumps({"provider": pid, "operation": operation,
                                      "entity": entity.get("canonical") if entity else None,
                                      "type": entity.get("type") if entity else None,
                                      "options": key_opts}, sort_keys=True, default=str)
                    if key in seen:
                        if step_id not in seen[key]["step_ids"]:
                            seen[key]["step_ids"].append(step_id)
                        return
                    task = {"step_id": step_id, "step_ids": [step_id], "intent": step.get("intent"),
                            "provider": pid, "operation": operation, "entity": entity,
                            "options": dict(opts), "capabilities": caps,
                            "min_interval": adapter.min_interval}
                    seen[key] = task
                    tasks.append(task)

                if explicit_specs:
                    for spec in explicit_specs:
                        operation = spec.get("operation")
                        if not operation:
                            gaps.append({"step_id": step_id, "type": "adapter_error", "provider": pid,
                                         "reason_category": "invalid_operation",
                                         "reason": "explicit operation missing name", "impact": "task skipped"})
                            continue
                        if operation not in adapter.OPERATIONS:
                            gaps.append({"step_id": step_id, "type": "adapter_error", "provider": pid,
                                         "operation": operation, "reason_category": "invalid_operation",
                                         "reason": f"{pid} does not implement operation '{operation}'",
                                         "impact": "task skipped"})
                            continue
                        e_raw = spec.get("entity")
                        ent_list = _normalize_entities(e_raw) if e_raw else (entities[:1] if len(entities) == 1 else [])
                        ent = ent_list[0] if ent_list else (None if spec.get("query") else (entities[0] if len(entities) == 1 else None))
                        opts = dict(provider_opts)
                        if isinstance(spec.get("options"), dict):
                            opts.update(spec["options"])
                        if spec.get("query"):
                            opts["query"] = spec["query"]
                        if isinstance(spec.get("params"), dict):
                            opts.update(spec["params"])
                        meta = adapter.OPERATIONS.get(operation) or {}
                        is_query_op = bool(meta.get("query"))
                        if ent is None and not (opts.get("query") or opts.get("queries")) and not is_query_op:
                            if entities:
                                for e in entities:
                                    _add_task(operation, e, opts)
                            else:
                                gaps.append({"step_id": step_id, "type": "adapter_error", "provider": pid,
                                             "operation": operation, "reason_category": "missing_input",
                                             "reason": "operation requires entity or query", "impact": "task skipped"})
                        else:
                            _add_task(operation, ent, opts)
                    continue

                # Automatic capability-based operation selection per entity.
                for ent in entities:
                    try:
                        ops = adapter.select_operations(ent, caps, provider_opts)
                    except Exception as exc:
                        gaps.append({"step_id": step_id, "type": "adapter_error", "provider": pid,
                                     "reason_category": "invalid_operation",
                                     "reason": self.redactor.truncate_error(str(exc)), "impact": "task skipped"})
                        continue
                    for op in ops:
                        _add_task(op, ent, provider_opts)
                # Query-based operations (explicit query/queries in plan options, or plan keywords/request
                # for specialized research plans without IOC entities).
                queries = provider_opts.get("queries") or ([provider_opts.get("query")] if provider_opts.get("query") else [])
                if not queries and not entities:
                    fallback = " ".join(str(k) for k in (plan.get("keywords") or [])[:6]).strip()
                    if not fallback:
                        fallback = str(plan.get("request") or "").strip()
                    if fallback:
                        provider_opts["query"] = fallback[:300]
                        provider_opts["_fallback_query"] = True
                        queries = [provider_opts["query"]]
                for q in queries or []:
                    qopts = dict(provider_opts)
                    qopts["query"] = q
                    try:
                        ops = adapter.select_operations(None, caps, qopts)
                    except Exception as exc:
                        gaps.append({"step_id": step_id, "type": "adapter_error", "provider": pid,
                                     "reason_category": "invalid_operation",
                                     "reason": self.redactor.truncate_error(str(exc)), "impact": "task skipped"})
                        continue
                    for op in ops:
                        _add_task(op, None, qopts)
        return tasks, gaps

    def run_task(self, task: dict) -> tuple[dict, list[dict]]:
        pid, op = task["provider"], task["operation"]
        entity = task.get("entity")
        options = dict(task.get("options") or {})
        gaps = []
        adapter = self._adapter(pid)
        if adapter is None:
            err = make_provider_result(pid, "unknown", status="unsupported",
                                       error=make_error(pid, "adapter_not_implemented", "adapter unavailable"))
            return err, [{"step_id": task["step_id"], "type": "adapter_not_implemented", "provider": pid,
                          "reason_category": "unsupported_capability", "reason": "adapter unavailable",
                          "impact": "task skipped"}]
        blocked = self._provider_blocked(pid)
        if blocked:
            err = make_provider_result(pid, "unknown", status="quota_blocked" if blocked in ("quota_exhaustion", "permission_restriction") else "unsupported",
                                       error=make_error(pid, blocked, "provider blocked by health/prior failure"))
            return err, [{"step_id": task["step_id"], "type": "provider_unavailable", "provider": pid,
                          "operation": op, "reason_category": blocked,
                          "reason": "provider blocked by health/prior failure", "impact": "task skipped"}]
        cache_key = self._cache_key(pid, op, entity, options)
        if self.use_cache and self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached:
                self.cache_hits += 1
                with self._lock:
                    self.cache_hits = self.cache_hits
                result = copy.deepcopy(cached[0] if isinstance(cached, list) and cached else cached)
                if isinstance(result, dict):
                    result.setdefault("provider_meta", {})["cache_hit"] = True
                    return result, []
        pages: list[dict] = []
        current_opts = options
        pagination_complete = False
        stopped_due_to_error = False
        truncated = False
        narrowed = False
        max_pages = max(1, int(self.budgets.get("max_pages") or self.settings.max_pages or 5))
        for page_idx in range(max_pages):
            if page_idx > 0:
                blocked = self._provider_blocked(pid)
                if blocked:
                    gaps.append({"step_id": task["step_id"], "type": "provider_unavailable", "provider": pid,
                                 "operation": op, "reason_category": blocked,
                                 "reason": "provider blocked during pagination", "impact": "remaining pages skipped"})
                    break
            query_obj = None
            try:
                narrowed_try = 0
                while True:
                    query_obj = adapter.make_provider_query(op, entity, current_opts)
                    req = adapter.build_request(op, entity, current_opts)
                    q = req.pop("query", query_obj)
                    req["provider"] = pid
                    req.setdefault("min_interval", adapter.min_interval)
                    budget_bytes = int(self.budgets.get("max_bytes") or self.settings.max_bytes)
                    adapter_bytes = int(req.get("max_bytes") or 0)
                    # Known large machine-readable knowledge feeds may request a bounded larger
                    # stream (hard cap 12MB); adapters filter before returning observations.
                    req["max_bytes"] = min(max(budget_bytes, adapter_bytes), 12_000_000)
                    res = self.executor.request(**req)
                    if res.truncated and not narrowed and narrowed_try < 1:
                        narrow = _narrow_options(current_opts)
                        if narrow:
                            current_opts = {**current_opts, **narrow}
                            narrowed = True
                            narrowed_try += 1
                            continue
                    break
                truncated = truncated or bool(res.truncated)
                parsed = adapter.parse_response(res, q)
                pages.append(parsed)
                if parsed.get("status") in ("quota_blocked", "unsupported", "error"):
                    stopped_due_to_error = True
                    if parsed.get("status") == "quota_blocked":
                        cat = "permission_restriction" if (parsed.get("error") or {}).get("code") == "permission_denied" else "quota_exhaustion"
                        with self._lock:
                            self.failed_providers[pid] = cat
                    elif parsed.get("status") == "unsupported":
                        cat = "invalid_authentication" if (parsed.get("error") or {}).get("code") == "auth_failed" else "unsupported_capability"
                        with self._lock:
                            self.failed_providers[pid] = cat
                    break
                if res.truncated:
                    stopped_due_to_error = True
                    break
                next_opts = adapter.next_page(res.json_data, q, res)
                if not next_opts:
                    pagination_complete = True
                    break
                current_opts = {**current_opts, **next_opts}
                if page_idx == max_pages - 1:
                    pagination_complete = False
                    break
            except Exception as exc:
                msg = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                err = make_error(pid, "adapter_error", msg, retryable=False,
                                 query_id=query_obj.get("query_id") if query_obj else None,
                                 details={"operation": op})
                pages.append(make_provider_result(pid, query_obj.get("query_id", "unknown") if query_obj else "unknown",
                                                  status="error", error=err, provider_meta={"operation": op}))
                gaps.append({"step_id": task["step_id"], "type": "adapter_error", "provider": pid,
                             "operation": op, "reason_category": "adapter_error", "reason": msg,
                             "impact": "task aborted"})
                break
        if not pages:
            return make_provider_result(pid, "unknown", status="error",
                                        error=make_error(pid, "no_response", "no response produced")), gaps
        result = _combine_pages(pages, operation=op, entity=entity, options=options,
                                pagination_complete=pagination_complete, truncated=truncated, narrowed=narrowed)
        if not pagination_complete and result.get("status") == "ok":
            result["status"] = "partial"
            if not result.get("error"):
                result["error"] = make_error(pid, "partial_failure", "pagination incomplete (max_pages reached)",
                                             retryable=True, query_id=result.get("query_id"),
                                             details={"pagination_complete": False})
        if truncated:
            result["provider_meta"]["truncated"] = True
            gaps.append({"step_id": task["step_id"], "type": "incomplete_response", "provider": pid,
                         "operation": op, "reason_category": "truncated_response",
                         "reason": "response truncated at max_bytes; result marked incomplete",
                         "impact": "partial observations only"})
        if not pagination_complete and not stopped_due_to_error:
            gaps.append({"step_id": task["step_id"], "type": "incomplete_response", "provider": pid,
                         "operation": op, "reason_category": "incomplete_pagination",
                         "reason": "pagination budget reached before completion",
                         "impact": "partial results; increase max_pages for deeper acquisition"})
        if result.get("status") in ("quota_blocked", "unsupported", "error"):
            code = (result.get("error") or {}).get("code", "")
            if result.get("status") == "quota_blocked":
                cat = "permission_restriction" if code == "permission_denied" else "quota_exhaustion"
            elif result.get("status") == "unsupported":
                cat = "invalid_authentication" if code in ("auth_failed", "invalid_credentials") else "unsupported_capability"
            else:
                cat = "provider_error"
            gaps.append({"step_id": task["step_id"], "type": "provider_unavailable", "provider": pid,
                         "operation": op, "reason_category": cat,
                         "reason": (result.get("error") or {}).get("message", "provider request failed"),
                         "impact": "provider blocked during acquisition; remaining tasks skipped"})
        if self.use_cache and self.cache is not None and result.get("status") in ("ok", "partial"):
            self.cache.put(cache_key, [result], ttl=self.settings.cache_ttl)
        return result, gaps

    def execute(self, plan: dict, *, only_providers: set[str] | None = None, concurrency: int | None = None) -> dict:
        started = time.monotonic()
        tasks, plan_gaps = self.build_tasks(plan, only_providers=only_providers)
        results: list[dict | None] = [None] * len(tasks)
        exec_gaps: list[dict] = []
        if tasks:
            workers = max(1, min(int(concurrency or self.settings.concurrency), len(tasks)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {pool.submit(self.run_task, task): i for i, task in enumerate(tasks)}
                for fut in as_completed(future_map):
                    idx = future_map[fut]
                    try:
                        result, gaps = fut.result()
                    except Exception as exc:
                        task = tasks[idx]
                        msg = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                        result = make_provider_result(task["provider"], "unknown", status="error",
                                                      error=make_error(task["provider"], "adapter_error", msg),
                                                      provider_meta={"operation": task["operation"]})
                        gaps = [{"step_id": task["step_id"], "type": "adapter_error", "provider": task["provider"],
                                 "operation": task["operation"], "reason_category": "adapter_error",
                                 "reason": msg, "impact": "task failed"}]
                    results[idx] = result
                    exec_gaps.extend(gaps)
        finalized = [r for r in results if isinstance(r, dict)]
        all_gaps = list(plan.get("gaps") or []) + plan_gaps + exec_gaps
        # Dedupe gaps
        seen_g = set()
        gaps_out = []
        for g in all_gaps:
            key = json.dumps({k: g.get(k) for k in ("step_id", "type", "provider", "operation", "capability", "reason_category", "reason")}, sort_keys=True, default=str)
            if key not in seen_g:
                seen_g.add(key)
                gaps_out.append(g)
        merged = merge_provider_results(finalized)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        provider_stats: dict[str, dict] = {}
        for r in finalized:
            pid = r.get("provider", "unknown")
            s = provider_stats.setdefault(pid, {"results": 0, "observations": 0, "relationships": 0,
                                                "errors": 0, "statuses": {}})
            s["results"] += 1
            s["observations"] += len(r.get("observations") or [])
            s["relationships"] += len(r.get("relationships") or [])
            if r.get("error"):
                s["errors"] += 1
            st = r.get("status", "unknown")
            s["statuses"][st] = s["statuses"].get(st, 0) + 1
        return {
            "schema_version": ACQUISITION_SCHEMA,
            "plan_id": plan.get("plan_id"),
            "plan_schema": plan.get("schema_version"),
            "profile": plan.get("profile"),
            "started_at": utc_now(),
            "completed_at": utc_now(),
            "execution_mode": "read_only_acquisition",
            "budgets": dict(self.budgets),
            "tasks_planned": len(tasks),
            "tasks_executed": len(finalized),
            "cache_hits": self.cache_hits,
            "elapsed_ms": elapsed_ms,
            "provider_results": finalized,
            "merged": merged,
            "provider_summary": provider_stats,
            "gaps": gaps_out,
            "stats": {
                "observations": merged["counts"]["observations_out"],
                "relationships": merged["counts"]["relationships_out"],
                "provider_results": len(finalized),
                "gaps": len(gaps_out),
            },
        }


def selective_health_refresh(provider_ids: list[str], *, env: dict, settings: Settings, redactor: Redactor,
                             health: HealthTracker, concurrency: int | None = None) -> list[dict]:
    """Refresh only the requested providers that have a probe and usable credentials."""
    executor = HttpExecutor(settings, redactor, health=health)
    calls, metas, skipped = [], [], []
    for pid in provider_ids:
        p = BY_ID.get(pid)
        if not p:
            skipped.append({"provider": pid, "reason": "unknown provider"})
            continue
        if not p.get("probe"):
            skipped.append({"provider": pid, "reason": "no probe defined"})
            continue
        cred = credential_status(p, env)
        if cred["state"] == "missing":
            skipped.append({"provider": pid, "reason": "credential missing: " + ",".join(cred["missing"])})
            continue
        adapter = GenericProbeAdapter(p, env, settings, redactor, executor)
        try:
            call = adapter.build_request("probe")
        except Exception as exc:
            skipped.append({"provider": pid, "reason": redactor.truncate_error(str(exc))})
            continue
        calls.append(call)
        metas.append(p)
    results = executor.execute_many(calls) if calls else []
    out = []
    for res, p in zip(results, metas):
        st = health.status_for(p, env)
        out.append({"provider": p["id"], "status": st["status"], "http": res.status, "ok": res.ok,
                    "bytes": res.bytes_read, "ms": res.elapsed_ms, "reason": st.get("reason", "")})
    return out + [{"provider": s["provider"], "skipped": True, "reason": s["reason"]} for s in skipped]
