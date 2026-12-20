from __future__ import annotations

import copy
import json
from pathlib import Path

from .state import InvestigationError, has_forbidden_execution_keys, now_iso

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "hunts" / "registry.json"
MAX_STEPS_LIMIT = 20
MAX_RESULTS_LIMIT = 1000


def load_registry(path: str | Path | None = None) -> dict:
    registry_path = Path(path) if path else REGISTRY_PATH
    try:
        with registry_path.open("r", encoding="utf-8-sig") as handle:
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise InvestigationError("HUNT_REGISTRY_INVALID", f"Cannot read hunt registry: {exc}") from exc
    if not validate_registry(value):
        raise InvestigationError("HUNT_REGISTRY_INVALID", "Hunt registry failed validation")
    return value


def _valid_hunt(hunt: dict, seen_ids: set[str], profiles: set[str]) -> bool:
    if not isinstance(hunt, dict):
        return False
    hunt_id = hunt.get("hunt_id")
    if not isinstance(hunt_id, str) or not hunt_id or hunt_id in seen_ids:
        return False
    seen_ids.add(hunt_id)
    required = ("title", "category", "hypothesis_scope", "artifact_families", "questions", "steps", "stop_conditions")
    if any(not hunt.get(key) for key in required):
        return False
    comprehensive_profiles = hunt.get("comprehensive_profiles")
    if not isinstance(comprehensive_profiles, list) or not comprehensive_profiles:
        return False
    if not set(comprehensive_profiles).issubset(profiles):
        return False
    if hunt.get("max_steps") is not None and not (1 <= int(hunt["max_steps"]) <= MAX_STEPS_LIMIT):
        return False
    if hunt.get("max_results") is not None and not (1 <= int(hunt["max_results"]) <= MAX_RESULTS_LIMIT):
        return False
    if not hunt.get("bounded") is True:
        return False
    return not has_forbidden_execution_keys(hunt)


def validate_registry(registry: dict) -> bool:
    if not isinstance(registry, dict) or not isinstance(registry.get("hunts"), list):
        return False
    if registry.get("version") != "1.0":
        return False
    from workspace.comprehensive import PROFILES
    profiles = set(PROFILES)
    seen_ids: set[str] = set()
    for hunt in registry["hunts"]:
        if "max_results" not in hunt or "max_steps" not in hunt:
            return False
        if not _valid_hunt(hunt, seen_ids, profiles):
            return False
    categories = {h.get("category") for h in registry["hunts"]}
    required_categories = {
        "initial_triage", "suspicious_process_execution", "persistence",
        "privilege_escalation", "credential_access", "lateral_movement",
        "command_and_control", "exfiltration", "defense_evasion", "collection",
    }
    return required_categories.issubset(categories)


def get_hunt(registry: dict, hunt_id: str) -> dict:
    for hunt in registry.get("hunts", []):
        if hunt.get("hunt_id") == hunt_id:
            return copy.deepcopy(hunt)
    raise InvestigationError("HUNT_NOT_FOUND", f"Unknown hunt: {hunt_id}")


def select_prioritized_hunts(registry: dict, *, limit: int | None = None) -> list[dict]:
    declared = list(registry.get("priority_order") or [])
    selected = sorted(
        registry["hunts"],
        key=lambda h: (
            declared.index(h["category"]) if h["category"] in declared else len(declared),
            int(h.get("priority", 999)),
        ),
    )
    if limit is not None:
        if int(limit) < 1:
            raise InvestigationError("HUNT_BOUND_INVALID", "limit must be positive")
        selected = selected[:int(limit)]
    return copy.deepcopy(selected)


def plan_hunt_run(state: dict, hunt_id: str, *, max_steps: int | None = None,
                  max_results: int | None = None, require_provenance: bool = True,
                  registry: dict | None = None) -> dict:
    registry = registry or load_registry()
    hunt = get_hunt(registry, hunt_id)
    steps_limit = hunt["max_steps"] if max_steps is None else int(max_steps)
    results_limit = hunt["max_results"] if max_results is None else int(max_results)
    if not (1 <= steps_limit <= min(MAX_STEPS_LIMIT, hunt["max_steps"])):
        raise InvestigationError("HUNT_BOUND_INVALID", "max_steps must be within the hunt definition bound")
    if not (1 <= results_limit <= min(MAX_RESULTS_LIMIT, hunt["max_results"])):
        raise InvestigationError("HUNT_BOUND_INVALID", "max_results must be within the hunt definition bound")
    selected_steps = copy.deepcopy(hunt["steps"][:steps_limit])
    return {
        "hunt_id": hunt_id,
        "category": hunt["category"],
        "hypothesis_id": state.get("active_hypothesis_id"),
        "max_steps": steps_limit,
        "max_results": results_limit,
        "require_provenance": bool(require_provenance),
        "steps": selected_steps,
        "questions": list(hunt["questions"]),
        "stop_conditions": list(hunt["stop_conditions"]),
        "comprehensive_profiles": list(hunt["comprehensive_profiles"]),
        "output_mode": "lead_only",
        "auto_confirms_findings": False,
    }


def record_hunt_run(state: dict, plan: dict) -> dict:
    if not isinstance(plan, dict) or not plan.get("hunt_id"):
        raise InvestigationError("INVALID_HUNT_PLAN", "A hunt plan with hunt_id is required")
    if plan.get("auto_confirms_findings") is not False or plan.get("output_mode") != "lead_only":
        raise InvestigationError("INVALID_HUNT_PLAN", "Hunt plans must be lead-only and cannot auto-confirm findings")
    record = copy.deepcopy(plan)
    record.update({
        "status": "planned",
        "recorded_at": now_iso(),
        "findings": [],
        "leads": [],
        "next_step": 0,
    })
    state.setdefault("hunts", []).append(record)
    return record
