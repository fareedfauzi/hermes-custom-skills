from __future__ import annotations

import copy

from .state import InvestigationError, _next_id, has_forbidden_execution_keys, now_iso

ALLOWED_PIVOT_KINDS = {"artifact_query", "timeline_query", "record_lookup", "evidence_gap", "hypothesis_refinement"}
ALLOWED_STOP_REASONS = {
    "user_cancelled", "step_bound_reached", "max_results_reached", "no_remaining_evidence",
    "source_evidence_unavailable", "contradiction_unresolved", "investigation_complete",
    "authorization_boundary", "manual_input_required", "interruption_checkpoint",
}


def propose_pivots(state: dict, hypothesis_id: str, candidates: list[dict]) -> list[dict]:
    if not any(h.get("hypothesis_id") == hypothesis_id for h in state.get("hypotheses", [])):
        raise InvestigationError("HYPOTHESIS_NOT_FOUND", f"Unknown hypothesis: {hypothesis_id}")
    pivots = state.setdefault("pivots", [])
    created = []
    for candidate in candidates:
        kind = candidate.get("kind")
        allowed = kind in ALLOWED_PIVOT_KINDS and not has_forbidden_execution_keys(candidate)
        item = {
            "pivot_id": _next_id(pivots, "PIV", "pivot_id"),
            "hypothesis_id": hypothesis_id,
            "kind": kind,
            "candidate": copy.deepcopy(candidate),
            "allowed": allowed,
            "reason": "offline_bounded_pivot" if allowed else "forbidden_live_or_arbitrary_action",
            "status": "proposed" if allowed else "rejected",
            "actions": [],
            "created_at": now_iso(),
        }
        if allowed:
            item["query"] = {
                "artifact": candidate.get("artifact"),
                "question": candidate.get("question"),
                "bounded": True,
            }
        pivots.append(item)
        created.append(item)
    return created


def apply_pivot(state: dict, pivot_id: str, *, note: str | None = None) -> dict:
    for pivot in state.get("pivots", []):
        if pivot.get("pivot_id") == pivot_id:
            if not pivot.get("allowed"):
                raise InvestigationError("PIVOT_REJECTED", f"Pivot is not allowed: {pivot_id}")
            pivot["status"] = "recorded"
            pivot["applied_at"] = now_iso()
            pivot["note"] = note
            state.setdefault("pivots_taken", []).append({
                "pivot_id": pivot_id,
                "hypothesis_id": pivot.get("hypothesis_id"),
                "kind": pivot.get("kind"),
                "actions": [],
                "recorded_at": pivot["applied_at"],
            })
            return pivot
    raise InvestigationError("PIVOT_NOT_FOUND", f"Unknown pivot: {pivot_id}")


def stop_run(state: dict, code: str, detail: str) -> dict:
    if code not in ALLOWED_STOP_REASONS:
        raise InvestigationError("INVALID_STOP_REASON", f"Unsupported stop reason: {code}")
    state["status"] = "stopped"
    state["stop_reason"] = {"code": code, "detail": detail, "recorded_at": now_iso()}
    for item in reversed(state.get("checkpoints", [])):
        if item.get("status") == "resumable":
            item["status"] = "paused"
            break
    state.setdefault("history", []).append({
        "timestamp": state["stop_reason"]["recorded_at"], "action": "run_stopped",
        "code": code, "detail": detail,
    })
    return state
