from __future__ import annotations

import copy
import datetime as dt
import json
import os
import uuid
from pathlib import Path

STATE_SCHEMA = "windows-dfir-phase5d-investigation-state.v2"
STATE_VERSION = "2.0"


class InvestigationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class RevisionConflict(InvestigationError):
    def __init__(self, expected: int, actual: int):
        super().__init__("REVISION_CONFLICT", f"Expected revision {expected}, found {actual}")
        self.expected = expected
        self.actual = actual


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_state(case_id: str, investigation_id: str, objective: str, actor: str) -> dict:
    if not all(isinstance(v, str) and v.strip() for v in (case_id, investigation_id, objective, actor)):
        raise InvestigationError("INVALID_STATE_INPUT", "case_id, investigation_id, objective and actor are required")
    now = now_iso()
    return {
        "schema": STATE_SCHEMA,
        "schema_version": STATE_VERSION,
        "revision": 0,
        "case_id": case_id,
        "investigation_id": investigation_id,
        "objective": objective,
        "actor": actor,
        "status": "in_progress",
        "hypotheses": [],
        "evidence_gaps": [],
        "contradictions": [],
        "hunts": [],
        "pivots": [],
        "checkpoints": [],
        "stop_reason": None,
        "history": [],
        "created_at": now,
        "updated_at": now,
    }


def _next_id(items: list[dict], prefix: str, key: str) -> str:
    numbers = []
    for item in items:
        value = str(item.get(key, ""))
        if value.startswith(prefix + "-") and value[len(prefix) + 1:].isdigit():
            numbers.append(int(value[len(prefix) + 1:]))
    return f"{prefix}-{(max(numbers) + 1 if numbers else 1):03d}"


FORBIDDEN_EXECUTION_KEYS = {
    "sql", "query_sql", "command", "cmd", "shell", "executable",
    "tool_execution", "live_action", "live_actions",
}


def has_forbidden_execution_keys(value) -> bool:
    if isinstance(value, dict):
        if any(str(key).strip().casefold() in FORBIDDEN_EXECUTION_KEYS for key in value):
            return True
        return any(has_forbidden_execution_keys(item) for item in value.values())
    if isinstance(value, list):
        return any(has_forbidden_execution_keys(item) for item in value)
    return False


def _hypothesis(state: dict, hypothesis_id: str) -> dict:
    for item in state.get("hypotheses", []):
        if item.get("hypothesis_id") == hypothesis_id:
            return item
    raise InvestigationError("HYPOTHESIS_NOT_FOUND", f"Unknown hypothesis: {hypothesis_id}")


def add_hypothesis(state: dict, statement: str, claim_scope: str, *, alternatives: list[str] | None = None) -> dict:
    if not statement.strip() or not claim_scope.strip():
        raise InvestigationError("INVALID_HYPOTHESIS", "statement and claim_scope are required")
    item = {
        "hypothesis_id": _next_id(state.setdefault("hypotheses", []), "H", "hypothesis_id"),
        "statement": statement,
        "claim_scope": claim_scope,
        "status": "unverified_hypothesis",
        "confidence": "none",
        "support": [],
        "support_summary": {"record_count": 0, "independent_group_count": 0, "source_families": []},
        "contradiction_ids": [],
        "evidence_gap_ids": [],
        "alternatives": list(alternatives or []),
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    state["hypotheses"].append(item)
    return item


def add_support(state: dict, hypothesis_id: str, record_ref: str, source_family: str,
                evidence_id: str, *, provenance_chain_id: str | None = None) -> dict:
    hyp = _hypothesis(state, hypothesis_id)
    group = provenance_chain_id or f"{source_family.strip().casefold()}:{evidence_id}"
    support = {
        "record_ref": record_ref,
        "source_family": source_family,
        "evidence_id": evidence_id,
        "provenance_chain_id": provenance_chain_id,
        "independence_group": group,
    }
    if not any(s.get("record_ref") == record_ref for s in hyp["support"]):
        hyp["support"].append(support)
    groups = {s["independence_group"] for s in hyp["support"]}
    families = sorted({s["source_family"] for s in hyp["support"]})
    hyp["support_summary"] = {
        "record_count": len(hyp["support"]),
        "independent_group_count": len(groups),
        "source_families": families,
    }
    # Independence can support a hypothesis, but this engine never confirms a finding.
    if len(groups) >= 2 and hyp["status"] == "unverified_hypothesis":
        hyp["status"] = "supported_by_evidence"
        hyp["confidence"] = "medium"
    hyp["updated_at"] = now_iso()
    return support


def add_evidence_gap(state: dict, missing_item: str, question: str, priority: str,
                     *, hypothesis_ids: list[str] | None = None) -> dict:
    if priority not in {"critical", "high", "medium", "low"}:
        raise InvestigationError("INVALID_PRIORITY", f"Unsupported evidence-gap priority: {priority}")
    gap = {
        "gap_id": _next_id(state.setdefault("evidence_gaps", []), "GAP", "gap_id"),
        "missing_item": missing_item,
        "question": question,
        "priority": priority,
        "status": "open",
        "hypothesis_ids": list(dict.fromkeys(hypothesis_ids or [])),
        "created_at": now_iso(),
    }
    state["evidence_gaps"].append(gap)
    for hypothesis_id in gap["hypothesis_ids"]:
        hyp = _hypothesis(state, hypothesis_id)
        if gap["gap_id"] not in hyp["evidence_gap_ids"]:
            hyp["evidence_gap_ids"].append(gap["gap_id"])
    return gap


def add_contradiction(state: dict, hypothesis_id: str, record_refs: list[str], description: str) -> dict:
    if len(set(record_refs)) < 2:
        raise InvestigationError("INVALID_CONTRADICTION", "A contradiction requires at least two record references")
    item = {
        "contradiction_id": _next_id(state.setdefault("contradictions", []), "CON", "contradiction_id"),
        "hypothesis_id": hypothesis_id,
        "record_refs": list(dict.fromkeys(record_refs)),
        "description": description,
        "status": "unresolved",
        "resolution": None,
        "created_at": now_iso(),
    }
    state["contradictions"].append(item)
    hyp = _hypothesis(state, hypothesis_id)
    hyp["contradiction_ids"].append(item["contradiction_id"])
    hyp["status"] = "needs_more_evidence"
    hyp["confidence"] = "low"
    return item


def checkpoint(state: dict, phase: str, cursor: dict, *, reason: str = "interruption_checkpoint") -> dict:
    item = {
        "checkpoint_id": _next_id(state.setdefault("checkpoints", []), "CP", "checkpoint_id"),
        "phase": phase,
        "cursor": copy.deepcopy(cursor),
        "reason": reason,
        "status": "resumable",
        "created_at": now_iso(),
    }
    state["checkpoints"].append(item)
    state["status"] = "interrupted"
    state["stop_reason"] = {
        "code": reason,
        "detail": f"Checkpoint saved during {phase}",
        "recorded_at": item["created_at"],
    }
    return item


def resume_checkpoint(state: dict) -> dict | None:
    for item in reversed(state.get("checkpoints", [])):
        if item.get("status") == "resumable":
            return copy.deepcopy(item)
    return None


def resume_from_checkpoint(state: dict) -> dict:
    for item in reversed(state.get("checkpoints", [])):
        if item.get("status") == "resumable":
            result = copy.deepcopy(item)
            item["status"] = "consumed"
            state["status"] = "in_progress"
            state["stop_reason"] = None
            state.setdefault("history", []).append({
                "timestamp": now_iso(), "action": "checkpoint_resumed",
                "checkpoint_id": item["checkpoint_id"],
            })
            return result
    raise InvestigationError("NO_RESUMABLE_CHECKPOINT", "No resumable checkpoint is available")


class InvestigationStore:
    """Atomic optimistic-concurrency JSON store for one investigation."""

    def __init__(self, path: str | Path, actor: str):
        self.path = Path(path)
        self.actor = actor

    def load(self) -> dict:
        try:
            with self.path.open("r", encoding="utf-8-sig") as handle:
                value = json.load(handle)
        except FileNotFoundError as exc:
            raise InvestigationError("STATE_NOT_FOUND", f"Investigation state not found: {self.path}") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise InvestigationError("INVALID_STATE", f"Cannot read investigation state: {exc}") from exc
        if not isinstance(value, dict) or value.get("schema_version") != STATE_VERSION:
            raise InvestigationError("INVALID_STATE_VERSION", "Investigation state must be version 2.0")
        return value

    def save(self, state: dict, expected_revision: int | None = None) -> dict:
        current_revision = -1
        if self.path.exists():
            current_revision = int(self.load().get("revision", -1))
        if expected_revision is not None and expected_revision != current_revision:
            raise RevisionConflict(expected_revision, current_revision)
        value = copy.deepcopy(state)
        if value.get("schema_version") != STATE_VERSION:
            raise InvestigationError("INVALID_STATE_VERSION", "Investigation state must be version 2.0")
        value["revision"] = max(current_revision, int(value.get("revision", 0))) + 1
        value["updated_at"] = now_iso()
        value.setdefault("history", []).append({
            "timestamp": value["updated_at"], "actor": self.actor,
            "action": "state_saved", "revision": value["revision"],
        })
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
        try:
            with tmp.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(value, handle, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        finally:
            tmp.unlink(missing_ok=True)
        state.clear()
        state.update(copy.deepcopy(value))
        return value
