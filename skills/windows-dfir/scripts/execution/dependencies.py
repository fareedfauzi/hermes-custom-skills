#!/usr/bin/env python3
"""Phase 5C dependency-aware execution graph helpers (stdlib only)."""
from __future__ import annotations


class DependencyGraphError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def validate_task_graph(tasks: list[dict]) -> list[str]:
    """Validate task ids/dependencies and return a deterministic topological order.

    Raises DependencyGraphError on duplicate ids, unknown dependencies, self/cyclic deps.
    """
    by_id = {}
    for task in tasks:
        tid = task.get("task_id")
        if not tid:
            raise DependencyGraphError("TASK_ID_MISSING", "Task is missing task_id")
        if tid in by_id:
            raise DependencyGraphError("TASK_ID_DUPLICATE", f"Duplicate task_id: {tid}")
        by_id[tid] = task
    for task in tasks:
        deps = task.get("depends_on") or []
        if not isinstance(deps, list):
            raise DependencyGraphError("INVALID_DEPENDENCY", f"{task['task_id']}: depends_on must be a list")
        for dep in deps:
            if dep not in by_id:
                raise DependencyGraphError("DEPENDENCY_UNKNOWN", f"{task['task_id']}: unknown dependency {dep!r}")
            if dep == task["task_id"]:
                raise DependencyGraphError("DEPENDENCY_CYCLE", f"Self-dependency: {dep}")
    # Deterministic DFS cycle detection with stable task order.
    state = {}  # 0 unvisited, 1 visiting, 2 done
    order = []

    def visit(tid: str, stack: list[str]):
        s = state.get(tid, 0)
        if s == 1:
            cycle = " -> ".join(stack + [tid])
            raise DependencyGraphError("DEPENDENCY_CYCLE", f"Circular dependency: {cycle}")
        if s == 2:
            return
        state[tid] = 1
        for dep in by_id[tid].get("depends_on") or []:
            visit(dep, stack + [tid])
        state[tid] = 2
        order.append(tid)

    for task in tasks:
        visit(task["task_id"], [])
    return order


def dependency_blockers(task: dict, by_id: dict[str, dict]) -> list[dict]:
    """Return dependency-block metadata for a task based on its upstream tasks."""
    blockers = []
    for dep in task.get("depends_on") or []:
        up = by_id.get(dep)
        if not up:
            blockers.append({"task_id": dep, "reason": "DEPENDENCY_UNKNOWN"})
            continue
        status = up.get("status")
        if status in ("failed", "partial", "dependency_blocked", "skipped_unsupported", "manual_required", "skipped_missing_evidence"):
            blockers.append({"task_id": dep, "reason": f"UPSTREAM_{str(status).upper()}",
                             "upstream_error_code": up.get("error_code"),
                             "upstream_error_message": up.get("error_message")})
        elif status not in ("completed", "completed_reused", "succeeded_with_records", "succeeded_zero_findings"):
            blockers.append({"task_id": dep, "reason": "UPSTREAM_NOT_TERMINAL",
                             "upstream_status": status})
    return blockers
