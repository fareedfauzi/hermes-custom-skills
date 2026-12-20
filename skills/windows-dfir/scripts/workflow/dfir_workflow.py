#!/usr/bin/env python3
"""Phase 4H reusable investigation workflow engine for Windows DFIR.

Loads playbook orchestration metadata from playbooks/catalog.json, selects
playbooks by objective, plans/executes only validated automation, tracks
pending/completed/skipped/blocked steps, notes and hypotheses, supports resume
and pivots, and exposes bounded SQLite query/source retrieval.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
SKILL_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

from normalization.errors import NormalizationError  # noqa: E402
from normalization.ingest import resolve_case  # noqa: E402
from normalization.sqlite_store import aggregate, connect, query_records, verify_case  # noqa: E402
from normalization.util import CaseLock, ensure_inside, now_iso, read_json, write_json_atomic  # noqa: E402

DEFAULT_ROOT = r"D:\DFIR-Cases" if os.name == "nt" else os.environ.get("DFIR_CASE_ROOT", "/tmp/DFIR-Cases")
DEFAULT_CATALOG = SKILL_ROOT / "playbooks" / "catalog.json"
EXECUTOR = SCRIPTS_DIR / "execution" / "dfir_exec.py"
CASE_SCRIPT = SCRIPTS_DIR / "case-management" / "dfir_case.py"
INGESTER = SCRIPTS_DIR / "normalization" / "dfir_ingest.py"
INVESTIGATION_RE = re.compile(r"^INV-\d{8}-\d{6}-[a-f0-9]{6}$")
HYPOTHESIS_STATUSES = {"unverified_hypothesis", "supported_by_evidence", "refuted_by_evidence", "needs_more_evidence"}
STEP_STATUSES = {"pending", "completed", "skipped", "blocked", "running"}


class WorkflowError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 2, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}


def envelope_ok(result) -> dict:
    return {"ok": True, "result": result}


def envelope_error(exc: Exception) -> dict:
    if isinstance(exc, (WorkflowError, NormalizationError)):
        return {"ok": False, "error": {"code": exc.code, "message": exc.message, "details": getattr(exc, "details", {})}}
    return {"ok": False, "error": {"code": "UNEXPECTED_ERROR", "message": str(exc), "details": {}}}


def load_catalog(path: str | Path | None = None) -> dict:
    catalog_path = Path(path) if path else DEFAULT_CATALOG
    if not catalog_path.is_file():
        raise WorkflowError("CATALOG_NOT_FOUND", f"Playbook catalog not found: {catalog_path}", 4)
    catalog = read_json(catalog_path)
    if not isinstance(catalog.get("playbooks"), list) or len(catalog["playbooks"]) != catalog.get("playbook_count"):
        raise WorkflowError("INVALID_CATALOG", "Playbook catalog is malformed", 4)
    return catalog


def playbook_by_id(catalog: dict, playbook_id: str) -> dict:
    for item in catalog["playbooks"]:
        if item["id"] == playbook_id:
            return item
    raise WorkflowError("PLAYBOOK_NOT_FOUND", f"Unknown playbook: {playbook_id}")


class WorkflowLock:
    """Case-local workflow state lock (separate from normalization publication lock)."""

    def __init__(self, case_dir: Path, actor: str, stale_seconds: int = 1800):
        self.path = case_dir / ".workflow.lock"
        self.actor = actor
        self.stale_seconds = stale_seconds

    def __enter__(self):
        try:
            self.path.mkdir()
        except FileExistsError:
            try:
                stale = time.time() - self.path.stat().st_mtime > self.stale_seconds
            except OSError:
                stale = False
            if not stale:
                raise WorkflowError("WORKFLOW_LOCKED", f"Workflow state is locked: {self.path}", 5)
            shutil.rmtree(self.path, ignore_errors=True)
            try:
                self.path.mkdir()
            except FileExistsError as exc:
                raise WorkflowError("WORKFLOW_LOCKED", f"Workflow state is locked: {self.path}", 5) from exc
        write_json_atomic(self.path / "owner.json", {"pid": os.getpid(), "actor": self.actor, "started_at": now_iso()})
        return self

    def __exit__(self, exc_type, exc, tb):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


def make_investigation_id() -> str:
    return "INV-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def validate_investigation_id(value: str):
    if not value or not INVESTIGATION_RE.fullmatch(value):
        raise WorkflowError("INVALID_INVESTIGATION_ID", f"Invalid investigation ID: {value!r}")


def investigations_dir(case_dir: Path) -> Path:
    path = case_dir / "investigations"
    path.mkdir(parents=True, exist_ok=True)
    return ensure_inside(path, case_dir)


def state_path(case_dir: Path, investigation_id: str) -> Path:
    validate_investigation_id(investigation_id)
    path = investigations_dir(case_dir) / f"{investigation_id}.json"
    if path.is_symlink():
        raise WorkflowError("CASE_ISOLATION_VIOLATION", "Investigation state symlink is not accepted", 3)
    return path


def load_state(case_dir: Path, investigation_id: str) -> dict:
    path = state_path(case_dir, investigation_id)
    if not path.is_file():
        raise WorkflowError("INVESTIGATION_NOT_FOUND", f"Investigation not found: {investigation_id}")
    state = read_json(path)
    if state.get("case_id") != case_dir.name:
        raise WorkflowError("CASE_ISOLATION_VIOLATION", "Investigation case_id does not match case", 3)
    return state


def save_state(case_dir: Path, state: dict, actor: str):
    state["updated_at"] = now_iso()
    with WorkflowLock(case_dir, actor):
        write_json_atomic(state_path(case_dir, state["investigation_id"]), state)


def append_history(state: dict, action: str, details: dict | None = None):
    state.setdefault("history", []).append({"timestamp": now_iso(), "action": action, "details": details or {}})


def evidence_records(case_dir: Path, catalog: dict) -> list[dict]:
    records = []
    evidence_dir = case_dir / "evidence"
    if not evidence_dir.is_dir():
        return records
    classes = catalog.get("evidence_classes", {})
    for path in sorted(evidence_dir.glob("E-*.json")):
        try:
            rec = read_json(path)
        except Exception:
            continue
        names = []
        for key in ("name",):
            if rec.get(key):
                names.append(str(rec[key]))
        for key in ("source_path", "storage_path"):
            if rec.get(key):
                names.append(Path(str(rec[key])).name)
        lowered = [n.casefold() for n in names]
        matched_classes = []
        generic_types = {"file", "hive", "other"}
        for class_name, definition in classes.items():
            types = definition.get("types", [])
            patterns = [str(p).casefold() for p in definition.get("patterns", [])]
            specific_patterns = [p for p in patterns if p != "*"]
            non_generic_types = {t for t in types if t not in generic_types}
            type_match = rec.get("evidence_type") in types
            specific_type_match = rec.get("evidence_type") in non_generic_types
            pattern_match = any(fnmatch.fnmatchcase(name, pattern) for name in lowered for pattern in specific_patterns)
            if specific_patterns:
                matched = specific_type_match or (pattern_match and (type_match or not types))
            else:
                matched = type_match
            if matched:
                matched_classes.append(class_name)
        records.append({
            "evidence_id": rec.get("evidence_id"), "name": rec.get("name"),
            "evidence_type": rec.get("evidence_type"), "sha256": rec.get("sha256"),
            "source_path": rec.get("source_path"), "integrity_status": rec.get("integrity_status"),
            "derived": bool(rec.get("derived_from")), "classes": matched_classes,
        })
    return records


def inventory_snapshot(records: list[dict], catalog: dict) -> dict:
    present = {}
    for rec in records:
        if rec["derived"]:
            continue
        for cls in rec["classes"]:
            present.setdefault(cls, []).append(rec["evidence_id"])
    return {
        "evidence": records,
        "present_classes": {k: sorted(v) for k, v in sorted(present.items())},
        "derived_evidence_ids": [r["evidence_id"] for r in records if r["derived"]],
    }


def evidence_for_class(records: list[dict], evidence_class: str, *, include_derived: bool = False) -> list[dict]:
    return [r for r in records if evidence_class in r["classes"] and (include_derived or not r["derived"])]


def match_playbooks(objective: str, catalog: dict, top: int = 5) -> list[dict]:
    text = " ".join(str(objective or "").lower().split())
    scored = []
    for pb in catalog["playbooks"]:
        score = 0
        reasons = []
        if text and text == str(pb.get("sample_objective", "")).lower():
            score += 50
            reasons.append("sample_objective")
        for kw in pb.get("routing_keywords", []):
            k = str(kw).lower().strip()
            if k and k in text:
                weight = max(2, 2 * len(k.split()))
                if len(k) >= 8:
                    weight += 1
                score += weight
                reasons.append(k)
        title_tokens = [w for w in re.findall(r"[a-z0-9]+", pb["title"].lower()) if len(w) > 3]
        for tok in title_tokens:
            if tok in text:
                score += 1
        if score:
            scored.append({"playbook_id": pb["id"], "number": pb["number"], "title": pb["title"],
                           "score": score, "reasons": reasons, "automation_status": pb["automation_status"]})
    scored.sort(key=lambda x: (-x["score"], x["number"]))
    return scored[:max(1, min(top, 26))]


# --------------------------- condition evaluation ---------------------------
_TOKEN_RE = re.compile(r"\(|\)|\b(?:and|or|not)\b|[^\s()]+")


def _eval_condition(expr: str, context: dict) -> bool:
    tokens = _TOKEN_RE.findall(str(expr or "always"))
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else ""

    def take():
        nonlocal pos
        tok = tokens[pos] if pos < len(tokens) else ""
        pos += 1
        return tok

    def parse_or():
        value = parse_and()
        while peek() == "or":
            take()
            value = parse_and() or value
        return value

    def parse_and():
        value = parse_not()
        while peek() == "and":
            take()
            value = parse_not() and value
        return value

    def parse_not():
        if peek() == "not":
            take()
            return not parse_not()
        return parse_primary()

    def parse_primary():
        tok = take()
        if tok == "(":
            value = parse_or()
            if take() != ")":
                raise WorkflowError("INVALID_CONDITION", f"Unbalanced condition: {expr}", 4)
            return value
        if tok == "":
            raise WorkflowError("INVALID_CONDITION", "Empty condition token", 4)
        return eval_atom(tok)

    def eval_atom(atom: str) -> bool:
        if atom == "always":
            return True
        if atom == "has_detections":
            return bool(context.get("counts", {}).get("detections", 0) > 0)
        if atom == "has_records":
            return bool(context.get("counts", {}).get("latest", 0) > 0)
        if atom.startswith("evidence_present:"):
            cls = atom.split(":", 1)[1]
            return bool(context.get("present_classes", {}).get(cls))
        if atom.startswith("evidence_missing:"):
            cls = atom.split(":", 1)[1]
            return not context.get("present_classes", {}).get(cls)
        if atom.startswith("step_completed:"):
            sid = atom.split(":", 1)[1]
            return context.get("steps", {}).get(sid, {}).get("status") == "completed"
        if atom.startswith("step_status:"):
            parts = atom.split(":")
            if len(parts) != 3:
                raise WorkflowError("INVALID_CONDITION", f"Invalid step_status atom: {atom}", 4)
            return context.get("steps", {}).get(parts[1], {}).get("status") == parts[2]
        raise WorkflowError("INVALID_CONDITION", f"Unknown condition atom: {atom}", 4)

    value = parse_or()
    if pos != len(tokens):
        raise WorkflowError("INVALID_CONDITION", f"Unexpected condition token: {tokens[pos]}", 4)
    return bool(value)


# ------------------------------- execution ---------------------------------
def _validate_automated_tool(tool_id: str) -> None:
    try:
        from parsers.registry import REGISTRY
    except Exception as exc:
        raise WorkflowError("PARSER_REGISTRY_UNAVAILABLE", f"Parser registry unavailable: {exc}", 4) from exc
    reg = REGISTRY.get(tool_id)
    if reg is None:
        raise WorkflowError("TOOL_NOT_SUPPORTED", f"Tool is not in the parser registry: {tool_id}", 4)
    if reg.support_status != "supported" or reg.validation_status != "fixture_validated":
        code = "PARSER_UNSUPPORTED_OPAQUE" if reg.support_status == "unsupported_opaque" else "PARSER_NOT_FIXTURE_VALIDATED"
        raise WorkflowError(code, f"Tool has no fixture-validated event parser: {tool_id}", 4)
    catalog_path = SCRIPTS_DIR / "execution" / "tool_catalog.json"
    if not catalog_path.is_file():
        raise WorkflowError("EXECUTION_CATALOG_UNAVAILABLE", "Execution tool_catalog.json is unavailable", 4)
    exec_catalog = read_json(catalog_path)
    entry = next((t for t in exec_catalog.get("tools", []) if t.get("tool_id") == tool_id), None)
    if not entry:
        raise WorkflowError("TOOL_NOT_SUPPORTED", f"Tool is not in execution catalog: {tool_id}", 4)
    if entry.get("manual_only"):
        raise WorkflowError("MANUAL_ONLY", f"Tool is MANUAL_ONLY and cannot be auto-executed: {tool_id}", 2)
    if entry.get("execution_status") != "PROCESSING_VALIDATED" or not entry.get("adapter_available"):
        code = "ADAPTER_NOT_PROCESSING_VALIDATED" if entry.get("adapter_available") else "ADAPTER_NOT_IMPLEMENTED"
        raise WorkflowError(code, f"Tool is not processing-validated: {tool_id} ({entry.get('execution_status')})", 4)


def _existing_runs(case_dir: Path) -> list[dict]:
    jobs = []
    runs_dir = case_dir / "execution" / "runs"
    if not runs_dir.is_dir():
        return jobs
    for jp in sorted(runs_dir.glob("R-*/job.json")):
        try:
            job = read_json(jp)
        except Exception:
            continue
        jobs.append(job)
    return jobs


def _find_existing_run(case_dir: Path, tool_id: str, evidence_id: str, options: dict) -> dict | None:
    matches = []
    for job in _existing_runs(case_dir):
        if job.get("phase") != "finished" or job.get("status") != "succeeded":
            continue
        if job.get("tool_id") != tool_id:
            continue
        if evidence_id not in (job.get("evidence_ids") or []):
            continue
        job_opts = (job.get("request") or {}).get("options") or {}
        if job_opts != (options or {}):
            continue
        matches.append(job)
    if not matches:
        return None
    matches.sort(key=lambda j: str(j.get("finished_at") or j.get("updated_at") or j.get("run_id")), reverse=True)
    return matches[0]


def _find_ingestion(case_dir: Path, run_id: str) -> dict | None:
    db_path = case_dir / "parsed" / "case.sqlite3"
    if not db_path.is_file():
        return None
    conn = None
    try:
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        row = conn.execute("""SELECT * FROM ingestions WHERE run_id=? AND status='succeeded'
                              ORDER BY ended_at DESC, ingestion_id DESC LIMIT 1""", (run_id,)).fetchone()
        return dict(row) if row else None
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()


def _parse_json_output(text: str) -> dict:
    text = (text or "").strip()
    if not text:
        return {}
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else {"value": value}
    except json.JSONDecodeError:
        for idx in [i for i, c in enumerate(text) if c == "{"]:
            try:
                value = json.loads(text[idx:])
                if isinstance(value, dict):
                    return value
            except Exception:
                continue
    return {"raw_output": text[-2000:]}


def _run_subprocess(cmd: list[str], timeout: int = 900) -> tuple[int, dict]:
    try:
        proc = subprocess.run([str(x) for x in cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, {"ok": False, "error": {"code": "SUBPROCESS_TIMEOUT", "message": "subprocess timed out"}}
    except OSError as exc:
        return 1, {"ok": False, "error": {"code": "SUBPROCESS_FAILED", "message": str(exc)}}
    return proc.returncode, _parse_json_output(proc.stdout)


def _execute_tool(root: Path, case_id: str, case_dir: Path, step: dict, evidence_id: str, actor: str,
                  existing_run: dict | None, execute: bool) -> dict:
    """Return {'status':..., 'run':..., 'ingestion':..., ...} without mutating step state."""
    tool_id = step["tool_id"]
    options = step.get("options") or {}
    _validate_automated_tool(tool_id)
    if existing_run:
        run_id = existing_run["run_id"]
        ingestion = _find_ingestion(case_dir, run_id)
        if ingestion:
            return {"status": "completed", "reused": True, "run_id": run_id, "ingestion_id": ingestion["ingestion_id"],
                    "record_count": ingestion.get("record_count"), "ingestion_status": ingestion.get("status")}
        if not execute:
            return {"status": "pending", "reused": True, "run_id": run_id, "action": "INGEST_EXISTING_RUN",
                    "detail": "finished execution run exists but has no successful normalized ingestion"}
        rc, ing_resp = _run_subprocess([sys.executable, INGESTER, "--root", root, "ingest-run",
                                        "--case-id", case_id, "--run-id", run_id], 600)
        if rc != 0 or not ing_resp.get("ok"):
            err = ing_resp.get("error", {})
            return {"status": "blocked", "reused": True, "run_id": run_id, "error_code": err.get("code", "INGESTION_FAILED"),
                    "error_message": err.get("message", f"ingestion failed rc={rc}")}
        res = ing_resp.get("result", {})
        return {"status": "completed", "reused": True, "run_id": run_id,
                "ingestion_id": res.get("ingestion_id") or (res.get("ingestion") or {}).get("ingestion_id"),
                "record_count": res.get("record_count") or (res.get("ingestion") or {}).get("record_count")}
    if not execute:
        return {"status": "pending", "reused": False, "action": "RUN_TOOL",
                "planned": {"tool_id": tool_id, "evidence_id": evidence_id, "options": options}}
    cmd = [sys.executable, EXECUTOR, "--root", root, "--actor", actor, "--case-script", CASE_SCRIPT,
           "run", "--case-id", case_id, "--evidence-id", evidence_id, "--tool", tool_id]
    for key, value in sorted(options.items()):
        if isinstance(value, bool):
            value = "true" if value else "false"
        cmd += ["--option", f"{key}={value}"]
    rc, run_resp = _run_subprocess(cmd, 900)
    job = run_resp.get("job") or {}
    if rc != 0 or not run_resp.get("ok") or job.get("status") != "succeeded" or job.get("phase") != "finished":
        err = run_resp.get("error", {})
        return {"status": "blocked", "error_code": err.get("code") or job.get("error_code") or "EXECUTION_FAILED",
                "error_message": err.get("message") or job.get("error_message") or f"runner failed rc={rc}",
                "run_id": job.get("run_id")}
    run_id = job["run_id"]
    rc2, ing_resp = _run_subprocess([sys.executable, INGESTER, "--root", root, "ingest-run",
                                     "--case-id", case_id, "--run-id", run_id], 600)
    if rc2 != 0 or not ing_resp.get("ok"):
        err = ing_resp.get("error", {})
        return {"status": "blocked", "run_id": run_id, "error_code": err.get("code", "PARSER_FAILED"),
                "error_message": err.get("message", f"ingestion failed rc={rc2}")}
    res = ing_resp.get("result", {})
    return {"status": "completed", "reused": False, "run_id": run_id,
            "ingestion_id": res.get("ingestion_id") or (res.get("ingestion") or {}).get("ingestion_id"),
            "record_count": res.get("record_count") or (res.get("ingestion") or {}).get("record_count")}


def _database_counts(case_dir: Path, cache: dict) -> dict:
    if "counts" in cache:
        return cache["counts"]
    db_path = case_dir / "parsed" / "case.sqlite3"
    counts = {"latest": 0, "detections": 0, "windows-events": 0, "execution": 0, "browser": 0, "network": 0, "registry": 0, "filesystem": 0, "timeline": 0}
    if db_path.is_file():
        conn = None
        try:
            conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
            conn.execute("PRAGMA query_only=ON")
            for name, view in [("latest", "v_latest_records"), ("detections", "v_detections"), ("windows-events", "v_windows_events"),
                               ("execution", "v_execution_artifacts"), ("browser", "v_browser"), ("network", "v_network"),
                               ("registry", "v_registry"), ("filesystem", "v_filesystem"), ("timeline", "v_timeline")]:
                try:
                    counts[name] = int(conn.execute(f"SELECT COUNT(*) FROM {view}").fetchone()[0])
                except sqlite3.Error:
                    counts[name] = 0
        except sqlite3.Error:
            pass
        finally:
            if conn is not None:
                conn.close()
    cache["counts"] = counts
    return counts


def _query_step(case_dir: Path, case_id: str, step: dict) -> dict:
    db_path = case_dir / "parsed" / "case.sqlite3"
    if not db_path.is_file():
        raise WorkflowError("NO_NORMALIZED_DATABASE", "No normalized SQLite database for this case", 3)
    conn = connect(db_path, readonly=True)
    try:
        verify_case(conn, case_id)
        if step["operation"] == "aggregate":
            result = aggregate(conn, step["view"], step["group_by"], step.get("filters") or [], int(step["limit"]))
            return {"operation": "aggregate", "view": step["view"], "group_by": step["group_by"],
                    "group_count": len(result.get("groups", [])), "groups": result.get("groups", [])}
        result = query_records(conn, step["view"], step.get("filters") or [], int(step["limit"]), None,
                               "primary_timestamp_utc", False)
        records = result.get("records", [])
        sample = []
        for row in records[:3]:
            sample.append({k: row.get(k) for k in ("record_id", "ingestion_id", "record_type", "record_subtype",
                                                  "evidence_status", "primary_timestamp_utc", "time_quality",
                                                  "hostname", "summary")})
        return {"operation": "query", "view": step["view"], "count": len(records),
                "next_cursor": result.get("next_cursor"), "sample_records": sample,
                "record_ids": [r.get("record_id") for r in records[:5]]}
    finally:
        conn.close()


def _summarize_step_state(state: dict) -> dict:
    by_status = {}
    for st in state["steps"]:
        by_status.setdefault(st["status"], []).append(st["id"])
    required_blocked = [st["id"] for st in state["steps"] if st.get("required") and st["status"] == "blocked"]
    required_pending = [st["id"] for st in state["steps"] if st.get("required") and st["status"] == "pending"]
    required_skipped = [st["id"] for st in state["steps"] if st.get("required") and st["status"] == "skipped"]
    manual_pending = [st["id"] for st in state["steps"] if st["kind"] == "manual" and st["status"] == "pending"]
    required_completed = [st["id"] for st in state["steps"] if st.get("required") and st["status"] == "completed"]
    missing_required_classes = list((state.get("availability") or {}).get("missing_required_classes") or [])
    non_manual = [st for st in state["steps"] if st["kind"] != "manual"]
    automated_blocked = [st["id"] for st in non_manual if st["status"] == "blocked"]
    automated_pending = [st["id"] for st in non_manual if st["status"] == "pending"]
    if required_blocked or required_skipped or missing_required_classes:
        state["status"] = "partial" if required_completed else "blocked"
    elif required_pending:
        state["status"] = "in_progress"
    elif automated_blocked:
        state["status"] = "partial"
    elif automated_pending:
        state["status"] = "in_progress"
    elif non_manual:
        state["status"] = "completed"
    else:
        state["status"] = "in_progress"
    state["completion"] = {
        "required_completed": required_completed,
        "required_completed_or_skipped": required_completed + required_skipped,
        "required_skipped": required_skipped,
        "missing_required_classes": missing_required_classes,
        "required_pending": required_pending,
        "required_blocked": required_blocked,
        "automated_blocked": automated_blocked,
        "automated_pending": automated_pending,
        "manual_pending": manual_pending,
        "blocked_steps": [st["id"] for st in state["steps"] if st["status"] == "blocked"],
        "step_status_counts": {k: len(v) for k, v in sorted(by_status.items())},
        "manual_pending_is_not_completed_analysis": True,
    }
    return state["completion"]


def _run_steps(root: Path, case_dir: Path, case_id: str, catalog: dict, pb: dict, state: dict, execute: bool, actor: str):
    cache = {}
    records = evidence_records(case_dir, catalog)
    inv = inventory_snapshot(records, catalog)
    state["evidence_inventory"] = inv["evidence"]
    present = inv["present_classes"]
    state["availability"] = {
        "present_classes": present,
        "missing_required_classes": [c for c in pb.get("required_evidence_classes", []) if not present.get(c)],
        "missing_optional_classes": [c for c in pb.get("optional_evidence_classes", []) if not present.get(c)],
        "derived_evidence_ids": inv["derived_evidence_ids"],
    }
    context_base = {"present_classes": present}

    for step in state["steps"]:
        if step["status"] in ("completed", "skipped"):
            continue
        if step["status"] == "running":
            step["status"] = "pending"
            step["recovered_after_interruption"] = True
            append_history(state, "step_recovered", {"step_id": step["id"]})
            save_state(case_dir, state, actor)
        context = {**context_base, "steps": {s["id"]: s for s in state["steps"]},
                   "counts": _database_counts(case_dir, cache)}
        try:
            cond = _eval_condition(step.get("when", "always"), context)
        except WorkflowError as exc:
            step["status"] = "blocked"
            step["error_code"] = exc.code
            step["error_message"] = exc.message
            step["updated_at"] = now_iso()
            save_state(case_dir, state, actor)
            continue
        step["condition_result"] = cond
        if not cond:
            step["status"] = "skipped"
            step["reason"] = "CONDITION_FALSE"
            step["updated_at"] = now_iso()
            append_history(state, "step_skipped", {"step_id": step["id"], "reason": "CONDITION_FALSE"})
            save_state(case_dir, state, actor)
            continue
        if step["kind"] == "manual":
            step["manual_required"] = True
            step["updated_at"] = now_iso()
            continue
        if step["kind"] == "blocked":
            step["status"] = "blocked"
            step["error_code"] = step.get("reason") or "BLOCKED"
            step["error_message"] = step.get("detail") or "Blocked capability"
            step["updated_at"] = now_iso()
            append_history(state, "step_blocked", {"step_id": step["id"], "code": step["error_code"]})
            save_state(case_dir, state, actor)
            continue
        if step["kind"] == "query":
            try:
                result = _query_step(case_dir, case_id, step)
                step["status"] = "completed"
                step["query_result"] = result
                step["error_code"] = None
                step["error_message"] = None
                append_history(state, "query_completed", {"step_id": step["id"], "view": step.get("view")})
            except (WorkflowError, NormalizationError, sqlite3.Error) as exc:
                step["status"] = "blocked"
                step["error_code"] = getattr(exc, "code", "QUERY_FAILED")
                step["error_message"] = str(exc)
                append_history(state, "query_blocked", {"step_id": step["id"], "code": step["error_code"]})
            step["updated_at"] = now_iso()
            save_state(case_dir, state, actor)
            continue
        if step["kind"] == "tool":
            try:
                _validate_automated_tool(step["tool_id"])
            except WorkflowError as exc:
                step["status"] = "blocked"
                step["error_code"] = exc.code
                step["error_message"] = exc.message
                step["updated_at"] = now_iso()
                append_history(state, "tool_blocked", {"step_id": step["id"], "code": exc.code})
                save_state(case_dir, state, actor)
                continue
            matches = evidence_for_class(records, step.get("evidence_class", "other"), include_derived=bool(step.get("include_derived")))
            if not matches:
                if not step.get("required"):
                    step["status"] = "skipped"
                    step["reason"] = "OPTIONAL_EVIDENCE_MISSING"
                else:
                    step["status"] = "blocked"
                    step["error_code"] = "MISSING_EVIDENCE"
                    step["error_message"] = f"No registered evidence matches class {step.get('evidence_class')}"
                step["updated_at"] = now_iso()
                append_history(state, "tool_no_evidence", {"step_id": step["id"], "class": step.get("evidence_class")})
                save_state(case_dir, state, actor)
                continue
            step["status"] = "running"
            step["runs"] = []
            step["updated_at"] = now_iso()
            append_history(state, "step_started", {"step_id": step["id"], "tool_id": step["tool_id"],
                                                   "evidence_ids": [m["evidence_id"] for m in matches], "execute": execute})
            save_state(case_dir, state, actor)
            all_completed = True
            any_blocked = False
            for ev in matches:
                existing = _find_existing_run(case_dir, step["tool_id"], ev["evidence_id"], step.get("options") or {})
                try:
                    res = _execute_tool(root, case_id, case_dir, step, ev["evidence_id"], actor, existing, execute)
                except WorkflowError as exc:
                    res = {"status": "blocked", "error_code": exc.code, "error_message": exc.message}
                except Exception as exc:
                    res = {"status": "blocked", "error_code": "TOOL_EXECUTION_ERROR", "error_message": str(exc)}
                run_entry = {"evidence_id": ev["evidence_id"], **res}
                if step["kind"] == "tool":
                    run_entry["tool_id"] = step["tool_id"]
                step["runs"].append(run_entry)
                if res.get("status") == "blocked":
                    any_blocked = True
                    all_completed = False
                elif res.get("status") != "completed":
                    all_completed = False
            step["updated_at"] = now_iso()
            if any_blocked:
                blocked_runs = [r for r in step["runs"] if r.get("status") == "blocked"]
                step["status"] = "blocked" if (step.get("required") or not all_completed) else "completed"
                if step["status"] == "blocked":
                    step["error_code"] = blocked_runs[0].get("error_code", "TOOL_BLOCKED")
                    step["error_message"] = blocked_runs[0].get("error_message", "tool step blocked")
            elif all_completed:
                step["status"] = "completed"
                step["reused"] = bool(step["runs"]) and all(r.get("reused") for r in step["runs"])
                step["error_code"] = None
                step["error_message"] = None
            else:
                step["status"] = "pending"
                step["reason"] = "PLANNED_NOT_EXECUTED"
                step["planned_actions"] = [r.get("planned") for r in step["runs"] if r.get("planned")]
            append_history(state, "step_finished", {"step_id": step["id"], "status": step["status"]})
            save_state(case_dir, state, actor)
    _summarize_step_state(state)
    save_state(case_dir, state, actor)
    return state


def _new_state(case_dir: Path, case_id: str, catalog: dict, pb: dict, objective: str, actor: str,
               parent_investigation_id: str | None = None, pivot_reason: str | None = None) -> dict:
    investigation_id = make_investigation_id()
    steps = []
    for st in pb["steps"]:
        entry = {
            "id": st["id"], "title": st["title"], "kind": st["kind"], "required": bool(st.get("required")),
            "when": st.get("when", "always"), "condition_result": None, "status": "pending",
            "updated_at": now_iso(), "runs": [], "manual_required": st["kind"] == "manual",
            "error_code": None, "error_message": None, "reused": False,
        }
        for key in ("tool_id", "options", "evidence_class", "manual_tool_id", "operation", "view",
                    "group_by", "filters", "limit", "reason", "detail", "note", "include_derived"):
            if key in st:
                entry[key] = st[key]
        steps.append(entry)
    state = {
        "schema_version": "1.0", "investigation_id": investigation_id, "case_id": case_id,
        "playbook_id": pb["id"], "playbook_number": pb["number"], "playbook_title": pb["title"],
        "objective": objective or pb.get("sample_objective", ""), "actor": actor,
        "status": "in_progress", "created_at": now_iso(), "updated_at": now_iso(),
        "parent_investigation_id": parent_investigation_id, "pivot_reason": pivot_reason,
        "evidence_inventory": [], "availability": {}, "steps": steps,
        "manual_recommendations": [
            {**m, "status": "pending_manual"} for m in pb.get("manual_recommendations", [])
        ],
        "pivots": pb.get("pivots", []), "pivots_taken": [],
        "notes": [], "hypotheses": [],
        "history": [{"timestamp": now_iso(), "action": "created",
                     "details": {"playbook_id": pb["id"], "parent_investigation_id": parent_investigation_id}}],
    }
    state["completion"] = _summarize_step_state(state)
    return state


# --------------------------------- commands --------------------------------
def cmd_catalog(args, catalog):
    items = []
    for pb in catalog["playbooks"]:
        items.append({"number": pb["number"], "id": pb["id"], "title": pb["title"],
                      "automation_status": pb["automation_status"], "category": pb["category"],
                      "step_count": len(pb["steps"]), "required_evidence_classes": pb["required_evidence_classes"]})
    return {"playbook_count": len(items), "status_definitions": catalog.get("status_definitions", {}),
            "playbooks": items}


def cmd_select(args, catalog):
    if args.playbook:
        pb = playbook_by_id(catalog, args.playbook)
        return {"selected": {"playbook_id": pb["id"], "title": pb["title"], "automation_status": pb["automation_status"]},
                "matches": [{"playbook_id": pb["id"], "score": None, "reasons": ["explicit"]}]}
    if not args.objective:
        raise WorkflowError("MISSING_OBJECTIVE", "Provide --objective or --playbook")
    matches = match_playbooks(args.objective, catalog, args.top)
    if not matches:
        raise WorkflowError("NO_MATCHING_PLAYBOOK", f"No playbook matched objective: {args.objective}")
    return {"selected": matches[0], "matches": matches}


def _case_root_context(root: Path, case_id: str) -> Path:
    try:
        return resolve_case(root, case_id)
    except NormalizationError as exc:
        raise WorkflowError(exc.code, exc.message, exc.exit_code) from exc


def cmd_start(args, catalog):
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    if args.playbook:
        pb = playbook_by_id(catalog, args.playbook)
    else:
        matches = match_playbooks(args.objective, catalog, 1)
        if not matches:
            raise WorkflowError("NO_MATCHING_PLAYBOOK", f"No playbook matched objective: {args.objective}")
        pb = playbook_by_id(catalog, matches[0]["playbook_id"])
    state = _new_state(case_dir, args.case_id, catalog, pb, args.objective or pb["sample_objective"], args.actor)
    save_state(case_dir, state, args.actor)
    state = _run_steps(root, case_dir, args.case_id, catalog, pb, state, bool(args.execute), args.actor)
    return {"investigation_id": state["investigation_id"], "case_id": state["case_id"],
            "playbook_id": state["playbook_id"], "status": state["status"],
            "execution_requested": bool(args.execute), "availability": state["availability"],
            "completion": state["completion"],
            "steps": [{"id": s["id"], "kind": s["kind"], "status": s["status"], "required": s["required"],
                       "error_code": s.get("error_code"), "reused": s.get("reused"),
                       "condition_result": s.get("condition_result")} for s in state["steps"]]}


def cmd_resume(args, catalog):
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    state = load_state(case_dir, args.investigation_id)
    pb = playbook_by_id(catalog, state["playbook_id"])
    state = _run_steps(root, case_dir, args.case_id, catalog, pb, state, bool(args.execute), args.actor)
    return {"investigation_id": state["investigation_id"], "status": state["status"],
            "execution_requested": bool(args.execute), "completion": state["completion"],
            "steps": [{"id": s["id"], "status": s["status"], "required": s["required"],
                       "error_code": s.get("error_code")} for s in state["steps"]]}


def cmd_status(args, catalog):
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    state = load_state(case_dir, args.investigation_id)
    return state


def cmd_list(args, catalog):
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    items = []
    for path in sorted((case_dir / "investigations").glob("INV-*.json")):
        try:
            state = read_json(path)
        except Exception:
            continue
        items.append({"investigation_id": state.get("investigation_id"), "playbook_id": state.get("playbook_id"),
                      "status": state.get("status"), "objective": state.get("objective"),
                      "created_at": state.get("created_at"), "updated_at": state.get("updated_at"),
                      "parent_investigation_id": state.get("parent_investigation_id")})
    return {"case_id": args.case_id, "count": len(items), "investigations": items}


def cmd_note_add(args, catalog):
    if not str(args.text or "").strip():
        raise WorkflowError("EMPTY_NOTE", "Note text must not be empty")
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    state = load_state(case_dir, args.investigation_id)
    note = {"note_id": f"N-{len(state.get('notes', [])) + 1:03d}", "timestamp": now_iso(),
            "actor": args.actor, "step_id": args.step_id, "text": str(args.text)[:4000]}
    state.setdefault("notes", []).append(note)
    append_history(state, "note_added", {"note_id": note["note_id"], "step_id": args.step_id})
    save_state(case_dir, state, args.actor)
    return {"investigation_id": state["investigation_id"], "note": note, "note_count": len(state["notes"])}


def cmd_hypothesis_add(args, catalog):
    status = args.status
    if status not in HYPOTHESIS_STATUSES:
        raise WorkflowError("INVALID_HYPOTHESIS_STATUS", f"Allowed statuses: {sorted(HYPOTHESIS_STATUSES)}")
    if not str(args.statement or "").strip():
        raise WorkflowError("EMPTY_HYPOTHESIS", "Hypothesis statement must not be empty")
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    state = load_state(case_dir, args.investigation_id)
    hid = f"H-{len(state.get('hypotheses', [])) + 1:03d}"
    hyp = {"hypothesis_id": hid, "statement": str(args.statement)[:2000], "status": status,
           "evidence_refs": list(args.evidence_ref or []), "alternatives": list(args.alternative or []),
           "created_at": now_iso(), "updated_at": now_iso(), "actor": args.actor}
    state.setdefault("hypotheses", []).append(hyp)
    append_history(state, "hypothesis_added", {"hypothesis_id": hid, "status": status})
    save_state(case_dir, state, args.actor)
    return {"investigation_id": state["investigation_id"], "hypothesis": hyp}


def cmd_hypothesis_update(args, catalog):
    if args.status not in HYPOTHESIS_STATUSES:
        raise WorkflowError("INVALID_HYPOTHESIS_STATUS", f"Allowed statuses: {sorted(HYPOTHESIS_STATUSES)}")
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    state = load_state(case_dir, args.investigation_id)
    hyp = next((h for h in state.get("hypotheses", []) if h.get("hypothesis_id") == args.hypothesis_id), None)
    if not hyp:
        raise WorkflowError("HYPOTHESIS_NOT_FOUND", f"Hypothesis not found: {args.hypothesis_id}")
    if args.status == "supported_by_evidence":
        refs = set(hyp.get("evidence_refs", [])) | set(args.add_evidence_ref or [])
        if len(refs) < 2:
            raise WorkflowError("CORROBORATION_REQUIRED",
                                "supported_by_evidence requires at least two independent evidence/source references (RR-004/RR-007)")
    hyp["status"] = args.status
    hyp["updated_at"] = now_iso()
    for ref in args.add_evidence_ref or []:
        if ref not in hyp.setdefault("evidence_refs", []):
            hyp["evidence_refs"].append(ref)
    if args.note:
        hyp.setdefault("notes", []).append({"timestamp": now_iso(), "actor": args.actor, "text": str(args.note)[:2000]})
    append_history(state, "hypothesis_updated", {"hypothesis_id": hyp["hypothesis_id"], "status": hyp["status"]})
    save_state(case_dir, state, args.actor)
    return {"investigation_id": state["investigation_id"], "hypothesis": hyp}


def cmd_pivot(args, catalog):
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    source = load_state(case_dir, args.investigation_id)
    source_pb = playbook_by_id(catalog, source["playbook_id"])
    related = {p["to_playbook"] for p in source_pb.get("pivots", [])}
    if args.to_playbook not in related:
        raise WorkflowError("NOT_RELATED_PLAYBOOK",
                            f"Playbook {args.to_playbook} is not a declared pivot from {source['playbook_id']}",
                            details={"allowed": sorted(related)})
    target_pb = playbook_by_id(catalog, args.to_playbook)
    objective = args.objective or f"Pivot from {source['playbook_id']}: {args.reason}"
    child = _new_state(case_dir, args.case_id, catalog, target_pb, objective, args.actor,
                       parent_investigation_id=source["investigation_id"], pivot_reason=args.reason)
    child["pivot_from_playbook"] = source["playbook_id"]
    save_state(case_dir, child, args.actor)
    source.setdefault("pivots_taken", []).append({"to_playbook": args.to_playbook, "reason": args.reason,
                                                  "investigation_id": child["investigation_id"], "timestamp": now_iso()})
    append_history(source, "pivot_created", {"to_playbook": args.to_playbook, "reason": args.reason,
                                             "child_investigation_id": child["investigation_id"]})
    save_state(case_dir, source, args.actor)
    if args.execute:
        child = _run_steps(root, case_dir, args.case_id, catalog, target_pb, child, True, args.actor)
    return {"parent_investigation_id": source["investigation_id"], "investigation_id": child["investigation_id"],
            "playbook_id": child["playbook_id"], "status": child["status"],
            "parent_playbook_id": source["playbook_id"], "pivot_reason": args.reason,
            "completion": child["completion"]}


def _bounded_excerpt_size(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= 8192:
        raise argparse.ArgumentTypeError("must be 1..8192")
    return number


def cmd_query(args, catalog):
    root = Path(args.root).expanduser()
    case_id = args.case_id
    try:
        case_dir = resolve_case(root, case_id)
    except NormalizationError as exc:
        raise WorkflowError(exc.code, exc.message, exc.exit_code) from exc
    db_path = case_dir / "parsed" / "case.sqlite3"
    if not db_path.is_file():
        raise WorkflowError("DATABASE_NOT_FOUND", f"No normalized database for case {case_id}", 3)
    filters = []
    for item in args.filter or []:
        try:
            obj = json.loads(item)
        except json.JSONDecodeError as exc:
            raise WorkflowError("INVALID_QUERY", f"--filter must be JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise WorkflowError("INVALID_QUERY", "--filter must be a JSON object")
        filters.append(obj)
    conn = connect(db_path, readonly=True)
    try:
        verify_case(conn, case_id)
        if args.aggregate:
            if not args.group_by:
                raise WorkflowError("INVALID_QUERY", "--group-by is required with --aggregate")
            result = aggregate(conn, args.view, args.group_by, filters, args.limit)
        else:
            result = query_records(conn, args.view, filters, args.limit, args.cursor, args.sort, args.descending)
        return result
    except NormalizationError as exc:
        raise WorkflowError(exc.code, exc.message, exc.exit_code) from exc
    finally:
        conn.close()


def cmd_source(args, catalog):
    root = Path(args.root).expanduser()
    try:
        case_dir = resolve_case(root, args.case_id)
        from normalization import dfir_ingest as ing_cli
        namespace = argparse.Namespace(root=str(root), case_id=args.case_id, record_id=args.record_id,
                                       ingestion_id=args.ingestion_id, excerpt=bool(args.excerpt),
                                       max_chars=args.max_chars)
        # cmd_source expects case_db already resolving; call directly to reuse validation/hash logic.
        saved_root = args.root
        try:
            return ing_cli.cmd_source(namespace)
        finally:
            args.root = saved_root
    except NormalizationError as exc:
        raise WorkflowError(exc.code, exc.message, exc.exit_code) from exc
    except WorkflowError:
        raise


def _phase4i_link(case_dir: Path, investigation_id: str | None, key: str, value: dict, actor: str):
    if not investigation_id:
        return
    state = load_state(case_dir, investigation_id)
    state.setdefault("phase4i", {})[key] = value
    append_history(state, f"phase4i_{key}", {"summary": value.get("summary", value)})
    save_state(case_dir, state, actor)


def cmd_phase4i_correlate(args, catalog):
    from correlation.engine import build_correlation
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    result = build_correlation(root, args.case_id, actor=args.actor)
    _phase4i_link(case_dir, getattr(args, "investigation_id", None), "correlation",
                  {"path": result["path"], "summary": result}, args.actor)
    return result


def cmd_phase4i_timeline_build(args, catalog):
    from correlation.timeline import build_timeline
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    result = build_timeline(root, args.case_id, actor=args.actor, tolerance_seconds=args.clock_tolerance)
    _phase4i_link(case_dir, getattr(args, "investigation_id", None), "timeline",
                  {"built_at": result["generated_at"], "summary": {k: result[k] for k in ("event_count", "timed_count", "untimed_count", "significant_count", "clock_discrepancy_count")}}, args.actor)
    return result


def cmd_phase4i_timeline_query(args, catalog):
    from correlation.timeline import query_timeline
    return query_timeline(args.root, args.case_id, limit=args.limit, cursor=args.cursor, order=args.order,
                          start=args.start, end=args.end, host=args.host, artifact=args.artifact,
                          record_type=args.record_type, event_id=args.event_id, entity_type=args.entity_type,
                          entity_value=args.entity_value, text=args.text, significant_only=args.significant_only,
                          include_untimed=args.include_untimed)


def cmd_phase4i_finding_add(args, catalog):
    from reporting.findings import add_finding
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    mitre = []
    for m in args.mitre or []:
        mitre.append(json.loads(m) if m.strip().startswith("{") else {"technique_id": m})
    result = add_finding(root, args.case_id, args.actor, {
        "title": args.title, "description": args.description, "status": args.status,
        "claim_scope": args.claim_scope, "severity": args.severity,
        "supporting_record_refs": list(args.record_id or []), "contradictory_record_refs": list(args.contradicting_record or []),
        "alternatives": list(args.alternative or []), "evidence_gaps": list(args.gap or []),
        "limitations": list(args.limitation or []), "recommended_actions": list(args.action or []),
        "mitre_mappings": mitre, "timeline_event_ids": list(args.timeline_event or []),
        "investigation_id": args.investigation_id, "workflow_hypothesis_id": args.workflow_hypothesis_id,
    })
    _phase4i_link(case_dir, args.investigation_id, "findings", {"last_finding_id": result["finding_id"], "status": result["status"]}, args.actor)
    return result


def cmd_phase4i_finding_promote(args, catalog):
    from reporting.findings import promote_finding
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    result = promote_finding(root, args.case_id, args.finding_id, args.actor, args.status, args.reviewer,
                             args.review_note, deterministic_fact=args.deterministic_fact,
                             deterministic_basis=args.deterministic_basis, rationale=args.rationale)
    _phase4i_link(case_dir, getattr(args, "investigation_id", None), "finding_promotions",
                  {"finding_id": result["finding_id"], "status": result["status"], "reviewer": args.reviewer}, args.actor)
    return result


def cmd_phase4i_report(args, catalog):
    from reporting.reporting import generate_report
    root = Path(args.root).expanduser()
    case_dir = _case_root_context(root, args.case_id)
    result = generate_report(root, args.case_id, args.actor, title=args.title,
                             formats=[x.strip() for x in args.formats.split(",") if x.strip()],
                             out_dir=args.out_dir, timeline_limit=args.timeline_limit,
                             timeline_csv_limit=args.timeline_csv_limit, findings_limit=args.findings_limit,
                             rebuild=args.rebuild)
    _phase4i_link(case_dir, getattr(args, "investigation_id", None), "reports",
                  {"last_report_id": result["report_id"], "directory": result["directory"]}, args.actor)
    return result


def cmd_phase4i_report_verify(args, catalog):
    from reporting.reporting import verify_report
    return verify_report(args.root, args.case_id, args.report)


def build_parser():
    parser = argparse.ArgumentParser(description="Windows DFIR Phase 4H investigation workflow engine")
    parser.add_argument("--root", default=DEFAULT_ROOT)
    parser.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    parser.add_argument("--actor", default="dfir_workflow")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("catalog"); p.add_argument("--playbook"); p.set_defaults(func=cmd_catalog)
    p = sub.add_parser("select"); p.add_argument("--objective"); p.add_argument("--playbook"); p.add_argument("--top", type=int, default=5); p.set_defaults(func=cmd_select)
    p = sub.add_parser("start"); p.add_argument("--case-id", required=True); p.add_argument("--playbook"); p.add_argument("--objective"); p.add_argument("--execute", action="store_true"); p.set_defaults(func=cmd_start)
    p = sub.add_parser("resume"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.add_argument("--execute", action="store_true"); p.set_defaults(func=cmd_resume)
    p = sub.add_parser("status"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.set_defaults(func=cmd_status)
    p = sub.add_parser("list"); p.add_argument("--case-id", required=True); p.set_defaults(func=cmd_list)
    p = sub.add_parser("note-add"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.add_argument("--text", required=True); p.add_argument("--step-id"); p.set_defaults(func=cmd_note_add)
    p = sub.add_parser("hypothesis-add"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.add_argument("--statement", required=True); p.add_argument("--status", default="unverified_hypothesis"); p.add_argument("--evidence-ref", action="append"); p.add_argument("--alternative", action="append"); p.set_defaults(func=cmd_hypothesis_add)
    p = sub.add_parser("hypothesis-update"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.add_argument("--hypothesis-id", required=True); p.add_argument("--status", required=True); p.add_argument("--add-evidence-ref", action="append"); p.add_argument("--note"); p.set_defaults(func=cmd_hypothesis_update)
    p = sub.add_parser("pivot"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id", required=True); p.add_argument("--to-playbook", required=True); p.add_argument("--reason", required=True); p.add_argument("--objective"); p.add_argument("--execute", action="store_true"); p.set_defaults(func=cmd_pivot)
    p = sub.add_parser("query"); p.add_argument("--case-id", required=True); p.add_argument("--view", default="latest"); p.add_argument("--filter", action="append", default=[]); p.add_argument("--limit", type=int, default=100); p.add_argument("--cursor"); p.add_argument("--sort", default="primary_timestamp_utc"); p.add_argument("--descending", action="store_true"); p.add_argument("--aggregate", action="store_true"); p.add_argument("--group-by"); p.set_defaults(func=cmd_query)
    p = sub.add_parser("source"); p.add_argument("--case-id", required=True); p.add_argument("--record-id", required=True); p.add_argument("--ingestion-id"); p.add_argument("--excerpt", action="store_true"); p.add_argument("--max-chars", type=_bounded_excerpt_size, default=2048); p.set_defaults(func=cmd_source)
    p = sub.add_parser("correlate"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id"); p.set_defaults(func=cmd_phase4i_correlate)
    p = sub.add_parser("timeline-build"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id"); p.add_argument("--clock-tolerance", type=float, default=2.0); p.set_defaults(func=cmd_phase4i_timeline_build)
    p = sub.add_parser("timeline-query"); p.add_argument("--case-id", required=True); p.add_argument("--start"); p.add_argument("--end"); p.add_argument("--host"); p.add_argument("--artifact"); p.add_argument("--record-type"); p.add_argument("--event-id"); p.add_argument("--entity-type"); p.add_argument("--entity-value"); p.add_argument("--text"); p.add_argument("--significant-only", action="store_true"); p.add_argument("--include-untimed", action="store_true"); p.add_argument("--limit", type=int, default=100); p.add_argument("--cursor"); p.add_argument("--order", choices=["asc", "desc"], default="asc"); p.set_defaults(func=cmd_phase4i_timeline_query)
    p = sub.add_parser("finding-add"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id"); p.add_argument("--title", required=True); p.add_argument("--description", required=True); p.add_argument("--status", choices=["observation", "hypothesis"], default="hypothesis"); p.add_argument("--claim-scope", default="narrow_technical_fact"); p.add_argument("--severity", default="info"); p.add_argument("--record-id", action="append", default=[]); p.add_argument("--contradicting-record", action="append", default=[]); p.add_argument("--alternative", action="append", default=[]); p.add_argument("--gap", action="append", default=[]); p.add_argument("--limitation", action="append", default=[]); p.add_argument("--action", action="append", default=[]); p.add_argument("--mitre", action="append", default=[]); p.add_argument("--timeline-event", action="append", default=[]); p.add_argument("--workflow-hypothesis-id"); p.set_defaults(func=cmd_phase4i_finding_add)
    p = sub.add_parser("finding-promote"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id"); p.add_argument("--finding-id", required=True); p.add_argument("--status", choices=["supported_finding", "confirmed_finding"], required=True); p.add_argument("--reviewer", required=True); p.add_argument("--review-note", required=True); p.add_argument("--deterministic-fact", action="store_true"); p.add_argument("--deterministic-basis"); p.add_argument("--rationale"); p.set_defaults(func=cmd_phase4i_finding_promote)
    p = sub.add_parser("report"); p.add_argument("--case-id", required=True); p.add_argument("--investigation-id"); p.add_argument("--title"); p.add_argument("--formats", default="md,json,csv"); p.add_argument("--out-dir"); p.add_argument("--timeline-limit", type=int, default=200); p.add_argument("--timeline-csv-limit", type=int, default=1000); p.add_argument("--findings-limit", type=int, default=200); p.add_argument("--rebuild", action="store_true"); p.set_defaults(func=cmd_phase4i_report)
    p = sub.add_parser("report-verify"); p.add_argument("--case-id", required=True); p.add_argument("report"); p.set_defaults(func=cmd_phase4i_report_verify)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        catalog = load_catalog(args.catalog)
        result = args.func(args, catalog)
        print(json.dumps(envelope_ok(result), indent=2, ensure_ascii=False))
        return 0
    except (WorkflowError, NormalizationError) as exc:
        print(json.dumps(envelope_error(exc), indent=2, ensure_ascii=False))
        return exc.exit_code
    except Exception as exc:
        if getattr(exc, "code", None) and getattr(exc, "message", None):
            print(json.dumps({"ok": False, "error": {"code": exc.code, "message": exc.message,
                                                     "details": getattr(exc, "details", {})}}, indent=2, ensure_ascii=False))
            return getattr(exc, "exit_code", 1)
        print(json.dumps(envelope_error(exc), indent=2, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
