#!/usr/bin/env python3
"""Phase 5C comprehensive multi-tool profile orchestration (dependency-aware).

Runs all applicable processing-validated tools for an evidence class, preserving
each tool's raw outputs, ingestion/normalization, failures, versions, rules and
provenance. Supports explicit upstream/downstream dependencies, independent
failures, dependency-blocked status, resumable chains and configurable
sequential/parallel execution. Original findings are never removed/overwritten.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .common import (SCRIPTS_DIR, WorkspaceError, case_dir, make_job_id, now_iso, read_json, sha256_file,
                     write_json_atomic_safe)

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
from execution import adapters as adapter_mod  # noqa: E402
from execution import dependencies as dependency_mod  # noqa: E402
from parsers import registry as parser_registry  # noqa: E402

CATALOG = SCRIPTS_DIR / "execution" / "tool_catalog.json"
EXECUTOR = SCRIPTS_DIR / "execution" / "dfir_exec.py"
INGESTER = SCRIPTS_DIR / "normalization" / "dfir_ingest.py"
CASE_SCRIPT = SCRIPTS_DIR / "case-management" / "dfir_case.py"

PROFILES = {
    "evtx-comprehensive": {
        "evidence_class": "evtx",
        "tools": [
            {"tool_id": "evtxecmd"},
            {"tool_id": "hayabusa", "options": {"format": "jsonl"}},
            {"tool_id": "chainsaw"},
            {"tool_id": "apt-hunter"},
            {"tool_id": "zircolite", "options": {"ruleset": "rules_windows_merged.json", "timeline_scope": "detections"}},
            {"tool_id": "takajo", "depends_on": ["hayabusa"],
             "input_from": {"tool_id": "hayabusa", "relative_path": "hayabusa.jsonl"}},
        ],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 600, "min_free_mb": 256,
                            "concurrency_mode": "configurable_sequential_or_parallel"},
        "limitations": [
            "Zircolite processes raw EVTX independently with bundled Sigma rules; detected.json is retained raw/opaque and detections.csv is normalized.",
            "Takajo consumes Hayabusa's hayabusa.jsonl output; it is NOT treated as an independent raw-EVTX scanner. If Hayabusa fails or its JSONL artifact is missing, Takajo is explicitly dependency_blocked while unrelated scanners continue.",
            "Takajo offline post-processing analyses are retained independently from Hayabusa detections.",
        ],
    },
    "registry-comprehensive": {
        "evidence_class": "registry_hive",
        "tools": [{"tool_id": "recmd"}, {"tool_id": "regripper"}, {"tool_id": "rla"},
                  {"tool_id": "amcacheparser"}, {"tool_id": "appcompatcacheparser"},
                  {"tool_id": "juntei", "options": {"mode": "persistence"}}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 256},
        "limitations": ["Juntei persistence mode is tolerant of hive type; unsupported hive/check combinations fail independently and preserve other tool results."],
    },
    "prefetch-comprehensive": {
        "evidence_class": "prefetch",
        "tools": [{"tool_id": "pecmd"}, {"tool_id": "juntei", "options": {"mode": "prefetch"}}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": [],
    },
    "browser-comprehensive": {
        "evidence_class": "browser_profile",
        "tools": [{"tool_id": "sqlecmd"}, {"tool_id": "juntei", "options": {"mode": "browser"}},
                  {"tool_id": "hindsight", "options": {"format": "jsonl"}}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 256},
        "limitations": ["Hindsight expects a browser profile/collection directory; a bare History SQLite file may produce an isolated Hindsight failure while SQLECmd and Juntei outputs remain preserved."],
    },
    "memory-comprehensive": {
        "evidence_class": "memory_dump",
        "tools": [
            {"tool_id": "memprocfs", "options": {"forensic": "1"}},
            {"tool_id": "volatility-3", "task_key": "info", "options": {"plugin": "windows.info"}},
            {"tool_id": "volatility-3", "task_key": "pslist", "options": {"plugin": "windows.pslist"}},
            {"tool_id": "volatility-3", "task_key": "pstree", "options": {"plugin": "windows.pstree"}},
            {"tool_id": "volatility-3", "task_key": "cmdline", "options": {"plugin": "windows.cmdline"}},
            {"tool_id": "volatility-3", "task_key": "dlllist", "options": {"plugin": "windows.dlllist"}},
            {"tool_id": "volatility-3", "task_key": "modules", "options": {"plugin": "windows.modules"}},
            {"tool_id": "volatility-3", "task_key": "netscan", "options": {"plugin": "windows.netscan"}},
            {"tool_id": "volatility-3", "task_key": "svclist", "options": {"plugin": "windows.svclist"}},
            {"tool_id": "volatility-3", "task_key": "driverscan", "options": {"plugin": "windows.driverscan"}},
            {"tool_id": "volatility-3", "task_key": "handles", "options": {"plugin": "windows.handles"}},
            {"tool_id": "volatility-3", "task_key": "hivelist", "options": {"plugin": "windows.registry.hivelist"}},
        ],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 900, "min_free_mb": 1024},
        "limitations": ["MemProcFS and Volatility 3 run independently against the same memory image and retain separate raw/normalized outputs. Volatility uses the existing offline symbol cache at D:\\DFIR-Tools\\03-Memory-Analysis\\symbols with --offline. The default profile runs bounded core plugins; all-process malfind/vadinfo are available as explicit adapter options with pid scoping and are validated separately."],
    },
    "srum-comprehensive": {
        "evidence_class": "srum",
        "tools": [{"tool_id": "srumecmd"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": ["SrumECmd requires a benign SRUDB.dat fixture; CSV bundle tables are normalized generically while preserving each table's raw CSV."],
    },
    "wxt-comprehensive": {
        "evidence_class": "wxt",
        "tools": [{"tool_id": "wxtcmd"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": ["WxTCmd parses ActivitiesCache.db (Windows Timeline); Activity and PackageIDs CSV outputs are retained and normalized independently."],
    },
    "ole-comprehensive": {
        "evidence_class": "ole",
        "tools": [{"tool_id": "oledump"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": ["OLEDump JSON stream inventory is normalized; stream content bytes remain in raw/normalized attributes and are not interpreted."],
    },
    "mft-comprehensive": {
        "evidence_class": "mft",
        "tools": [{"tool_id": "mftecmd"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 256},
        "limitations": ["Other filesystem/USN candidates remain explicit Phase 5C backlog items."],
    },
    "pcap-comprehensive": {
        "evidence_class": "pcap",
        "tools": [{"tool_id": "tshark"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": [],
    },
    "archive-comprehensive": {
        "evidence_class": "archive",
        "tools": [{"tool_id": "7-zip"}],
        "unsupported": [],
        "resource_policy": {"max_parallel": 1, "max_task_timeout_seconds": 300, "min_free_mb": 128},
        "limitations": [],
    },
}
CLASS_TO_PROFILE = {
    "evtx": "evtx-comprehensive", "registry_hive": "registry-comprehensive",
    "prefetch": "prefetch-comprehensive", "mft": "mft-comprehensive",
    "pcap": "pcap-comprehensive", "archive": "archive-comprehensive",
    "browser_profile": "browser-comprehensive", "memory_dump": "memory-comprehensive",
    "srum": "srum-comprehensive", "wxt": "wxt-comprehensive", "ole": "ole-comprehensive",
}


def _catalog_by_id() -> dict:
    if not CATALOG.is_file():
        return {}
    data = json.loads(CATALOG.read_text(encoding="utf-8-sig"))
    return {t["tool_id"]: t for t in data.get("tools", [])}


def _tree_digest(path: Path, max_files: int = 3000) -> dict:
    """Cheap deterministic snapshot for rule/config dirs: content hash for files, tree manifest for dirs."""
    if not path.exists():
        return {"path": str(path), "exists": False, "digest": None}
    if path.is_file():
        return {"path": str(path), "exists": True, "kind": "file", "size_bytes": path.stat().st_size, "sha256": sha256_file(path)}
    items = []
    h = hashlib.sha256()
    count = 0
    for p in sorted(path.rglob("*")):
        if p.is_file():
            count += 1
            if count > max_files:
                break
            rel = str(p.relative_to(path)).replace("\\", "/")
            st = p.stat()
            line = f"{rel}|{st.st_size}|{int(st.st_mtime)}\n"
            h.update(line.encode("utf-8"))
            items.append(rel)
    return {"path": str(path), "exists": True, "kind": "directory", "file_count": count, "digest": h.hexdigest(), "truncated": count > max_files}


def tool_provenance(tool_id: str, catalog: dict | None = None) -> dict:
    cat = (catalog or _catalog_by_id()).get(tool_id, {})
    adapter = adapter_mod.get_adapter(tool_id) or {}
    exe, err = adapter_mod.resolve_executable(adapter) if adapter else (None, "no_adapter")
    executable = None
    if exe and Path(exe).is_file():
        try:
            executable = {"path": exe, "sha256": sha256_file(Path(exe)), "size_bytes": Path(exe).stat().st_size}
        except OSError:
            executable = {"path": exe, "sha256": None}
    deps = []
    for d in adapter.get("dependencies", []) or []:
        deps.append(_tree_digest(Path(d)) if not isinstance(d, dict) else d)
    return {"tool_id": tool_id, "display_name": adapter.get("display_name", tool_id),
            "tool_version": cat.get("inventory_version", ""), "execution_status": cat.get("execution_status"),
            "adapter_available": bool(adapter), "executable": executable, "executable_error": err,
            "rules_and_config_snapshot": deps, "options_schema": adapter.get("options", {})}


def _parser_validated(tool_id: str) -> tuple[bool, str | None]:
    reg = parser_registry.REGISTRY.get(tool_id)
    if reg is None:
        return False, "parser_not_registered"
    if reg.support_status != "supported" or reg.validation_status != "fixture_validated":
        return False, f"parser_{reg.validation_status}_{reg.support_status}"
    return True, None


def _normalize_tool_entry(entry) -> dict:
    if isinstance(entry, str):
        return {"tool_id": entry, "options": {}, "task_key": None}
    return {"tool_id": entry["tool_id"], "options": dict(entry.get("options") or {}),
            "depends_on": list(entry.get("depends_on") or []), "input_from": entry.get("input_from"),
            "task_key": entry.get("task_key")}


def plan_comprehensive(case_path: Path, case_id: str, evidence: dict, profile_name: str) -> dict:
    profile = PROFILES.get(profile_name)
    if not profile:
        raise WorkspaceError("UNKNOWN_PROFILE", f"Unknown comprehensive profile: {profile_name}", 2)
    catalog = _catalog_by_id()
    entries = [_normalize_tool_entry(e) for e in profile["tools"]]
    by_tool_task = {e["tool_id"]: f"{e['tool_id']}:{evidence['evidence_id']}" for e in entries}
    tasks = []
    used_task_ids = set()
    for idx, entry in enumerate(entries):
        tool_id = entry["tool_id"]
        if entry.get("task_key"):
            task_id = f"{tool_id}:{entry['task_key']}:{evidence['evidence_id']}"
        else:
            task_id = f"{tool_id}:{evidence['evidence_id']}"
        if task_id in used_task_ids:
            task_id = f"{tool_id}#{idx}:{evidence['evidence_id']}"
        used_task_ids.add(task_id)
        task = {"task_id": task_id, "tool_id": tool_id, "evidence_id": evidence["evidence_id"],
                "options": entry.get("options") or {}, "status": "pending", "required": False,
                "depends_on": [by_tool_task.get(d) or d for d in entry.get("depends_on", [])]}
        if entry.get("input_from"):
            ifd = entry["input_from"]
            task["input_from"] = {"tool_id": ifd.get("tool_id"), "relative_path": ifd.get("relative_path")}
            dep_tool_task = by_tool_task.get(ifd.get("tool_id"))
            if dep_tool_task and dep_tool_task not in task["depends_on"]:
                task["depends_on"].append(dep_tool_task)
        cat = catalog.get(tool_id)
        if not cat:
            task.update(status="skipped_unsupported", reason="tool_not_in_catalog")
            tasks.append(task); continue
        if cat.get("user_excluded") or cat.get("execution_status") == "USER_EXCLUDED":
            task.update(status="skipped_unsupported", reason="USER_EXCLUDED")
            tasks.append(task); continue
        if cat.get("manual_only"):
            task.update(status="manual_required", reason="MANUAL_ONLY")
            tasks.append(task); continue
        if cat.get("execution_status") != "PROCESSING_VALIDATED" or not cat.get("adapter_available"):
            task.update(status="skipped_unsupported", reason=f"adapter_status_{cat.get('execution_status')}_VALIDATION_REQUIRED")
            tasks.append(task); continue
        ok, perr = _parser_validated(tool_id)
        if not ok:
            task.update(status="skipped_unsupported", reason=perr)
            tasks.append(task); continue
        task["provenance"] = tool_provenance(tool_id, catalog)
        tasks.append(task)
    for u in profile.get("unsupported", []):
        tasks.append({"task_id": f"{u['tool_id']}:{evidence['evidence_id']}", "tool_id": u["tool_id"],
                      "evidence_id": evidence["evidence_id"], "options": {}, "status": "skipped_unsupported",
                      "reason": u["reason"], "required": False})
    try:
        order = dependency_mod.validate_task_graph(tasks)
    except dependency_mod.DependencyGraphError as exc:
        raise WorkspaceError(exc.code, exc.message, 2)
    return {"schema": "windows-dfir.comprehensive-job.v1", "job_id": make_job_id(), "case_id": case_id,
            "profile": profile_name, "evidence_class": profile["evidence_class"], "evidence_id": evidence["evidence_id"],
            "status": "pending", "created_at": now_iso(), "updated_at": now_iso(), "tasks": tasks,
            "dependency_order": order,
            "resource_policy": profile.get("resource_policy", {}), "limitations": profile.get("limitations", []),
            "execution_policy": {"sequential_by_default": True, "configurable_concurrency": True,
                                 "dependency_validation": True, "circular_dependency_prevention": True,
                                 "failure_isolation": "one tool failure/dependency blockage never stops unrelated tool tasks",
                                 "raw_output_preserved": True, "analytical_dedup_does_not_remove_records": True}}


def _existing_success(case_path: Path, tool_id: str, evidence_id: str, options: dict,
                      upstream_run_id: str | None = None, upstream_artifact: str | None = None) -> dict | None:
    matches = []
    runs = case_path / "execution" / "runs"
    if not runs.is_dir():
        return None
    for jp in sorted(runs.glob("R-*/job.json")):
        try:
            job = read_json(jp)
        except Exception:
            continue
        if job.get("status") != "succeeded" or job.get("phase") != "finished":
            continue
        if job.get("tool_id") != tool_id or evidence_id not in (job.get("evidence_ids") or []):
            continue
        if ((job.get("request") or {}).get("options") or {}) != (options or {}):
            continue
        req = job.get("request") or {}
        if upstream_run_id is not None and (req.get("upstream_run_id") != upstream_run_id or req.get("upstream_artifact") != upstream_artifact):
            continue
        if upstream_run_id is None and (req.get("upstream_run_id") or req.get("upstream_artifact")):
            continue
        matches.append(job)
    if not matches:
        return None
    matches.sort(key=lambda j: str(j.get("finished_at") or j.get("ended_at") or j.get("run_id")), reverse=True)
    return matches[0]


def _default_runner(root: Path, case_path: Path, case_id: str, task: dict, actor: str, timeout: int, min_free: int) -> dict:
    cmd = [sys.executable, str(EXECUTOR), "--root", str(root), "--actor", actor, "--case-script", str(CASE_SCRIPT),
           "run", "--case-id", case_id, "--evidence-id", task["evidence_id"], "--tool", task["tool_id"],
           "--timeout-seconds", str(timeout), "--min-free-mb", str(min_free), "--max-parallel", "1"]
    for k, v in sorted((task.get("options") or {}).items()):
        cmd += ["--option", f"{k}={v}"]
    if task.get("upstream_run_id") and task.get("upstream_artifact_relative_path"):
        cmd += ["--upstream-run-id", task["upstream_run_id"],
                "--upstream-artifact", task["upstream_artifact_relative_path"]]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 90)
    except subprocess.TimeoutExpired:
        return {"rc": 124, "job": {}, "stdout": "", "stderr": "runner timeout"}
    try:
        obj = json.loads(p.stdout)
    except Exception:
        obj = {"ok": False, "error": {"code": "BAD_RUNNER_JSON", "message": (p.stdout or p.stderr)[:500]}}
    return {"rc": p.returncode, "job": obj.get("job") or {}, "response": obj, "stderr": (p.stderr or "")[:500]}


def _default_ingest(root: Path, case_id: str, run_id: str) -> dict:
    cmd = [sys.executable, str(INGESTER), "--root", str(root), "ingest-run", "--case-id", case_id, "--run-id", run_id]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return {"rc": 124, "ok": False, "error": {"code": "INGEST_TIMEOUT", "message": "ingestion timed out"}}
    try:
        obj = json.loads(p.stdout)
    except Exception:
        obj = {"ok": False, "error": {"code": "BAD_INGEST_JSON", "message": (p.stdout or p.stderr)[:500]}}
    return {"rc": p.returncode, "ok": bool(obj.get("ok")), "result": obj.get("result", {}), "error": obj.get("error", {})}


def _task_artifact_from_outputs(outputs: list[dict], relative_path: str | None) -> str | None:
    for o in outputs or []:
        rp = str(o.get("relative_path", "")).replace("\\", "/")
        if relative_path:
            if rp == relative_path:
                return rp
        elif rp.endswith("hayabusa.jsonl"):
            return rp
    return None


def _ingest_record_count(res: dict):
    if "record_count" in res:
        return res.get("record_count", 0)
    ingestion = res.get("ingestion") or {}
    return ingestion.get("record_count", 0)


def _apply_reuse(task, root, case_id, case_path, existing, ingest_fn) -> None:
    run_id = existing["run_id"]
    task["raw_outputs"] = existing.get("outputs") or []
    ing = ingest_fn(root, case_id, run_id)
    task["started_at"] = task.get("started_at") or now_iso(); task["ended_at"] = now_iso()
    task["run_id"] = run_id
    task["tool_version"] = task.get("tool_version") or existing.get("tool_version") or (task.get("provenance") or {}).get("tool_version")
    if ing.get("ok"):
        res = ing.get("result", {})
        rc_count = _ingest_record_count(res)
        task["status"] = "completed_reused"
        task["result_class"] = "succeeded_with_records" if rc_count and rc_count > 0 else "succeeded_zero_findings"
        task["ingestion_id"] = res.get("ingestion_id") or (res.get("ingestion") or {}).get("ingestion_id")
        task["record_count"] = rc_count; task["reused"] = True; task["failure_class"] = None
    else:
        task["status"] = "partial"; task["result_class"] = "succeeded_raw_only"; task["reused"] = True
        task["failure_class"] = "parser_error"
        task["error_code"] = (ing.get("error") or {}).get("code")
        task["error_message"] = (ing.get("error") or {}).get("message")


def _process_task_result(task, rr, root, case_id, ingest_fn, started: float) -> None:
    duration = round(time.monotonic() - started, 3)
    jobdata = rr.get("job") or {}
    task["duration_seconds"] = duration
    task["run_id"] = jobdata.get("run_id")
    task["case_job_id"] = jobdata.get("case_job_id")
    task["tool_version"] = jobdata.get("tool_version") or (task.get("provenance") or {}).get("tool_version")
    task["exit_code"] = jobdata.get("exit_code")
    task["raw_outputs"] = jobdata.get("outputs") or []
    task["stdout_path"] = jobdata.get("stdout_path"); task["stderr_path"] = jobdata.get("stderr_path")
    task["error_code"] = jobdata.get("error_code") or (rr.get("response") or {}).get("error", {}).get("code")
    task["error_message"] = jobdata.get("error_message") or (rr.get("response") or {}).get("error", {}).get("message") or rr.get("stderr")
    task["input_provenance"] = jobdata.get("input_provenance")
    task["evidence_check"] = jobdata.get("evidence_check")
    task["ended_at"] = now_iso()
    if rr.get("rc") == 0 and jobdata.get("status") == "succeeded" and jobdata.get("phase") == "finished":
        ing = ingest_fn(root, case_id, task["run_id"])
        if ing.get("ok"):
            res = ing.get("result", {})
            rc_count = _ingest_record_count(res)
            task["status"] = "completed"
            task["result_class"] = "succeeded_with_records" if rc_count and rc_count > 0 else "succeeded_zero_findings"
            task["ingestion_id"] = res.get("ingestion_id") or (res.get("ingestion") or {}).get("ingestion_id")
            task["record_count"] = rc_count
            task["failure_class"] = None
        else:
            task["status"] = "partial"; task["result_class"] = "succeeded_raw_only"
            task["failure_class"] = "parser_error"
            task["error_code"] = (ing.get("error") or {}).get("code") or task.get("error_code")
            task["error_message"] = (ing.get("error") or {}).get("message") or task.get("error_message")
            task["ingestion_error"] = ing.get("error")
    elif rr.get("rc") in (124, 6) or jobdata.get("status") == "timed_out":
        task["status"] = "failed"; task["result_class"] = "failed"; task["failure_class"] = "timeout"
    else:
        task["status"] = "failed"; task["result_class"] = "failed"
        err_code = task.get("error_code") or ""
        if err_code == "DEPENDENCY_BLOCKED":
            task["failure_class"] = "dependency_blocked"
        elif err_code == "DEPENDENCY_ARTIFACT_MISSING":
            task["failure_class"] = "dependency_artifact_missing"
        elif err_code.startswith("DEPENDENCY") or err_code in ("INVALID_UPSTREAM_INPUT", "INVALID_UPSTREAM_ARTIFACT"):
            task["failure_class"] = "dependency"
        elif err_code in ("EVIDENCE_INTEGRITY_FAILED", "EVIDENCE_CHANGED_DURING_RUN"):
            task["failure_class"] = "integrity"
        else:
            task["failure_class"] = "tool_error"


def _run_one(root, case_path, case_id, task, actor, timeout, min_free, run_fn, ingest_fn):
    started = time.monotonic()
    try:
        rr = run_fn(root, case_path, case_id, task, actor, timeout, min_free)
    except Exception as exc:
        rr = {"rc": 1, "job": {}, "stderr": str(exc)}
    _process_task_result(task, rr, root, case_id, ingest_fn, started)


def run_comprehensive(root: Path, case_id: str, profile_name: str, evidence_id: str, actor: str = "hermes",
                      runner=None, ingester=None, resume_job: dict | None = None, retry_failed: bool = False,
                      max_parallel_override: int | None = None) -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    evp = case_path / "evidence" / f"{evidence_id}.json"
    if not evp.is_file():
        raise WorkspaceError("EVIDENCE_NOT_FOUND", f"Evidence not found: {evidence_id}", 2)
    evidence = read_json(evp)
    if evidence.get("case_id") != case_id:
        raise WorkspaceError("CASE_ISOLATION_VIOLATION", "Evidence belongs to another case", 3)
    if resume_job is None:
        job = plan_comprehensive(case_path, case_id, evidence, profile_name)
    else:
        job = resume_job
        job["updated_at"] = now_iso()
        try:
            job["dependency_order"] = dependency_mod.validate_task_graph(job["tasks"])
        except dependency_mod.DependencyGraphError as exc:
            raise WorkspaceError(exc.code, exc.message, 2)
    jobs_dir = case_path / "workspace" / "jobs"; jobs_dir.mkdir(parents=True, exist_ok=True)
    job_path = jobs_dir / f"{job['job_id']}.json"
    write_json_atomic_safe(job_path, job)
    policy = job.get("resource_policy") or {}
    timeout = int(policy.get("max_task_timeout_seconds", 300)); min_free = int(policy.get("min_free_mb", 256))
    max_parallel = int(max_parallel_override if max_parallel_override is not None else policy.get("max_parallel", 1))
    if max_parallel < 1 or max_parallel > 8:
        raise WorkspaceError("INVALID_MAX_PARALLEL", "max_parallel must be 1..8", 2)
    run_fn = runner or _default_runner
    ingest_fn = ingester or _default_ingest
    terminal_ok = ("completed", "completed_reused", "succeeded_with_records", "succeeded_zero_findings")
    skip_states = ("skipped_unsupported", "manual_required", "skipped_missing_evidence")

    def refresh_blocked(task, by_id):
        blockers = dependency_mod.dependency_blockers(task, by_id)
        if blockers:
            task["status"] = "dependency_blocked"
            task["result_class"] = "dependency_blocked"
            task["failure_class"] = "dependency_blocked"
            task["error_code"] = "DEPENDENCY_BLOCKED"
            task["error_message"] = "; ".join(f"{b['task_id']}:{b['reason']}" for b in blockers)
            task["blocked_by"] = blockers
            return True
        if task.get("status") == "dependency_blocked":
            task["status"] = "pending"
            for k in ("result_class", "failure_class", "error_code", "error_message", "blocked_by"):
                task.pop(k, None)
        return False

    while True:
        by_id = {t["task_id"]: t for t in job["tasks"]}
        ready = []
        for task in job["tasks"]:
            st = task.get("status")
            if st in terminal_ok or st in skip_states:
                continue
            if st in ("failed", "partial"):
                if not retry_failed:
                    continue
                task["retry_count"] = int(task.get("retry_count", 0)) + 1
                task["previous_failure"] = {"status": st, "failure_class": task.get("failure_class"),
                                            "error_code": task.get("error_code"), "error_message": task.get("error_message")}
                task["status"] = "pending"
            if st == "running":
                task["recovered_after_interruption"] = True
                task["status"] = "pending"
            if refresh_blocked(task, by_id):
                continue
            if task.get("status") != "pending":
                continue
            if task.get("input_from"):
                spec = task["input_from"]
                up_task = next((t for t in job["tasks"] if t.get("tool_id") == spec.get("tool_id")
                                and t.get("status") in terminal_ok), None)
                if up_task is None:
                    task["status"] = "dependency_blocked"; task["result_class"] = "dependency_blocked"
                    task["failure_class"] = "dependency_blocked"; task["error_code"] = "DEPENDENCY_BLOCKED"
                    task["error_message"] = f"upstream input task for {spec.get('tool_id')} is not completed"
                    task["blocked_by"] = [{"task_id": spec.get("tool_id"), "reason": "UPSTREAM_INPUT_UNAVAILABLE"}]
                    continue
                artifact = _task_artifact_from_outputs(up_task.get("raw_outputs") or [], spec.get("relative_path"))
                if not artifact or not up_task.get("run_id"):
                    task["status"] = "dependency_blocked"; task["result_class"] = "dependency_blocked"
                    task["failure_class"] = "dependency_artifact_missing"; task["error_code"] = "DEPENDENCY_ARTIFACT_MISSING"
                    task["error_message"] = f"upstream {spec.get('relative_path')} missing from {spec.get('tool_id')} output"
                    task["blocked_by"] = [{"task_id": up_task["task_id"], "reason": "UPSTREAM_ARTIFACT_MISSING"}]
                    continue
                task["upstream_run_id"] = up_task["run_id"]
                task["upstream_artifact_relative_path"] = artifact
                task["upstream_tool_id"] = spec.get("tool_id")
            existing = _existing_success(case_path, task["tool_id"], task["evidence_id"], task.get("options") or {},
                                         task.get("upstream_run_id"), task.get("upstream_artifact_relative_path"))
            if existing:
                _apply_reuse(task, root, case_id, case_path, existing, ingest_fn)
                job["updated_at"] = now_iso(); write_json_atomic_safe(job_path, job)
                continue
            ready.append(task)
        if not ready:
            break
        if max_parallel == 1 or len(ready) == 1:
            for task in ready:
                task["status"] = "running"; task["started_at"] = now_iso()
                job["status"] = "running"; job["updated_at"] = now_iso(); write_json_atomic_safe(job_path, job)
                _run_one(root, case_path, case_id, task, actor, timeout, min_free, run_fn, ingest_fn)
                job["updated_at"] = now_iso(); write_json_atomic_safe(job_path, job)
        else:
            batch = ready[:max_parallel]
            for task in batch:
                task["status"] = "running"; task["started_at"] = now_iso()
            job["status"] = "running"; job["updated_at"] = now_iso(); write_json_atomic_safe(job_path, job)
            with ThreadPoolExecutor(max_workers=max_parallel) as ex:
                futs = {ex.submit(_run_one, root, case_path, case_id, task, actor, timeout, min_free, run_fn, ingest_fn): task
                        for task in batch}
                for fut in as_completed(futs):
                    try:
                        fut.result()
                    except Exception as exc:
                        t = futs[fut]
                        t["status"] = "failed"; t["result_class"] = "failed"; t["failure_class"] = "tool_error"
                        t["error_message"] = str(exc)
                    job["updated_at"] = now_iso(); write_json_atomic_safe(job_path, job)
    by_id = {t["task_id"]: t for t in job["tasks"]}
    for task in job["tasks"]:
        if task.get("status") == "pending":
            blockers = dependency_mod.dependency_blockers(task, by_id)
            if blockers:
                task["status"] = "dependency_blocked"; task["result_class"] = "dependency_blocked"
                task["failure_class"] = "dependency_blocked"; task["error_code"] = "DEPENDENCY_BLOCKED"
                task["blocked_by"] = blockers
                task["error_message"] = "; ".join(f"{b['task_id']}:{b['reason']}" for b in blockers)
    counts = {"completed": 0, "partial": 0, "failed": 0, "skipped_unsupported": 0, "manual_required": 0,
              "skipped_missing_evidence": 0, "dependency_blocked": 0, "pending": 0}
    for t in job["tasks"]:
        st = t.get("status")
        if st in ("completed", "completed_reused"):
            counts["completed"] += 1
        elif st == "pending" or st == "running":
            counts["pending"] += 1
        elif st in counts:
            counts[st] += 1
    if counts["failed"] == 0 and counts["partial"] == 0 and counts["pending"] == 0 and counts["dependency_blocked"] == 0:
        job["status"] = "succeeded" if counts["completed"] > 0 else "skipped_unsupported"
    elif counts["completed"] > 0 or counts["partial"] > 0:
        job["status"] = "partial"
    elif counts["failed"] > 0:
        job["status"] = "failed"
    elif counts["dependency_blocked"] > 0:
        job["status"] = "failed"
    else:
        job["status"] = "skipped_unsupported"
    job["summary"] = {"counts": counts, "total_tasks": len(job["tasks"]),
                      "successful_execution_with_results": sum(1 for t in job["tasks"] if t.get("result_class") == "succeeded_with_records"),
                      "successful_execution_with_zero_findings": sum(1 for t in job["tasks"] if t.get("result_class") == "succeeded_zero_findings"),
                      "partial_execution": sum(1 for t in job["tasks"] if t.get("status") == "partial"),
                      "failed_execution": sum(1 for t in job["tasks"] if t.get("status") == "failed"),
                      "dependency_blocked": sum(1 for t in job["tasks"] if t.get("status") == "dependency_blocked"),
                      "unsupported_input_or_tool": sum(1 for t in job["tasks"] if t.get("status") == "skipped_unsupported"),
                      "manual_required": sum(1 for t in job["tasks"] if t.get("status") == "manual_required")}
    job["updated_at"] = now_iso(); job["completed_at"] = now_iso() if job["status"] != "running" else None
    write_json_atomic_safe(job_path, job)
    return {"ok": job["status"] in ("succeeded", "partial", "skipped_unsupported"), "job_id": job["job_id"], "status": job["status"],
            "job": job, "job_path": str(job_path.resolve())}


def resume_comprehensive(root: Path, case_id: str, job_id: str, actor: str = "hermes", retry_failed: bool = False,
                         runner=None, ingester=None) -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    if not job_id or ".." in job_id or any(c in job_id for c in '/\\:*?"<>|'):
        raise WorkspaceError("INVALID_JOB_ID", "Invalid job_id", 2)
    path = case_path / "workspace" / "jobs" / f"{job_id}.json"
    if not path.is_file():
        raise WorkspaceError("JOB_NOT_FOUND", f"Comprehensive job not found: {job_id}", 2)
    job = read_json(path)
    if job.get("case_id") != case_id:
        raise WorkspaceError("CASE_ISOLATION_VIOLATION", "Job belongs to another case", 3)
    return run_comprehensive(root, case_id, job.get("profile"), job.get("evidence_id"), actor, runner, ingester,
                             resume_job=job, retry_failed=retry_failed)
