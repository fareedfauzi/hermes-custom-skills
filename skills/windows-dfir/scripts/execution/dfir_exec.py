#!/usr/bin/env python3
"""dfir_exec.py — safe Windows DFIR tool execution framework (Phase 4F).

Standard library only. Runs on the Windows DFIR workstation, uses the Phase 4C
case/evidence manager for provenance, and executes only allowlisted adapters
from adapters.py. It never accepts a raw executable path, shell command or
free-form extra arguments.

Canonical script lives on Hermes; run on Windows directly or through
dfir_remote.py (dfir-pc SSH transport). Evidence and outputs remain on Windows.

Exit codes: 0 ok, 2 validation/policy, 3 integrity, 4 dependency/tool/path,
5 tool failed, 6 timeout, 7 cancelled, 8 interrupted/conflict, 1 unexpected.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapters as adapter_mod  # noqa: E402
import manual_tools as manual_tools_mod  # noqa: E402

SCHEMA_VERSION = "1.0"
CATALOG_PATH = HERE / "tool_catalog.json"
MANUAL_ONLY_PATH = HERE / "manual_only_tools.json"
DEFAULT_CASE_ROOT = r"D:\DFIR-Cases" if os.name == "nt" else os.environ.get("DFIR_CASE_ROOT", "/tmp/DFIR-Cases")
DEFAULT_CASE_SCRIPT = HERE.parent / "case-management" / "dfir_case.py"
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
EVIDENCE_ID_RE = re.compile(r"^E-\d{3,}$")
RUN_ID_RE = re.compile(r"^R-\d{8}-\d{6}-[a-f0-9]{6}$")
TERMINAL = {"succeeded", "failed", "timed_out", "cancelled", "interrupted"}
ACTIVE = {"queued", "running"}
MAX_TIMEOUT = 3600
MAX_PARALLEL = 8


class ExecError(Exception):
    def __init__(self, code, message, exit_code=2, extra=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.extra = extra or {}


class IntegrityError(ExecError):
    def __init__(self, message, extra=None):
        super().__init__("EVIDENCE_INTEGRITY_FAILED", message, 3, extra)


class DependencyError(ExecError):
    def __init__(self, message, extra=None):
        super().__init__("DEPENDENCY_OR_PATH_ERROR", message, 4, extra)


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256_file(path: Path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path):
    last = None
    for _ in range(40):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                return json.load(f)
        except PermissionError as e:
            last = e; time.sleep(0.05)
    raise last


def write_json_atomic(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    last = None
    for _ in range(80):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:
            last = e
            time.sleep(0.05)
    try:
        tmp.unlink(missing_ok=True)
    except Exception:
        pass
    raise last


def append_log(path: Path, msg: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(f"{now_iso()} {msg}\n")


def validate_id(kind, value):
    if kind == "case":
        if not value or not CASE_ID_RE.match(value) or ".." in value:
            raise ExecError("INVALID_CASE_ID", f"Invalid case ID: {value!r}")
    elif kind == "evidence":
        if not value or not EVIDENCE_ID_RE.match(value):
            raise ExecError("INVALID_EVIDENCE_ID", f"Invalid evidence ID: {value!r}")
    elif kind == "run":
        if not value or not RUN_ID_RE.match(value):
            raise ExecError("INVALID_RUN_ID", f"Invalid run ID: {value!r}")


def validate_abs_path(path_text, label="path", allow_spaces=True):
    """Validate an absolute Windows path without traversal/control chars/ADS."""
    if not path_text or not isinstance(path_text, str):
        raise ExecError("INVALID_PATH", f"{label} is empty or not a string")
    if any(ord(c) < 32 or ord(c) == 127 for c in path_text):
        raise ExecError("INVALID_PATH", f"{label} contains control characters")
    # Use ntpath-like parsing regardless of host for predictable Windows rules.
    import ntpath
    if not ntpath.isabs(path_text):
        raise ExecError("INVALID_PATH", f"{label} must be an absolute Windows path: {path_text!r}")
    # Reject ADS / alternate stream syntax (except drive colon).
    rest = path_text[2:] if len(path_text) >= 2 and path_text[1] == ":" else path_text
    if ":" in rest:
        raise ExecError("INVALID_PATH", f"{label} contains a colon/alternate-data-stream: {path_text!r}")
    parts = re.split(r"[\\/]+", rest)
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise ExecError("PATH_TRAVERSAL_REJECTED", f"{label} contains '..': {path_text!r}")
        if part.endswith(".") or part.endswith(" "):
            raise ExecError("INVALID_PATH", f"{label} component ends in dot/space: {part!r}")
        if re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", part, re.I):
            raise ExecError("INVALID_PATH", f"{label} contains reserved Windows name: {part!r}")
    return path_text


def validate_component(value, label):
    if not value or any(c in value for c in '<>:"/\\|?*'):
        raise ExecError("INVALID_PATH", f"Invalid {label}: {value!r}")
    if value.endswith(".") or value.endswith(" "):
        raise ExecError("INVALID_PATH", f"Invalid {label}: {value!r}")
    return value


def resolve_root(root):
    validate_abs_path(root, "case root")
    p = Path(root)
    if p.exists() and not p.is_dir():
        raise ExecError("CASE_ROOT_INVALID", f"Case root is not a directory: {root}")
    return p


def case_paths(root: Path, case_id: str):
    validate_id("case", case_id)
    cdir = root / "cases" / case_id
    try:
        cdir.resolve().relative_to((root / "cases").resolve())
    except Exception:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Case path escapes cases directory")
    if not cdir.is_dir() or not (cdir / "case.json").is_file():
        raise ExecError("CASE_NOT_FOUND", f"Case not found: {case_id}")
    return cdir


def load_evidence(case_dir: Path, case_id: str, evidence_id: str):
    validate_id("evidence", evidence_id)
    ep = case_dir / "evidence" / f"{evidence_id}.json"
    if not ep.is_file():
        raise ExecError("EVIDENCE_NOT_FOUND", f"Evidence not found in case {case_id}: {evidence_id}")
    rec = read_json(ep)
    if rec.get("case_id") != case_id:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Evidence record belongs to another case")
    if rec.get("integrity_status") == "mismatch":
        raise IntegrityError(f"Evidence {evidence_id} is already marked integrity mismatch")
    storage = rec.get("storage_path")
    validate_abs_path(storage, "evidence storage path")
    sp = Path(storage)
    if sp.is_symlink():
        raise ExecError("INVALID_PATH", f"Evidence path is a symlink/reparse point: {storage}")
    if not sp.is_file():
        raise IntegrityError(f"Evidence storage path missing: {storage}")
    if sp.stat().st_size != rec.get("size_bytes"):
        raise IntegrityError(f"Evidence size mismatch for {evidence_id}")
    return rec


def case_cli(case_script, root, actor, args, timeout=90):
    cmd = [sys.executable, str(case_script), "--root", str(root), "--actor", actor] + list(args)
    last = None
    for attempt in range(30):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ExecError("CASE_MANAGER_TIMEOUT", "Case manager command timed out", 8)
        last = p
        combined = (p.stdout or "") + (p.stderr or "")
        if p.returncode == 2 and "locked" in combined.lower():
            time.sleep(0.3)
            continue
        return p
    return last


def ensure_verified(case_script, root, case_id, evidence_id, actor):
    p = case_cli(case_script, root, actor, ["evidence-verify", "--case-id", case_id, "--evidence-id", evidence_id])
    if p.returncode == 3:
        raise IntegrityError(f"Pre/post execution evidence verification failed for {evidence_id}: {p.stdout.strip()[:400]}")
    if p.returncode != 0:
        raise ExecError("EVIDENCE_VERIFY_ERROR", f"evidence-verify failed: {p.stderr.strip()[:400]}", 2)


def load_manual_only():
    if not MANUAL_ONLY_PATH.is_file():
        return {}
    return {x["tool_id"]: x for x in read_json(MANUAL_ONLY_PATH).get("tools", [])}


def manual_only_entry(tool_id):
    return load_manual_only().get(tool_id)


def load_catalog():
    if not CATALOG_PATH.is_file():
        raise ExecError("CATALOG_MISSING", f"Tool catalog not found: {CATALOG_PATH}", 4)
    return read_json(CATALOG_PATH)


def catalog_tool(catalog, tool_id):
    for t in catalog.get("tools", []):
        if t.get("tool_id") == tool_id:
            return t
    return None


def get_adapter_or_error(tool_id):
    a = adapter_mod.get_adapter(tool_id)
    if not a:
        raise ExecError("UNKNOWN_TOOL", f"Tool is not an approved adapter: {tool_id}", 2)
    return a


def check_approval_gate(adapter, approval_ref="", approved_by=""):
    risks = set(adapter.get("risk_flags", []))
    unknown = risks - set(adapter_mod.RISK_FLAGS)
    if unknown:
        raise ExecError("UNKNOWN_RISK_FLAG", f"Unsupported risk flag(s): {sorted(unknown)}", 2)
    if risks and not (approval_ref and approved_by):
        raise ExecError("APPROVAL_REQUIRED", f"Explicit approval required for: {', '.join(sorted(risks))}", 2)
    return {"required": bool(risks), "risk_flags": sorted(risks), "approval_ref": approval_ref, "approved_by": approved_by}


def preflight_tool(adapter):
    exe, err = adapter_mod.resolve_executable(adapter)
    if not exe:
        raise DependencyError(f"Tool executable unavailable: {adapter['tool_id']} ({err})")
    if manual_tools_mod.is_under_manual_tools(exe):
        raise ExecError("MANUAL_ONLY", f"Tool executable is inside Manual Tools and cannot be auto-executed: {exe}", 2)
    missing = adapter_mod.check_dependencies(adapter)
    if missing:
        raise DependencyError(f"Missing dependency for {adapter['tool_id']}: {missing}")
    if adapter.get("test_only") and os.environ.get("DFIR_EXEC_ENABLE_TEST_ADAPTERS") != "1":
        raise ExecError("TEST_ADAPTER_DISABLED", "Validation-only adapter is disabled", 2)
    return exe


def check_disk_space(output_parent: Path, min_free_mb):
    if min_free_mb < 0:
        raise ExecError("INVALID_DISK_FLOOR", "min-free-mb must be >= 0")
    probe = output_parent
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    free = shutil.disk_usage(probe).free
    if free < min_free_mb * 1024 * 1024:
        raise DependencyError(f"Insufficient free disk space: {free // (1024*1024)} MB < {min_free_mb} MB")


def resolve_upstream_artifact(root, case_id, upstream_run_id, upstream_artifact):
    """Resolve a specific output artifact from a completed upstream run in the same case."""
    if not upstream_run_id or not upstream_artifact:
        raise ExecError("INVALID_UPSTREAM_INPUT", "upstream-run-id and upstream-artifact must be supplied together", 2)
    validate_id("run", upstream_run_id)
    rel = str(upstream_artifact).replace("\\", "/").strip()
    while rel.startswith("./"):
        rel = rel[2:]
    if not rel or rel.startswith("/") or ".." in rel.split("/") or ":" in rel or "\x00" in rel:
        raise ExecError("INVALID_UPSTREAM_ARTIFACT", f"Invalid upstream artifact relative path: {upstream_artifact!r}", 2)
    upjob, upcdir = load_job(root, case_id, upstream_run_id)
    if upjob.get("case_id") != case_id:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Upstream run belongs to another case", 3)
    out_dir = Path(upjob.get("output_dir", ""))
    try:
        out_root = (upcdir / "output").resolve()
        out_dir.resolve().relative_to(out_root)
    except Exception:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Upstream output directory is outside case", 3)
    matches = []
    for o in upjob.get("outputs") or []:
        if str(o.get("relative_path", "")).replace("\\", "/") == rel:
            matches.append(o)
    if not matches and (out_dir / rel).is_file():
        matches.append({"path": str(out_dir / rel), "relative_path": rel})
    if not matches:
        raise ExecError("DEPENDENCY_ARTIFACT_MISSING", f"Upstream artifact not found in run {upstream_run_id}: {rel}", 4)
    o = matches[0]
    path = Path(o.get("path") or (out_dir / rel))
    try:
        path.resolve().relative_to(out_dir.resolve())
    except Exception:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Upstream artifact path escapes run output directory", 3)
    if not path.is_file() or path.is_symlink():
        raise ExecError("DEPENDENCY_ARTIFACT_MISSING", f"Upstream artifact is not a regular file: {rel}", 4)
    sha = sha256_file(path)
    if o.get("sha256") and o.get("sha256") != sha:
        raise IntegrityError("Upstream artifact hash no longer matches recorded output hash")
    return {"upstream_run_id": upstream_run_id, "upstream_tool_id": upjob.get("tool_id"),
            "upstream_tool_version": upjob.get("tool_version"), "upstream_status": upjob.get("status"),
            "upstream_job_phase": upjob.get("phase"), "relative_path": rel, "path": str(path),
            "sha256": sha, "size_bytes": path.stat().st_size,
            "upstream_case_job_id": upjob.get("case_job_id")}


def build_plan(case_script, root, actor, case_id, evidence_id, tool_id, options_raw, timeout, min_free_mb, approval_ref, approved_by,
               upstream_run_id=None, upstream_artifact=None):
    validate_id("case", case_id)
    validate_id("evidence", evidence_id)
    cdir = case_paths(root, case_id)
    ev = load_evidence(cdir, case_id, evidence_id)
    mo = manual_only_entry(tool_id)
    if mo:
        raise ExecError("MANUAL_ONLY", f"Tool {tool_id!r} is classified MANUAL_ONLY and cannot run through automated execution: {mo.get('reason','manual GUI tool')}")
    catalog = load_catalog()
    ctool = catalog_tool(catalog, tool_id)
    if ctool and (ctool.get("user_excluded") or ctool.get("execution_status") == "USER_EXCLUDED"):
        raise ExecError("USER_EXCLUDED", f"Tool {tool_id!r} is USER_EXCLUDED and cannot be selected by automated execution", 2)
    adapter = get_adapter_or_error(tool_id)
    if not adapter.get("test_only") and not ctool:
        raise ExecError("TOOL_NOT_IN_CATALOG", f"Tool ID not in Phase 4D catalog: {tool_id}", 2)
    if not adapter.get("test_only") and ctool and ctool.get("execution_status") != "PROCESSING_VALIDATED":
        if os.environ.get("DFIR_ALLOW_ADAPTER_DEFINED") != "1":
            raise ExecError("ADAPTER_NOT_PROCESSING_VALIDATED",
                            f"Tool {tool_id!r} status is {ctool.get('execution_status')!r}, not PROCESSING_VALIDATED; explicit validation required",
                            2)
    options, err = adapter_mod.validate_options(adapter, options_raw)
    if err:
        raise ExecError("INVALID_OPTIONS", err, 2)
    if timeout < 1 or timeout > MAX_TIMEOUT:
        raise ExecError("INVALID_TIMEOUT", f"timeout must be 1..{MAX_TIMEOUT} seconds")
    approval = check_approval_gate(adapter, approval_ref, approved_by)
    exe = preflight_tool(adapter)
    upstream = None
    if upstream_run_id or upstream_artifact:
        if adapter.get("input_mode", "file") in ("directory", "profile"):
            raise ExecError("INVALID_UPSTREAM_INPUT", f"Adapter {tool_id!r} does not accept a single upstream artifact", 2)
        upstream = resolve_upstream_artifact(root, case_id, upstream_run_id, upstream_artifact)
        if upstream.get("upstream_status") != "succeeded" or upstream.get("upstream_job_phase") != "finished":
            raise ExecError("DEPENDENCY_BLOCKED", f"Upstream run {upstream_run_id} is not successfully completed", 4,
                            {"upstream": upstream})
    case_script = str(case_script)
    validate_abs_path(case_script, "case script")
    out_root = cdir / "output"
    try:
        out_root.resolve().relative_to(cdir.resolve())
    except Exception:
        raise ExecError("CASE_ISOLATION_VIOLATION", "Output directory escapes case")
    check_disk_space(out_root, min_free_mb)
    return {"case_dir": cdir, "evidence": ev, "catalog_tool": ctool, "adapter": adapter, "tool_path": exe,
            "options": options, "approval": approval, "timeout": timeout, "min_free_mb": min_free_mb,
            "upstream": upstream}


def make_run_id():
    return "R-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def _within_case(case_dir: Path, path: Path) -> bool:
    """Case-insensitive lexical containment check (safe with validated components).

    Avoids Windows Path.resolve() races when sibling run directories are being
    created concurrently by independent tool workers.
    """
    import ntpath
    base = ntpath.normcase(ntpath.abspath(str(case_dir)))
    candidate = ntpath.normcase(ntpath.abspath(str(path)))
    try:
        return ntpath.commonpath([base, candidate]) == base
    except ValueError:
        return False


def execution_dirs(case_dir, tool_id, run_id):
    validate_component(tool_id, "tool id")
    validate_id("run", run_id)
    control = case_dir / "execution" / "runs" / run_id
    output = case_dir / "output" / tool_id / run_id
    if not _within_case(case_dir, control) or not _within_case(case_dir, output):
        raise ExecError("CASE_ISOLATION_VIOLATION", "Run path escapes case")
    return control, output


def job_path(control):
    return control / "job.json"


def load_job(root, case_id, run_id):
    cdir = case_paths(root, case_id)
    control, _ = execution_dirs(cdir, "x", run_id)
    p = control / "job.json"
    if not p.is_file():
        raise ExecError("JOB_NOT_FOUND", f"Execution job not found: {run_id}")
    return read_json(p), cdir


def save_job(control, job):
    job["updated_at"] = now_iso()
    write_json_atomic(job_path(control), job)


def create_run(root, actor, case_script, case_id, evidence_id, tool_id, options_raw, timeout, min_free_mb,
               approval_ref, approved_by, background, max_parallel, parent_run_id=None,
               upstream_run_id=None, upstream_artifact=None):
    if max_parallel < 1 or max_parallel > MAX_PARALLEL:
        raise ExecError("INVALID_MAX_PARALLEL", f"max-parallel must be 1..{MAX_PARALLEL}")
    plan = build_plan(case_script, root, actor, case_id, evidence_id, tool_id, options_raw, timeout, min_free_mb,
                      approval_ref, approved_by, upstream_run_id, upstream_artifact)
    cdir = plan["case_dir"]; adapter = plan["adapter"]; ev = plan["evidence"]
    run_id = make_run_id()
    control, output_dir = execution_dirs(cdir, tool_id, run_id)
    if control.exists() or output_dir.exists():
        raise ExecError("RUN_ID_COLLISION", "Run ID already exists", 4)
    control.mkdir(parents=True); output_dir.mkdir(parents=True)
    (cdir / "execution" / "slots").mkdir(parents=True, exist_ok=True)
    cap_path = cdir / "execution" / "slots" / "capacity.json"
    cap_data = {"max_parallel": max_parallel}
    if cap_path.is_file():
        try:
            old = read_json(cap_path)
            cap_data["max_parallel"] = min(int(old.get("max_parallel", max_parallel)), max_parallel)
        except Exception:
            pass
    write_json_atomic(cap_path, cap_data)
    max_parallel = cap_data["max_parallel"]
    version = ""
    if plan["catalog_tool"]:
        version = plan["catalog_tool"].get("inventory_version", "")
    request = {"case_id": case_id, "evidence_id": evidence_id, "tool_id": tool_id,
               "options": plan["options"], "timeout_seconds": timeout, "min_free_mb": min_free_mb,
               "approval_ref": approval_ref, "approved_by": approved_by, "max_parallel": max_parallel,
               "tool_version": version, "upstream_run_id": upstream_run_id or None,
               "upstream_artifact": upstream_artifact or None}
    job = {"schema_version": SCHEMA_VERSION, "run_id": run_id, "case_id": case_id,
           "host_id": ev.get("host_id"), "hostname": ev.get("hostname", ""), "evidence_ids": [evidence_id],
           "tool_id": tool_id, "tool_name": adapter.get("display_name", tool_id), "tool_path": plan["tool_path"],
           "tool_version": version, "category": adapter.get("category", ""), "adapter_mode": adapter.get("mode", "offline"),
           "risk_flags": adapter.get("risk_flags", []), "approval": plan["approval"],
           "request": request, "parent_run_id": parent_run_id, "upstream_input": plan.get("upstream"),
           "status": "queued", "phase": "created", "created_at": now_iso(), "queued_at": now_iso(),
           "created_by": actor, "output_dir": str(output_dir), "control_dir": str(control),
           "stdout_path": str(output_dir / "_execution_stdout.log"),
           "stderr_path": str(output_dir / "_execution_stderr.log"),
           "argv": [], "command_rendered": "", "exit_code": None,
           "error_code": None, "error_message": None, "outputs": [], "case_job_id": None,
           "evidence_check": {"before_sha256": ev.get("sha256"), "after_sha256": None,
                              "before_ok": False, "after_ok": False},
           "resources": {"max_parallel": max_parallel, "min_free_mb": min_free_mb},
           "progress": {"elapsed_seconds": 0, "stdout_bytes": 0, "stderr_bytes": 0}}
    save_job(control, job)
    worker_log = open(control / "worker.log", "ab")
    cmd = [sys.executable, str(Path(__file__).resolve()), "_worker", "--root", str(root), "--case-id", case_id,
           "--run-id", run_id, "--actor", actor, "--case-script", str(case_script)]
    flags = 0
    if os.name == "nt":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=worker_log, stderr=worker_log,
                            creationflags=flags, close_fds=True)
    worker_log.close()
    write_json_atomic(control / "worker.json", {"worker_pid": proc.pid, "spawned_at": now_iso()})
    if background:
        job["worker_pid"] = proc.pid
        save_job(control, job)
        return job
    deadline = time.time() + timeout + 90
    while time.time() < deadline:
        time.sleep(0.25)
        try:
            cur = read_json(job_path(control))
        except Exception:
            continue
        if cur.get("status") in TERMINAL and cur.get("phase") == "finished":
            return cur
    cur = read_json(job_path(control))
    raise ExecError("JOB_WAIT_TIMEOUT", f"Job {run_id} did not reach terminal state; status={cur.get('status')}", 8, {"job": cur})


def pid_alive(pid):
    if not pid:
        return False
    try:
        if os.name == "nt":
            import ctypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            h = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return False
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(h)
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def acquire_slot(cdir, run_id, max_parallel, timeout_wait=300, cancel_flag=None):
    slots = cdir / "execution" / "slots"
    slots.mkdir(parents=True, exist_ok=True)
    start = time.time()
    while True:
        if cancel_flag and cancel_flag.exists():
            return None, "cancelled"
        # Clean stale locks whose PID is gone.
        for lp in list(slots.glob("slot-*.lock")):
            try:
                data = read_json(lp)
                if not pid_alive(data.get("pid")):
                    lp.unlink(missing_ok=True)
            except Exception:
                pass
        for i in range(1, max_parallel + 1):
            lp = slots / f"slot-{i:03d}.lock"
            try:
                fd = os.open(str(lp), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump({"run_id": run_id, "pid": os.getpid(), "acquired_at": now_iso()}, f)
                return lp, None
            except FileExistsError:
                continue
        if time.time() - start > timeout_wait:
            return None, "resource_limit"
        time.sleep(0.25)


def release_slot(lock_path):
    if lock_path:
        try:
            Path(lock_path).unlink(missing_ok=True)
        except Exception:
            pass


def terminate_process_tree(proc):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=15)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def discover_outputs(output_dir: Path):
    outputs = []
    base = output_dir.resolve()
    for p in sorted(output_dir.rglob("*")):
        if not p.is_file():
            continue
        if p.is_symlink():
            raise ExecError("OUTPUT_PATH_ESCAPE", f"Output contains a symlink/reparse point: {p}", 3)
        try:
            p.resolve().relative_to(base)
        except Exception:
            raise ExecError("OUTPUT_PATH_ESCAPE", f"Output escapes run directory: {p}", 3)
        outputs.append({"path": str(p.resolve()), "relative_path": str(p.relative_to(output_dir)),
                        "size_bytes": p.stat().st_size, "sha256": sha256_file(p),
                        "kind": "execution_log" if p.name.startswith("_execution_") else "output"})
    return outputs


def register_processing(case_script, root, actor, case_id, job, status):
    notes = f"execution run {job['run_id']} adapter={job['tool_id']} rc={job.get('exit_code')}"
    if job.get("upstream_input"):
        up = job["upstream_input"]
        notes += f" upstream_run={up.get('upstream_run_id')} upstream_artifact={up.get('relative_path')} upstream_sha256={up.get('sha256')}"
    args = ["processing-record", "--case-id", case_id, "--evidence-id", job["evidence_ids"][0],
            "--tool", job["tool_name"], "--tool-version", job.get("tool_version", ""),
            "--command", job.get("command_rendered", ""), "--output-dir", job.get("output_dir", ""),
            "--status", status, "--started-at", job.get("started_at", ""), "--ended-at", job.get("ended_at", ""),
            "--notes", notes]
    for o in job.get("outputs", []):
        args += ["--output", o["path"]]
    p = case_cli(case_script, root, actor, args)
    if p.returncode != 0:
        append_log(Path(job["control_dir"]) / "worker.log", f"processing-record failed rc={p.returncode}: {p.stderr[:300]}")
        return None
    try:
        return json.loads(p.stdout).get("job_id")
    except Exception:
        return None


def worker_run(root, case_id, run_id, actor, case_script):
    job, cdir = load_job(root, case_id, run_id)
    control, output_dir = execution_dirs(cdir, job["tool_id"], run_id)
    with open(control / "worker.log", "a", encoding="utf-8") as wl:
        wl.write(f"{now_iso()} worker started pid={os.getpid()} run={run_id}\n")
    write_json_atomic(control / "worker.json", {"worker_pid": os.getpid(), "started_at": now_iso()})
    job["worker_pid"] = os.getpid()
    slot = None
    try:
        if job.get("status") == "cancelled":
            return finish_without_slot(control, job, "cancelled", "CANCELLED", "Cancelled before start")
        adapter = get_adapter_or_error(job["tool_id"])
        max_parallel = int(job.get("resources", {}).get("max_parallel", 2))
        slot, serr = acquire_slot(cdir, run_id, max_parallel, timeout_wait=max(60, int(job["request"].get("timeout_seconds", 600))), cancel_flag=control / "cancel.flag")
        if not slot:
            if serr == "cancelled":
                return finish_without_slot(control, job, "cancelled", "CANCELLED", "Cancelled while queued")
            return finish_without_slot(control, job, "failed", "RESOURCE_LIMIT_TIMEOUT", "No execution slot became available")
        job["status"] = "running"; job["phase"] = "preflight"; job["started_at"] = now_iso(); job["slot"] = str(slot)
        save_job(control, job)
        # 1. Evidence verification via Phase 4C manager.
        ev = load_evidence(cdir, case_id, job["evidence_ids"][0])
        ensure_verified(case_script, root, case_id, job["evidence_ids"][0], actor)
        job["evidence_check"] = {"before_sha256": ev.get("sha256"), "after_sha256": None, "before_ok": True, "after_ok": False}
        job["phase"] = "building_command"
        options = job["request"].get("options", {})
        options, oerr = adapter_mod.validate_options(adapter, options)
        if oerr:
            raise ExecError("INVALID_OPTIONS", oerr, 2)
        exe = preflight_tool(adapter)
        evidence_path = Path(ev["storage_path"])
        input_mode = adapter.get("input_mode", "file")
        input_for_tool = evidence_path
        upstream_input = job.get("upstream_input")
        if upstream_input:
            up_path = Path(upstream_input.get("path", ""))
            try:
                up_cdir = case_paths(root, case_id)
                up_out_root = (up_cdir / "output").resolve()
                up_path.resolve().relative_to(up_out_root)
            except Exception:
                raise ExecError("CASE_ISOLATION_VIOLATION", "Upstream input path escapes case output", 3)
            if not up_path.is_file() or up_path.is_symlink():
                raise ExecError("DEPENDENCY_ARTIFACT_MISSING", "Upstream artifact is missing", 4)
            if sha256_file(up_path) != upstream_input.get("sha256"):
                raise IntegrityError("Upstream artifact hash changed before execution")
            input_for_tool = up_path
            job["input_provenance"] = {
                "original_evidence_ids": list(job["evidence_ids"]),
                "upstream_run_id": upstream_input.get("upstream_run_id"),
                "upstream_tool_id": upstream_input.get("upstream_tool_id"),
                "upstream_artifact_relative_path": upstream_input.get("relative_path"),
                "upstream_artifact_path": str(up_path),
                "upstream_artifact_sha256": upstream_input.get("sha256"),
                "relationship": "derived tool output consumed as downstream input",
            }
        elif input_mode in ("directory", "profile"):
            max_stage = 512 * 1024 * 1024
            if evidence_path.stat().st_size > max_stage:
                raise ExecError("STAGING_LIMIT_EXCEEDED", f"Evidence is too large to stage for {input_mode} adapter: {evidence_path.stat().st_size} bytes")
            staging_root = control / "staging"
            if input_mode == "directory":
                stage_dir = staging_root / "input"
            else:
                stage_dir = staging_root / "profiles" / "Default"
            stage_dir.mkdir(parents=True, exist_ok=True)
            staged = stage_dir / evidence_path.name
            shutil.copy2(evidence_path, staged)
            staged_sha = sha256_file(staged)
            if staged_sha != job["evidence_check"]["before_sha256"]:
                raise IntegrityError("Staged input hash did not match original evidence")
            input_for_tool = stage_dir if input_mode == "directory" else staging_root / "profiles"
            job["staged_input"] = {"mode": input_mode, "original_path": str(evidence_path),
                                   "staged_path": str(staged), "input_path_used": str(input_for_tool),
                                   "sha256": staged_sha, "bytes": staged.stat().st_size}
        argv = adapter_mod.build_argv(adapter, exe, input_for_tool, output_dir, options)
        # Ensure no adapter produced shell constructs; argv must be a plain list of strings.
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and "\x00" not in x for x in argv):
            raise ExecError("UNSAFE_ARGV", "Adapter returned invalid argv", 2)
        job["argv"] = argv
        job["tool_path"] = exe
        job["command_rendered"] = subprocess.list2cmdline(argv)
        append_log(control / "worker.log", "argv=" + job["command_rendered"])
        save_job(control, job)
        # 2. Spawn without a shell; stdout/stderr go to files in isolated run output dir.
        stdout_path = output_dir / "_execution_stdout.log"; stderr_path = output_dir / "_execution_stderr.log"
        cwd = Path(exe).parent if adapter.get("cwd_mode") == "tool_dir" else output_dir
        with open(stdout_path, "wb") as so, open(stderr_path, "wb") as se:
            flags = 0
            kwargs = {}
            if os.name == "nt":
                flags = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True
            env = dict(os.environ); env.setdefault("PYTHONIOENCODING", "utf-8")
            for env_key, env_value in (adapter.get("env") or {}).items():
                env[str(env_key)] = str(env_value).replace("{output_dir}", str(output_dir))
            job["phase"] = "running"
            save_job(control, job)
            try:
                proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=so, stderr=se, cwd=str(cwd),
                                        shell=False, env=env, creationflags=flags, **kwargs)
            except FileNotFoundError:
                raise DependencyError(f"Executable not found at launch: {exe}")
            job["child_pid"] = proc.pid
            save_job(control, job)
            timeout = max(1, int(job["request"].get("timeout_seconds", 600)))
            start_mono = time.monotonic(); last_hb = 0
            killed_reason = None
            while True:
                rc = proc.poll()
                if rc is not None:
                    break
                elapsed = time.monotonic() - start_mono
                if time.monotonic() - last_hb >= 1.0:
                    job["heartbeat_at"] = now_iso()
                    job["progress"] = {"elapsed_seconds": round(elapsed, 2),
                                       "stdout_bytes": stdout_path.stat().st_size if stdout_path.exists() else 0,
                                       "stderr_bytes": stderr_path.stat().st_size if stderr_path.exists() else 0}
                    save_job(control, job); last_hb = time.monotonic()
                if (control / "cancel.flag").exists():
                    killed_reason = "cancelled"; terminate_process_tree(proc); break
                if elapsed > timeout:
                    killed_reason = "timed_out"; terminate_process_tree(proc); break
                time.sleep(0.2)
            exit_code = proc.poll()
        job["exit_code"] = exit_code
        job["ended_at"] = now_iso()
        # 3. Post-run evidence verification.
        job["phase"] = "verifying_evidence"
        ev_after = load_evidence(cdir, case_id, job["evidence_ids"][0])
        actual_after = sha256_file(Path(ev_after["storage_path"]))
        after_ok = actual_after == job["evidence_check"]["before_sha256"]
        job["evidence_check"]["after_sha256"] = actual_after
        job["evidence_check"]["after_ok"] = after_ok
        if upstream_input:
            up_after_path = Path(upstream_input.get("path", ""))
            up_after = sha256_file(up_after_path) if up_after_path.is_file() else None
            up_ok = up_after == upstream_input.get("sha256")
            job["evidence_check"]["upstream_after_sha256"] = up_after
            job["evidence_check"]["upstream_ok"] = up_ok
            if not up_ok:
                raise IntegrityError("Upstream artifact hash changed during downstream execution")
        post_verify_rc = case_cli(case_script, root, actor,
                                 ["evidence-verify", "--case-id", case_id, "--evidence-id", job["evidence_ids"][0]])
        if not after_ok or post_verify_rc.returncode != 0:
            status, err_code, err_msg = "failed", "EVIDENCE_CHANGED_DURING_RUN", "Evidence hash changed or verification failed after execution"
        elif killed_reason == "cancelled":
            status, err_code, err_msg = "cancelled", "CANCELLED", "Execution cancelled by operator"
        elif killed_reason == "timed_out":
            status, err_code, err_msg = "timed_out", "TIMEOUT", f"Execution exceeded {timeout}s and process tree was terminated"
        elif exit_code not in adapter.get("success_exit_codes", [0]):
            status, err_code, err_msg = "failed", "TOOL_EXIT_NONZERO", f"Tool exited with code {exit_code}"
        else:
            status, err_code, err_msg = "succeeded", None, None
        job["status"] = status; job["phase"] = "collecting_outputs"
        job["error_code"] = err_code; job["error_message"] = err_msg
        job["outputs"] = discover_outputs(output_dir)
        requires_file = adapter.get("requires_output_file", adapter.get("outputs", "") not in ("stdout", "custom"))
        if status == "succeeded" and requires_file and not any(o.get("kind") != "execution_log" for o in job["outputs"]):
            status = "failed"; err_code = "NO_OUTPUT_PRODUCED"; err_msg = "Tool exited successfully but produced no output files"
            job["status"] = status; job["error_code"] = err_code; job["error_message"] = err_msg
        stdout_p = output_dir / "_execution_stdout.log"; stderr_p = output_dir / "_execution_stderr.log"
        job["stdout_sha256"] = sha256_file(stdout_p) if stdout_p.exists() else None
        job["stderr_sha256"] = sha256_file(stderr_p) if stderr_p.exists() else None
        job["progress"] = {"elapsed_seconds": round(time.monotonic() - start_mono, 2),
                           "stdout_bytes": stdout_p.stat().st_size if stdout_p.exists() else 0,
                           "stderr_bytes": stderr_p.stat().st_size if stderr_p.exists() else 0}
        job["phase"] = "registering_provenance"
        save_job(control, job)
        job["case_job_id"] = register_processing(case_script, root, actor, case_id, job, status)
        job["phase"] = "finished"; job["finished_at"] = now_iso()
        save_job(control, job)
        append_log(control / "worker.log", f"finished status={status} rc={exit_code} case_job={job['case_job_id']}")
        return {"ok": True, "run_id": run_id, "status": status}
    except ExecError as e:
        job["status"] = "failed"; job["error_code"] = e.code; job["error_message"] = e.message
        job["phase"] = "finished"; job["ended_at"] = job.get("ended_at") or now_iso()
        try:
            job["outputs"] = discover_outputs(output_dir)
            job["case_job_id"] = register_processing(case_script, root, actor, case_id, job, "failed")
        except Exception:
            pass
        save_job(control, job)
        append_log(control / "worker.log", f"failed {e.code}: {e.message}")
        return {"ok": False, "run_id": run_id, "status": "failed", "error": job["error_message"]}
    except Exception as e:
        job["status"] = "failed"; job["error_code"] = "UNEXPECTED_WORKER_ERROR"; job["error_message"] = str(e)
        job["phase"] = "finished"; job["ended_at"] = job.get("ended_at") or now_iso()
        save_job(control, job)
        append_log(control / "worker.log", f"unexpected: {e}")
        return {"ok": False, "run_id": run_id, "status": "failed", "error": str(e)}
    finally:
        release_slot(slot)


def finish_without_slot(control, job, status, code, msg):
    job["status"] = status; job["phase"] = "finished"; job["ended_at"] = now_iso()
    job["error_code"] = code; job["error_message"] = msg
    save_job(control, job)
    return {"ok": False, "run_id": job["run_id"], "status": status, "error": msg}


def enrich_status(job):
    out = dict(job)
    now = dt.datetime.now(dt.timezone.utc)
    started = job.get("started_at")
    if started and job.get("status") not in TERMINAL:
        try:
            st = dt.datetime.fromisoformat(started.replace("Z", "+00:00"))
            out["progress"] = dict(job.get("progress", {})); out["progress"]["elapsed_seconds"] = round((now - st).total_seconds(), 2)
        except Exception:
            pass
    op = Path(job.get("output_dir", "")) / "_execution_stdout.log"
    ep = Path(job.get("output_dir", "")) / "_execution_stderr.log"
    if "progress" in out:
        out["progress"]["stdout_bytes"] = op.stat().st_size if op.exists() else 0
        out["progress"]["stderr_bytes"] = ep.stat().st_size if ep.exists() else 0
    return out


def cmd_tools(args, root, actor):
    catalog = load_catalog()
    ads = adapter_mod.all_adapters()
    manual = load_manual_only()
    tools = []
    for t in catalog.get("tools", []):
        if (t.get("user_excluded") or t.get("execution_status") == "USER_EXCLUDED") and not getattr(args, "include_excluded", False):
            continue
        if args.category and t["category"] != args.category:
            continue
        if args.search and args.search.lower() not in (t["name"] + " " + t["tool_id"] + " " + t["category"]).lower():
            continue
        if args.supported_only and t["tool_id"] not in ads:
            continue
        x = dict(t); x["adapter_available"] = t["tool_id"] in ads
        x["user_excluded"] = bool(t.get("user_excluded") or t.get("execution_status") == "USER_EXCLUDED")
        x["manual_only"] = t["tool_id"] in manual
        x["excluded_from_auto_selection"] = bool(x["manual_only"] or x["user_excluded"])
        if x["manual_only"]:
            x["manual_path"] = (manual.get(t["tool_id"]) or {}).get("manual_path")
            x["manual_migration_status"] = (manual.get(t["tool_id"]) or {}).get("migration_status")
            x["manual_only_reason"] = manual[t["tool_id"]].get("reason")
            x["manual_only_alternatives"] = manual[t["tool_id"]].get("cli_or_programmatic_alternatives")
        if x["adapter_available"]:
            a = ads[t["tool_id"]]
            x["adapter_mode"] = a.get("mode"); x["risk_flags"] = a.get("risk_flags", [])
            x["adapter_options"] = sorted(a.get("options", {}).keys())
            x["input_mode"] = a.get("input_mode", "file")
        tools.append(x)
    return {"ok": True, "tool_count": len(tools), "adapter_ids": sorted(k for k in ads if not k.startswith("__test_")), "manual_only_count": len(manual), "tools": tools}


def cmd_select(args, root, actor):
    catalog = load_catalog(); ads = adapter_mod.all_adapters(); manual = load_manual_only()
    if args.tool_id:
        t = catalog_tool(catalog, args.tool_id)
        a = adapter_mod.get_adapter(args.tool_id)
        mo = manual.get(args.tool_id)
        if not t and not a and not mo:
            raise ExecError("UNKNOWN_TOOL", f"Unknown tool ID: {args.tool_id}")
        excluded = bool(t and (t.get("user_excluded") or t.get("execution_status") == "USER_EXCLUDED"))
        return {"ok": True, "tool_id": args.tool_id, "catalog": t, "manual_only": bool(mo), "manual_only_detail": mo,
                "user_excluded": excluded, "excluded_from_auto_selection": bool(mo or excluded),
                "adapter": {k: a.get(k) for k in ("tool_id", "display_name", "category", "mode", "risk_flags", "options", "success_exit_codes", "input_mode")} if a else None}
    if args.artifact_id:
        arc = next((x for x in catalog.get("artifacts", []) if x["artifact_id"] == args.artifact_id), None)
        if not arc:
            raise ExecError("UNKNOWN_ARTIFACT", f"Unknown artifact ID: {args.artifact_id}")
        matches = []
        for tid in arc.get("tool_ids", []):
            t = catalog_tool(catalog, tid); a = ads.get(tid); mo = manual.get(tid)
            matches.append({"tool_id": tid, "name": t["name"] if t else tid, "readiness": t["readiness"] if t else None,
                            "adapter_available": bool(a), "adapter_mode": a.get("mode") if a else None,
                            "manual_only": bool(mo), "manual_only_reason": mo.get("reason") if mo else None,
                            "manual_only_alternatives": mo.get("cli_or_programmatic_alternatives") if mo else None})
        return {"ok": True, "artifact": arc, "candidate_tools": matches,
                "supported_adapters": [m for m in matches if m["adapter_available"]]}
    if args.query:
        q = args.query.lower()
        ats = [x for x in catalog.get("artifacts", []) if q in (x["name"] + " " + x["group"] + " " + x["artifact_id"]).lower()]
        ts = [t for t in catalog.get("tools", []) if q in (t["name"] + " " + t["category"] + " " + t["tool_id"]).lower()]
        return {"ok": True, "query": args.query, "artifacts": ats[:25], "tools": ts[:25]}
    raise ExecError("VALIDATION_ERROR", "Provide --tool-id, --artifact-id or --query")


def cmd_manual_only(args, root, actor):
    manual = load_manual_only()
    if args.tool_id:
        x = manual.get(args.tool_id)
        if not x:
            raise ExecError("NOT_MANUAL_ONLY", f"Tool is not in MANUAL_ONLY list: {args.tool_id}", 2)
        return {"ok": True, "manual_only": x}
    return {"ok": True, "classification": "MANUAL_ONLY", "tool_count": len(manual),
            "note": "Manual recommendations require analyst action and must be distinguished from completed automated analysis.",
            "tools": list(manual.values())}


def cmd_plan(args, root, actor):
    options = parse_options(args.option)
    plan = build_plan(args.case_script, root, actor, args.case_id, args.evidence_id, args.tool, options,
                      args.timeout_seconds, args.min_free_mb, args.approval_ref, args.approved_by,
                      getattr(args, "upstream_run_id", None), getattr(args, "upstream_artifact", None))
    cdir = plan["case_dir"]; adapter = plan["adapter"]
    # Build prospective argv with placeholder output dir to validate builder without creating outputs.
    placeholder = cdir / "output" / args.tool / "PLAN-PLACEHOLDER"
    prospective_input = Path(plan["upstream"]["path"]) if plan.get("upstream") else Path(plan["evidence"]["storage_path"])
    argv = adapter_mod.build_argv(adapter, plan["tool_path"], prospective_input, placeholder, plan["options"])
    return {"ok": True, "action": "plan_only", "case_id": args.case_id, "evidence_id": args.evidence_id,
            "tool_id": args.tool, "tool_path": plan["tool_path"], "options": plan["options"],
            "argv": argv, "command_rendered": subprocess.list2cmdline(argv),
            "risk_flags": adapter.get("risk_flags", []), "approval": plan["approval"],
            "timeout_seconds": plan["timeout"], "min_free_mb": plan["min_free_mb"]}


def parse_options(items):
    out = {}
    for item in items or []:
        if "=" not in item:
            raise ExecError("INVALID_OPTION_SYNTAX", f"Options must be key=value: {item!r}")
        k, v = item.split("=", 1)
        if not k or not re.match(r"^[a-z_][a-z0-9_]*$", k):
            raise ExecError("INVALID_OPTION_SYNTAX", f"Invalid option name: {k!r}")
        if k in out:
            raise ExecError("DUPLICATE_OPTION", f"Option supplied more than once: {k}")
        out[k] = v
    return out


def cmd_run(args, root, actor):
    options = parse_options(args.option)
    job = create_run(root, actor, args.case_script, args.case_id, args.evidence_id, args.tool, options,
                     args.timeout_seconds, args.min_free_mb, args.approval_ref, args.approved_by,
                     args.background, args.max_parallel,
                     upstream_run_id=getattr(args, "upstream_run_id", None), upstream_artifact=getattr(args, "upstream_artifact", None))
    return job


def job_exit(job):
    st = job.get("status")
    if st == "succeeded":
        return 0
    if st == "failed":
        return 3 if job.get("error_code") in ("EVIDENCE_CHANGED_DURING_RUN", "EVIDENCE_INTEGRITY_FAILED") else 5
    if st == "timed_out":
        return 6
    if st == "cancelled":
        return 7
    if st in ("interrupted",):
        return 8
    return 0 if st in ACTIVE else 1


def cmd_list(args, root, actor):
    cdir = case_paths(root, args.case_id)
    jobs = []
    for p in sorted((cdir / "execution" / "runs").glob("R-*/job.json")):
        try:
            j = read_json(p)
        except Exception:
            continue
        if args.status and j.get("status") != args.status:
            continue
        jobs.append({"run_id": j.get("run_id"), "tool_id": j.get("tool_id"), "evidence_ids": j.get("evidence_ids"),
                     "status": j.get("status"), "exit_code": j.get("exit_code"), "case_job_id": j.get("case_job_id"),
                     "created_at": j.get("created_at"), "started_at": j.get("started_at"), "ended_at": j.get("ended_at"),
                     "error_code": j.get("error_code"), "output_dir": j.get("output_dir")})
    return {"ok": True, "case_id": args.case_id, "job_count": len(jobs), "jobs": jobs}


def cmd_status(args, root, actor):
    job, _ = load_job(root, args.case_id, args.run_id)
    return {"ok": True, "job": enrich_status(job)}


def cmd_logs(args, root, actor):
    job, _ = load_job(root, args.case_id, args.run_id)
    out = {}
    for key, label in (("stdout_path", "stdout"), ("stderr_path", "stderr")):
        p = Path(job.get(key, ""))
        if p.is_file():
            data = p.read_bytes()
            txt = data[-args.tail:].decode("utf-8", errors="replace") if args.tail else ""
            out[label] = {"path": str(p), "size_bytes": len(data), "tail": txt,
                          "sha256": hashlib.sha256(data).hexdigest()}
        else:
            out[label] = {"path": str(p), "size_bytes": 0, "tail": "", "sha256": None}
    return {"ok": True, "run_id": args.run_id, "status": job.get("status"), "logs": out}


def cmd_cancel(args, root, actor):
    job, cdir = load_job(root, args.case_id, args.run_id)
    control, _ = execution_dirs(cdir, job["tool_id"], args.run_id)
    if job.get("status") in TERMINAL:
        return {"ok": True, "run_id": args.run_id, "status": job["status"], "cancel_requested": False,
                "job": enrich_status(job), "message": "Job already terminal"}
    (control / "cancel.flag").write_text(now_iso(), encoding="utf-8")
    deadline = time.time() + args.wait
    while time.time() < deadline:
        time.sleep(0.25)
        cur = read_json(job_path(control))
        if cur.get("status") in TERMINAL:
            return {"ok": True, "run_id": args.run_id, "status": cur["status"], "cancel_requested": True, "job": enrich_status(cur)}
    cur = read_json(job_path(control))
    return {"ok": True, "run_id": args.run_id, "status": cur.get("status"), "cancel_requested": True, "job": enrich_status(cur)}


def cmd_recover(args, root, actor):
    cdir = case_paths(root, args.case_id)
    recovered = []
    now = dt.datetime.now(dt.timezone.utc)
    for p in sorted((cdir / "execution" / "runs").glob("R-*/job.json")):
        try:
            j = read_json(p)
        except Exception:
            continue
        if j.get("status") not in ACTIVE:
            continue
        control = p.parent
        pid = j.get("worker_pid")
        wf = control / "worker.json"
        if wf.is_file():
            try:
                pid = read_json(wf).get("worker_pid") or pid
            except Exception:
                pass
        alive = pid_alive(pid)
        stale = False
        hb = j.get("heartbeat_at") or j.get("started_at") or j.get("queued_at")
        if hb:
            try:
                stale = (now - dt.datetime.fromisoformat(hb.replace("Z", "+00:00"))).total_seconds() > args.stale_seconds
            except Exception:
                stale = False
        if (not alive) or stale:
            # Give a just-created queued job a short grace window before calling it interrupted.
            age = 999
            if hb:
                try:
                    age = (now - dt.datetime.fromisoformat(hb.replace("Z", "+00:00"))).total_seconds()
                except Exception:
                    pass
            if (not alive) and j.get("status") == "queued" and age < 5:
                continue
            j["status"] = "interrupted"; j["phase"] = "finished"; j["ended_at"] = now_iso()
            j["error_code"] = "WORKER_LOST"; j["error_message"] = "Worker process missing or heartbeat stale; recover marked job interrupted"
            j["recovered_at"] = now_iso(); j["recovered_by"] = actor
            save_job(control, j)
            for lp in (cdir / "execution" / "slots").glob("slot-*.lock"):
                try:
                    if read_json(lp).get("run_id") == j.get("run_id"):
                        lp.unlink(missing_ok=True)
                except Exception:
                    pass
            recovered.append({"run_id": j.get("run_id"), "previous_status": "queued/running", "new_status": "interrupted"})
    # Clean stale slot locks too.
    stale_locks = []
    for lp in (cdir / "execution" / "slots").glob("slot-*.lock"):
        try:
            data = read_json(lp)
            if not pid_alive(data.get("pid")):
                stale_locks.append(lp.name); lp.unlink(missing_ok=True)
        except Exception:
            pass
    return {"ok": True, "case_id": args.case_id, "recovered_jobs": recovered, "cleaned_slot_locks": stale_locks}


def cmd_retry(args, root, actor):
    old, cdir = load_job(root, args.case_id, args.run_id)
    if old.get("status") not in ("failed", "timed_out", "cancelled", "interrupted"):
        raise ExecError("RETRY_NOT_ALLOWED", f"Run {args.run_id} status {old.get('status')} cannot be retried", 4)
    # Check evidence matches the original before creating the new run; no outputs are overwritten.
    ev = load_evidence(cdir, args.case_id, old["evidence_ids"][0])
    if sha256_file(Path(ev["storage_path"])) != old["evidence_check"].get("before_sha256"):
        raise IntegrityError("Evidence hash no longer matches original run; retry refused")
    req = old["request"]
    timeout = args.timeout_seconds if args.timeout_seconds else req.get("timeout_seconds", 600)
    return create_run(root, actor, Path(args.case_script), args.case_id, old["evidence_ids"][0], old["tool_id"],
                      req.get("options", {}), timeout, req.get("min_free_mb", 256),
                      req.get("approval_ref", ""), req.get("approved_by", ""), args.background,
                      req.get("max_parallel", 2), parent_run_id=old["run_id"],
                      upstream_run_id=req.get("upstream_run_id"), upstream_artifact=req.get("upstream_artifact"))


def cmd_batch(args, root, actor):
    spec = read_json(Path(args.spec))
    if not isinstance(spec, dict) or not isinstance(spec.get("jobs"), list) or not spec["jobs"]:
        raise ExecError("INVALID_BATCH", "Batch spec must contain a non-empty 'jobs' list")
    if len(spec["jobs"]) > 50:
        raise ExecError("INVALID_BATCH", "Batch supports at most 50 jobs")
    mp = args.max_parallel or int(spec.get("max_parallel", 2))
    runs = []
    for idx, j in enumerate(spec["jobs"]):
        try:
            job = create_run(root, actor, args.case_script, args.case_id, j.get("evidence_id"), j.get("tool"),
                             j.get("options", {}), int(j.get("timeout_seconds", spec.get("timeout_seconds", 600))),
                             int(j.get("min_free_mb", spec.get("min_free_mb", 256))), j.get("approval_ref", ""),
                             j.get("approved_by", ""), True, mp)
            runs.append({"index": idx, "ok": True, "run_id": job["run_id"]})
        except ExecError as e:
            runs.append({"index": idx, "ok": False, "error_code": e.code, "error": e.message})
    # Wait for launched jobs.
    deadline = time.time() + max(120, sum(int(j.get("timeout_seconds", spec.get("timeout_seconds", 600))) for j in spec["jobs"]) + 30)
    results = []
    for r in runs:
        if not r["ok"]:
            results.append(r); continue
        job, cdir = load_job(root, args.case_id, r["run_id"])
        control, _ = execution_dirs(cdir, job["tool_id"], r["run_id"])
        while time.time() < deadline:
            cur = read_json(job_path(control))
            if cur.get("status") in TERMINAL and cur.get("phase") == "finished":
                results.append({"index": r["index"], "ok": cur.get("status") == "succeeded", "run_id": r["run_id"],
                                "status": cur.get("status"), "exit_code": cur.get("exit_code"),
                                "error_code": cur.get("error_code"), "case_job_id": cur.get("case_job_id")})
                break
            time.sleep(0.3)
        else:
            results.append({"index": r["index"], "ok": False, "run_id": r["run_id"], "status": "wait_timeout"})
    return {"ok": all(x.get("ok") for x in results), "case_id": args.case_id, "max_parallel": mp, "results": results}


def cmd_adapter_info(args, root, actor):
    ads = adapter_mod.all_adapters()
    out = []
    for tid, a in sorted(ads.items()):
        exe, err = adapter_mod.resolve_executable(a)
        out.append({"tool_id": tid, "display_name": a.get("display_name"), "category": a.get("category"), "mode": a.get("mode"),
                    "input_mode": a.get("input_mode", "file"), "test_only": bool(a.get("test_only")), "risk_flags": a.get("risk_flags", []),
                    "executable_available": bool(exe), "executable_selected": exe, "executable_error": err,
                    "missing_dependencies": adapter_mod.check_dependencies(a), "options": a.get("options", {}),
                    "success_exit_codes": a.get("success_exit_codes")})
    return {"ok": True, "adapter_count": len(out), "adapters": out}


def dispatch_encoded(b64):
    try:
        raw = base64.b64decode(b64.encode("ascii")).decode("utf-8")
        argv = json.loads(raw)
        if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
            raise ValueError("argv must be list of strings")
    except Exception as e:
        raise ExecError("REMOTE_DISPATCH_INVALID", f"Invalid remote request: {e}")
    return main(argv, internal=True)


def build_parser():
    p = argparse.ArgumentParser(description="Safe Windows DFIR tool execution framework (allowlisted adapters only)")
    p.add_argument("--root", default=os.environ.get("DFIR_CASE_ROOT", DEFAULT_CASE_ROOT))
    p.add_argument("--actor", default=os.environ.get("USERNAME") or os.environ.get("USER") or "analyst")
    p.add_argument("--case-script", default=os.environ.get("DFIR_CASE_SCRIPT", str(DEFAULT_CASE_SCRIPT)))
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("tools"); c.add_argument("--category"); c.add_argument("--search"); c.add_argument("--supported-only", action="store_true"); c.add_argument("--include-excluded", action="store_true")
    c = sub.add_parser("select"); c.add_argument("--tool-id"); c.add_argument("--artifact-id"); c.add_argument("--query")
    c = sub.add_parser("adapter-info")
    c = sub.add_parser("manual-only"); c.add_argument("--tool-id")
    c = sub.add_parser("plan"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.add_argument("--tool", required=True); c.add_argument("--option", action="append", default=[]); c.add_argument("--timeout-seconds", type=int, default=600); c.add_argument("--min-free-mb", type=int, default=256); c.add_argument("--approval-ref", default=""); c.add_argument("--approved-by", default=""); c.add_argument("--upstream-run-id"); c.add_argument("--upstream-artifact")
    c = sub.add_parser("run"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True); c.add_argument("--tool", required=True); c.add_argument("--option", action="append", default=[]); c.add_argument("--timeout-seconds", type=int, default=600); c.add_argument("--min-free-mb", type=int, default=256); c.add_argument("--approval-ref", default=""); c.add_argument("--approved-by", default=""); c.add_argument("--background", action="store_true"); c.add_argument("--max-parallel", type=int, default=2); c.add_argument("--upstream-run-id"); c.add_argument("--upstream-artifact")
    c = sub.add_parser("list"); c.add_argument("--case-id", required=True); c.add_argument("--status")
    c = sub.add_parser("status"); c.add_argument("--case-id", required=True); c.add_argument("--run-id", required=True)
    c = sub.add_parser("logs"); c.add_argument("--case-id", required=True); c.add_argument("--run-id", required=True); c.add_argument("--tail", type=int, default=8192)
    c = sub.add_parser("cancel"); c.add_argument("--case-id", required=True); c.add_argument("--run-id", required=True); c.add_argument("--wait", type=float, default=10)
    c = sub.add_parser("recover"); c.add_argument("--case-id", required=True); c.add_argument("--stale-seconds", type=int, default=60)
    c = sub.add_parser("retry"); c.add_argument("--case-id", required=True); c.add_argument("--run-id", required=True); c.add_argument("--timeout-seconds", type=int); c.add_argument("--background", action="store_true")
    c = sub.add_parser("batch"); c.add_argument("--case-id", required=True); c.add_argument("--spec", required=True); c.add_argument("--max-parallel", type=int)
    c = sub.add_parser("_worker"); c.add_argument("--root", required=True); c.add_argument("--case-id", required=True); c.add_argument("--run-id", required=True); c.add_argument("--actor", required=True); c.add_argument("--case-script", required=True)
    c = sub.add_parser("_dispatch"); c.add_argument("--b64", required=True)
    return p


def main(argv=None, internal=False):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        root = resolve_root(args.root)
        if args.cmd == "_worker":
            res = worker_run(Path(args.root), args.case_id, args.run_id, args.actor, Path(args.case_script))
            print(json.dumps(res, ensure_ascii=False))
            return 0 if res.get("status") == "succeeded" else job_exit(res)
        if args.cmd == "_dispatch":
            return dispatch_encoded(args.b64)
        case_script = Path(args.case_script)
        if args.cmd == "tools": res = cmd_tools(args, root, args.actor); code = 0
        elif args.cmd == "select": res = cmd_select(args, root, args.actor); code = 0
        elif args.cmd == "adapter-info": res = cmd_adapter_info(args, root, args.actor); code = 0
        elif args.cmd == "manual-only": res = cmd_manual_only(args, root, args.actor); code = 0
        elif args.cmd == "plan": res = cmd_plan(args, root, args.actor); code = 0
        elif args.cmd == "run":
            job = cmd_run(args, root, args.actor); res = {"ok": job.get("status") == "succeeded" or args.background, "job": job}; code = 0 if args.background else job_exit(job)
        elif args.cmd == "list": res = cmd_list(args, root, args.actor); code = 0
        elif args.cmd == "status": res = cmd_status(args, root, args.actor); code = 0
        elif args.cmd == "logs": res = cmd_logs(args, root, args.actor); code = 0
        elif args.cmd == "cancel": res = cmd_cancel(args, root, args.actor); code = 0
        elif args.cmd == "recover": res = cmd_recover(args, root, args.actor); code = 0
        elif args.cmd == "retry":
            job = cmd_retry(args, root, args.actor); res = {"ok": job.get("status") == "succeeded" or args.background, "job": job}; code = 0 if args.background else job_exit(job)
        elif args.cmd == "batch": res = cmd_batch(args, root, args.actor); code = 0 if res.get("ok") else 5
        else: raise ExecError("UNKNOWN_COMMAND", "Unknown command")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return code
    except ExecError as e:
        print(json.dumps({"ok": False, "error": {"code": e.code, "message": e.message, **e.extra}}, ensure_ascii=False, indent=2))
        return e.exit_code
    except Exception as e:
        print(json.dumps({"ok": False, "error": {"code": "UNEXPECTED_ERROR", "message": str(e)}}, ensure_ascii=False, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
