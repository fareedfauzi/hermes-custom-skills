#!/usr/bin/env python3
"""Shared helpers for Phase 5B workspace/evidence modules (stdlib only)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
SKILL_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from normalization.errors import NormalizationError  # noqa: E402
from normalization.ingest import ensure_case_layout, resolve_case  # noqa: E402
from normalization.sqlite_store import connect, migrate, verify_case  # noqa: E402
from normalization.util import ensure_inside, read_json, sha256_file, write_json_atomic  # noqa: E402


class WorkspaceError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 2, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_json_atomic_safe(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, obj)


def append_jsonl(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(canonical_json(obj) + "\n")


def read_jsonl(path: Path, limit: int = 100000):
    out = []
    if not path.is_file():
        return out
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            if len(out) >= limit:
                break
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
    return out


def case_dir(root: Path, case_id: str) -> Path:
    try:
        return resolve_case(Path(root), case_id)
    except NormalizationError as exc:
        raise WorkspaceError(exc.code, exc.message, exc.exit_code) from exc


def ensure_workspace_db(case_dir_path: Path, case_id: str):
    """Ensure parsed/case.sqlite3 exists with additive workspace tables (Phase 5B migration 002)."""
    parsed = case_dir_path / "parsed"
    parsed.mkdir(parents=True, exist_ok=True)
    db = parsed / "case.sqlite3"
    conn = connect(db)
    try:
        backups = migrate(conn, db)
        conn.commit()
        verify_case(conn, case_id)
        return conn, db, backups
    except Exception:
        conn.close()
        raise


def readonly_db(case_dir_path: Path, case_id: str):
    db = case_dir_path / "parsed" / "case.sqlite3"
    if not db.is_file():
        raise WorkspaceError("DATABASE_NOT_FOUND", f"No normalized/workspace database for case {case_id}; run ingest or workspace-build", 3)
    conn = connect(db, readonly=True)
    try:
        verify_case(conn, case_id)
        return conn, db
    except Exception:
        conn.close()
        raise


def make_run_id(prefix: str = "EX") -> str:
    return f"{prefix}-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def make_job_id() -> str:
    return "P5B-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def validate_case_id(case_id: str) -> None:
    if not case_id or ".." in case_id or any(c in case_id for c in '/\\:*?"<>|\0'):
        raise WorkspaceError("INVALID_CASE_ID", f"Invalid case ID: {case_id!r}")
