from __future__ import annotations

import base64
import json
import re
from pathlib import Path

CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class IntelligenceError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 2):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code

    def as_dict(self):
        return {"ok": False, "error": {"code": self.code, "message": self.message}}


def case_paths(root, case_id: str):
    if not isinstance(case_id, str) or not CASE_RE.fullmatch(case_id) or ".." in case_id:
        raise IntelligenceError("INVALID_CASE_ID", "case_id must be a simple case-local identifier")
    root = Path(root).expanduser().resolve()
    case_dir = (root / "cases" / case_id).resolve()
    cases_dir = (root / "cases").resolve()
    if case_dir.parent != cases_dir:
        raise IntelligenceError("INVALID_CASE_ID", "case path escapes the cases directory", 3)
    if not (case_dir / "case.json").is_file():
        raise IntelligenceError("CASE_NOT_FOUND", f"case not found: {case_id}", 3)
    source_db = case_dir / "parsed" / "case.sqlite3"
    if not source_db.is_file():
        raise IntelligenceError("NORMALIZED_DB_NOT_FOUND", "normalized case database not found", 3)
    intel_dir = case_dir / "intelligence"
    return root, case_dir, source_db, intel_dir


def encode_cursor(kind: str, values: list):
    raw = json.dumps({"v": 1, "kind": kind, "values": values}, separators=(",", ":"), ensure_ascii=False).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(token: str | None, kind: str, width: int):
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        obj = json.loads(raw)
        if obj != {"v": 1, "kind": kind, "values": obj.get("values")} or len(obj["values"]) != width:
            raise ValueError
        return obj["values"]
    except Exception as exc:
        raise IntelligenceError("INVALID_CURSOR", "cursor is invalid for this query") from exc


def bounded_limit(limit: int):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
        raise IntelligenceError("INVALID_LIMIT", "limit must be between 1 and 1000")
    return limit


def norm(value):
    return str(value).strip().casefold() if value not in (None, "") else None


def safe_json(value, default):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
        return parsed if parsed is not None else default
    except Exception:
        return default
