from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import time
import uuid
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
SKILL_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from normalization.errors import NormalizationError  # noqa: E402
from normalization.ingest import resolve_case  # noqa: E402
from normalization.sqlite_store import connect, verify_case  # noqa: E402
from normalization.util import ensure_inside, read_json, write_json_atomic  # noqa: E402

CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
NS_ENTITY = uuid.UUID("c9a1c7e7-5a5d-5b1a-9a0a-2f3cb1d1a001")
NS_TIMELINE = uuid.UUID("c9a1c7e7-5a5d-5b1a-9a0a-2f3cb1d1a002")
NS_REL = uuid.UUID("c9a1c7e7-5a5d-5b1a-9a0a-2f3cb1d1a003")
NS_FINDING = uuid.UUID("c9a1c7e7-5a5d-5b1a-9a0a-2f3cb1d1a004")

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
SID_RE = re.compile(r"^S-1-\d+(?:-\d+)+$", re.I)
UUID_RE = re.compile(r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$", re.I)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
MD5_RE = re.compile(r"^[0-9a-f]{32}$", re.I)
SHA1_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


class Phase4IError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 2, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}


def clean_output(exc: Exception) -> dict:
    if isinstance(exc, (Phase4IError, NormalizationError)):
        return {"ok": False, "error": {"code": exc.code, "message": exc.message, "details": getattr(exc, "details", {})}}
    return {"ok": False, "error": {"code": "UNEXPECTED_ERROR", "message": str(exc), "details": {}}}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_id(prefix: str, length: int = 6) -> str:
    return prefix + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:length]


def deterministic_id(prefix: str, namespace: uuid.UUID, *parts: str) -> str:
    return prefix + str(uuid.uuid5(namespace, "|".join(str(p) for p in parts)))


def read_json_file(path: Path) -> dict:
    try:
        return read_json(path)
    except NormalizationError as exc:
        raise Phase4IError(exc.code, exc.message, exc.exit_code) from exc


def write_json_file(path: Path, value) -> None:
    write_json_atomic(path, value)


def read_jsonl(path: Path, limit: int | None = None) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    with path.open("r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
            if limit is not None and len(out) >= limit:
                break
    return out


def parse_jsonish(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return default
    return default


def case_context(root: str | Path, case_id: str) -> dict:
    root = Path(root).expanduser()
    try:
        case_dir = resolve_case(root, case_id)
    except NormalizationError as exc:
        raise Phase4IError(exc.code, exc.message, exc.exit_code) from exc
    db_path = case_dir / "parsed" / "case.sqlite3"
    return {"root": root, "case_id": case_id, "case_dir": case_dir, "db_path": db_path}


def load_case_metadata(case_dir: Path) -> dict:
    meta = read_json_file(case_dir / "case.json")
    if meta.get("case_id") != case_dir.name:
        raise Phase4IError("CASE_ISOLATION_VIOLATION", "case.json ID does not match case directory", 3)
    return meta


class Phase4ILock:
    def __init__(self, case_dir: Path, actor: str = "dfir_correlation", stale_seconds: int = 1800):
        self.path = case_dir / ".phase4i.lock"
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
                raise Phase4IError("PHASE4I_LOCKED", f"Phase 4I state is locked: {self.path}", 5)
            shutil.rmtree(self.path, ignore_errors=True)
            try:
                self.path.mkdir()
            except FileExistsError as exc:
                raise Phase4IError("PHASE4I_LOCKED", f"Phase 4I state is locked: {self.path}", 5) from exc
        write_json_atomic(self.path / "owner.json", {"pid": os.getpid(), "actor": self.actor, "started_at": now_iso()})
        return self

    def __exit__(self, exc_type, exc, tb):
        shutil.rmtree(self.path, ignore_errors=True)
        return False


def subdir_inside(case_dir: Path, name: str) -> Path:
    path = case_dir / name
    path.mkdir(parents=True, exist_ok=True)
    try:
        return ensure_inside(path, case_dir)
    except NormalizationError as exc:
        raise Phase4IError(exc.code, exc.message, exc.exit_code) from exc


def open_ro(db_path: Path, case_id: str) -> sqlite3.Connection:
    if not db_path.is_file():
        raise Phase4IError("NO_NORMALIZED_DATABASE", f"Normalized database not found: {db_path}", 3)
    try:
        conn = connect(db_path, readonly=True)
        verify_case(conn, case_id)
        return conn
    except NormalizationError as exc:
        raise Phase4IError(exc.code, exc.message, exc.exit_code) from exc


def load_evidence_map(case_dir: Path) -> dict:
    items = {}
    ev_dir = case_dir / "evidence"
    if ev_dir.is_dir():
        for path in sorted(ev_dir.glob("E-*.json")):
            try:
                rec = read_json_file(path)
            except Exception:
                continue
            eid = rec.get("evidence_id")
            if eid:
                items[eid] = rec
    return items


def load_hosts(case_dir: Path) -> dict:
    hosts = {}
    hdir = case_dir / "hosts"
    if hdir.is_dir():
        for path in sorted(hdir.glob("H-*.json")):
            try:
                rec = read_json_file(path)
            except Exception:
                continue
            hid = rec.get("host_id")
            if hid:
                hosts[hid] = rec
    return hosts


def load_custody(case_dir: Path) -> list[dict]:
    return read_jsonl(case_dir / "custody" / "custody.jsonl")


def load_investigations(case_dir: Path, investigation_id: str | None = None) -> list[dict]:
    items = []
    idir = case_dir / "investigations"
    if not idir.is_dir():
        return items
    paths = [idir / f"{investigation_id}.json"] if investigation_id else sorted(idir.glob("INV-*.json"))
    for p in paths:
        if not p.is_file():
            if investigation_id:
                raise Phase4IError("INVESTIGATION_NOT_FOUND", f"Investigation not found: {investigation_id}")
            continue
        try:
            state = read_json_file(p)
        except Exception:
            continue
        if investigation_id and state.get("investigation_id") != investigation_id:
            raise Phase4IError("INVESTIGATION_NOT_FOUND", f"Investigation mismatch: {investigation_id}")
        items.append(state)
    return items


def atomic_replace_db(tmp_path: Path, final_path: Path) -> None:
    final_path.parent.mkdir(parents=True, exist_ok=True)
    os.replace(tmp_path, final_path)


def normalize_text(value) -> str:
    return " ".join(str(value).strip().lower().split())


def normalize_host(value) -> str:
    return normalize_text(value)


def normalize_user(value) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if " (S-1-" in text:
        text = text.split(" (S-1-", 1)[0]
    text = text.strip().strip('"')
    if normalize_text(text) in ("", "-", "none", "null", "n/a"):
        return ""
    if SID_RE.fullmatch(text):
        return ""
    return text.casefold()


def normalize_sid(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().upper()
    return text if SID_RE.fullmatch(text) else ""


def normalize_path(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().strip('"')
    if not text or text in (".", "-"):
        return ""
    text = text.replace("/", "\\")
    while "\\\\" in text[2:] if len(text) > 2 else False:
        text = text[:2] + text[2:].replace("\\\\", "\\")
    return text.rstrip("\\").casefold()


def normalize_domain(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().strip('"').rstrip(".").casefold()
    if text in ("", "-", "none", "null", "n/a"):
        return ""
    return text


def normalize_ip(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    if not text or text in ("-", "none", "null"):
        return ""
    if IPV4_RE.fullmatch(text):
        parts = [int(x) for x in text.split(".")]
        if all(0 <= x <= 255 for x in parts):
            return text
    if ":" in text and len(text) >= 2 and re.fullmatch(r"[0-9a-f:.]+", text):
        return text
    return ""


def normalize_hash(value) -> tuple[str, str]:
    if value is None:
        return "", ""
    text = str(value).strip().lower()
    if SHA256_RE.fullmatch(text):
        return "hash_sha256", text
    if SHA1_RE.fullmatch(text):
        return "hash_sha1", text
    if MD5_RE.fullmatch(text):
        return "hash_md5", text
    return "", ""


def normalize_session(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    if text in ("", "-", "none", "null", "0", "0x0"):
        return ""
    return text


def normalize_guid(value) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower().strip("{}")
    return text if UUID_RE.fullmatch(text) else ""


def parse_iso(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def parse_filter_time(value: str) -> dt.datetime:
    parsed = parse_iso(value)
    if parsed is None:
        raise Phase4IError("INVALID_TIME_FILTER", f"Time filter must be ISO-8601 with timezone: {value!r}")
    return parsed


def ordinal_confidence(level: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3}.get(level, 0)


def min_confidence(levels) -> str:
    values = [ordinal_confidence(x) for x in levels]
    if not values:
        return "none"
    inv = {0: "none", 1: "low", 2: "medium", 3: "high"}
    return inv[min(values)]
