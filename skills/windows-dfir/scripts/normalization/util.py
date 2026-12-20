from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path

from .errors import NormalizationError

CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
RUN_RE = re.compile(r"^R-\d{8}-\d{6}-[a-f0-9]{6}$")
EVIDENCE_RE = re.compile(r"^E-\d{3,}$")
INGESTION_RE = re.compile(r"^I-\d{8}-\d{6}-[a-f0-9]{6}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_ingestion_id() -> str:
    return "I-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def validate_id(kind: str, value: str) -> None:
    patterns = {"case": CASE_RE, "run": RUN_RE, "evidence": EVIDENCE_RE, "ingestion": INGESTION_RE}
    pattern = patterns[kind]
    if not value or not pattern.fullmatch(value) or (kind == "case" and ".." in value):
        raise NormalizationError(f"INVALID_{kind.upper()}_ID", f"Invalid {kind} ID: {value!r}")


def read_json(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            value = json.load(handle)
    except FileNotFoundError:
        raise
    except (OSError, json.JSONDecodeError) as exc:
        raise NormalizationError("INVALID_JSON_DOCUMENT", f"Cannot read JSON {path}: {exc}", 5) from exc
    if not isinstance(value, dict):
        raise NormalizationError("INVALID_JSON_DOCUMENT", f"Expected JSON object in {path}", 5)
    return value


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def write_json_atomic(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, ensure_ascii=False, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def append_jsonl(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(canonical_json(value) + "\n")
        handle.flush()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_inside(path: Path, parent: Path, code: str = "OUTPUT_PATH_ESCAPE") -> Path:
    if path.is_symlink():
        raise NormalizationError(code, f"Symlink/reparse output is not accepted: {path}", 3)
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(parent.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise NormalizationError(code, f"Path escapes expected directory: {path}", 3) from exc
    return resolved


class CaseLock:
    def __init__(self, case_dir: Path, actor: str, stale_seconds: int = 3600):
        self.path = case_dir / ".normalization.lock"
        self.actor = actor
        self.stale_seconds = stale_seconds

    def __enter__(self):
        try:
            self.path.mkdir()
        except FileExistsError:
            owner = self.path / "owner.json"
            try:
                if owner.exists():
                    stale = time.time() - owner.stat().st_mtime > self.stale_seconds
                else:
                    stale = time.time() - self.path.stat().st_mtime > self.stale_seconds
            except OSError:
                stale = False
            if not stale:
                raise NormalizationError("CASE_LOCKED", f"Normalization publication is locked: {self.path}", 5)
            shutil.rmtree(self.path, ignore_errors=True)
            try:
                self.path.mkdir()
            except FileExistsError as exc:
                raise NormalizationError("CASE_LOCKED", f"Normalization publication is locked: {self.path}", 5) from exc
        write_json_atomic(self.path / "owner.json", {"pid": os.getpid(), "actor": self.actor, "started_at": now_iso()})
        return self

    def __exit__(self, exc_type, exc, tb):
        shutil.rmtree(self.path, ignore_errors=True)
        return False
