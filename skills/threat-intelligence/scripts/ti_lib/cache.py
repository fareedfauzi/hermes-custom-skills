"""Bounded temporary cache with TTL cleanup (no persistent bulk storage)."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any


class TempCache:
    def __init__(self, root: Path | str, ttl: int = 3600, max_entries: int = 200):
        self.root = Path(root)
        self.ttl = int(ttl)
        self.max_entries = int(max_entries)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def _path(self, key: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in key)[:120]
        return self.root / f"{safe}.json"

    def put(self, key: str, value: Any, ttl: int | None = None) -> None:
        entry = {"created_at": time.time(), "ttl": self.ttl if ttl is None else int(ttl), "value": value}
        path = self._path(key)
        tmp = path.with_suffix(f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(entry, ensure_ascii=False, default=str), encoding="utf-8")
        os.replace(tmp, path)
        self._prune()

    def get(self, key: str) -> Any | None:
        path = self._path(key)
        if not path.exists():
            return None
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            path.unlink(missing_ok=True)
            return None
        age = time.time() - float(entry.get("created_at", 0))
        if age > float(entry.get("ttl", self.ttl)):
            path.unlink(missing_ok=True)
            return None
        return entry.get("value")

    def cleanup(self) -> dict:
        removed = 0
        kept = 0
        now = time.time()
        for p in self.root.glob("*.json"):
            try:
                entry = json.loads(p.read_text(encoding="utf-8"))
                age = now - float(entry.get("created_at", 0))
                if age > float(entry.get("ttl", self.ttl)):
                    p.unlink(missing_ok=True)
                    removed += 1
                else:
                    kept += 1
            except Exception:
                p.unlink(missing_ok=True)
                removed += 1
        return {"removed": removed, "kept": kept, "root": str(self.root)}

    def _prune(self) -> None:
        paths = sorted(self.root.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in paths[self.max_entries:]:
            p.unlink(missing_ok=True)

    def stats(self) -> dict:
        files = list(self.root.glob("*.json"))
        total = sum(p.stat().st_size for p in files if p.exists())
        return {"root": str(self.root), "entries": len(files), "bytes": total, "ttl": self.ttl}
