"""Dynamic provider health and quota state, cached with a TTL (never stores secrets)."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from .config import Redactor, Settings
from .registry import PROVIDERS, BY_ID, credential_status


class HealthTracker:
    def __init__(self, settings: Settings, redactor: Redactor, path: Path | None = None):
        self.settings = settings
        self.redactor = redactor
        self.path = path or (settings.cache_dir / "health" / "health.json")
        self._lock = threading.Lock()
        self._state: dict[str, dict] = self._load()

    def _load(self) -> dict[str, dict]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            now = time.time()
            state = {}
            for k, v in (data.get("providers") or {}).items():
                if isinstance(v, dict) and float(v.get("expires_at", 0)) > now:
                    state[k] = v
            return state
        except Exception:
            return {}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"providers": self._state}, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def _put(self, provider: str, status: str, reason: str = "", ttl: int | None = None,
             reset_at: float | None = None) -> None:
        now = time.time()
        ttl = self.settings.cache_ttl if ttl is None else ttl
        entry = {
            "status": status,
            "reason": self.redactor.truncate_error(reason, 200) if reason else "",
            "checked_at": now,
            "expires_at": now + max(30, ttl),
            "reset_at": reset_at,
        }
        with self._lock:
            self._state[provider] = entry
            self._save()

    def record_from_result(self, provider: str, result) -> None:
        if result.ok:
            self._put(provider, "verified", "live probe ok")
        elif result.auth_failed:
            self._put(provider, "unsupported", "authentication failed (401)")
        elif result.rate_limited or result.quota_signal:
            ttl = int(result.retry_after) if result.retry_after and result.retry_after > 30 else None
            reset_at = (time.time() + result.retry_after) if result.retry_after else None
            self._put(provider, "quota-blocked", "quota/rate limit", ttl=ttl, reset_at=reset_at)
        elif result.permission_denied:
            self._put(provider, "quota-blocked", "permission denied (403)")
        elif result.status in (400, 404, 405, 409) or result.status is None or (result.status or 0) >= 500:
            # Operation/entity-level negative results, bad inputs or transient server/network failures do not
            # change provider capability/permission health (avoids poisoning verified status from a 404 lookup or timeout).
            return
        else:
            self._put(provider, "unsupported", f"HTTP {result.status}: {result.error or ''}")

    def record_failure(self, provider: str, reason: str, detail: str = "") -> None:
        if reason in ("network_error", "timeout", "request_timeout"):
            # Transient network failures are reported per acquisition result/gap, not persisted as provider unsupported.
            return
        self._put(provider, "unsupported", f"{reason}: {detail}")

    def get(self, provider: str) -> dict | None:
        entry = self._state.get(provider)
        if not entry:
            return None
        if float(entry.get("expires_at", 0)) <= time.time():
            with self._lock:
                self._state.pop(provider, None)
            return None
        return entry

    def status_for(self, provider: dict, env: dict[str, str]) -> dict:
        pid = provider["id"]
        cred = credential_status(provider, env)
        base = provider.get("status", "documented")
        if base == "unconfigured" or cred["state"] == "missing":
            status = "unconfigured"
            reason = "credential missing: " + ",".join(cred["missing"])
        else:
            status = base
            reason = provider.get("status_reason", "") if status in ("quota-blocked", "unsupported", "verified") and provider.get("status_reason") else ""
        dyn = self.get(pid)
        if dyn:
            status = dyn.get("status", status)
            reason = dyn.get("reason", reason)
        # Missing mandatory credentials always win over cached verified state.
        if status == "verified" and cred["state"] == "missing":
            status = "unconfigured"
            reason = "credential missing: " + ",".join(cred["missing"])
        return {
            "id": pid,
            "name": provider["name"],
            "category": provider["category"],
            "status": status,
            "reason": reason,
            "credential": cred["state"],
            "credential_configured": cred["configured"],
            "missing_env": cred["missing"],
            "credential_required": provider.get("credential_required", False),
            "dynamic": bool(dyn),
        }


def all_status(env: dict[str, str], health: HealthTracker | None = None) -> list[dict]:
    out = []
    for p in PROVIDERS:
        if health is not None:
            st = health.status_for(p, env)
        else:
            from .registry import credential_status as cs
            cred = cs(p, env)
            base = p.get("status", "documented")
            status = "unconfigured" if (base == "unconfigured" or cred["state"] == "missing") else base
            st = {"id": p["id"], "name": p["name"], "category": p["category"], "status": status,
                  "reason": ("credential missing: " + ",".join(cred["missing"])) if cred["state"] == "missing" else (p.get("status_reason", "") if status in ("quota-blocked", "unsupported") else ""),
                  "credential": cred["state"], "credential_configured": cred["configured"],
                  "missing_env": cred["missing"], "credential_required": p.get("credential_required", False),
                  "dynamic": False}
        out.append(st)
    return out
