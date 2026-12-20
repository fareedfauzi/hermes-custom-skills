"""Configuration, environment loading and secret redaction for Hermes TI."""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ENV_PATH_DEFAULT = Path.home() / ".hermes" / ".env"
SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PASS|PAT|CREDENTIAL|AUTH)$", re.I)
SECRET_ARG_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{6,}")
SECRET_QUERY_RE = re.compile(r"(?i)((?:api[_-]?key|key|token|apikey|authorization|secret)=)[^&\s\"']+")
SECRET_HEADER_RE = re.compile(r"(?i)((?:x-api-key|api-key|authorization|x-otx-api-key)\s*[:=]\s*)[^\s\"']+")


def load_env(path: Path | str | None = None) -> dict[str, str]:
    """Parse a dotenv file without logging or returning values to callers that print them."""
    p = Path(path) if path else ENV_PATH_DEFAULT
    env: dict[str, str] = {}
    if not p.exists():
        return env
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        m = re.match(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
        if not m:
            continue
        val = m.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        env[m.group(1)] = val
    return env


@dataclass
class Settings:
    concurrency: int = 4
    timeout: float = 30.0
    max_retries: int = 2
    backoff_base: float = 0.5
    max_retry_wait: float = 5.0
    max_bytes: int = 1_500_000
    page_limit: int = 50
    max_pages: int = 5
    recursion_depth: int = 2
    max_nodes: int = 50
    cache_ttl: int = 3600
    cache_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("HERMES_TI_CACHE_DIR", str(Path(tempfile.gettempdir()) / "hermes-ti-cache"))
    ))
    env_path: Path = field(default_factory=lambda: Path(
        os.environ.get("HERMES_TI_ENV_PATH", str(ENV_PATH_DEFAULT))
    ))

    @classmethod
    def from_env(cls, env_path: Path | None = None) -> "Settings":
        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, default))
            except (TypeError, ValueError):
                return default

        def _float(name: str, default: float) -> float:
            try:
                return float(os.environ.get(name, default))
            except (TypeError, ValueError):
                return default

        return cls(
            concurrency=max(1, _int("HERMES_TI_CONCURRENCY", 4)),
            timeout=max(1.0, _float("HERMES_TI_TIMEOUT", 30.0)),
            max_retries=max(0, _int("HERMES_TI_MAX_RETRIES", 2)),
            backoff_base=max(0.0, _float("HERMES_TI_BACKOFF_BASE", 0.5)),
            max_retry_wait=max(0.0, _float("HERMES_TI_MAX_RETRY_WAIT", 5.0)),
            max_bytes=max(1024, _int("HERMES_TI_MAX_BYTES", 1_500_000)),
            page_limit=max(1, _int("HERMES_TI_PAGE_LIMIT", 50)),
            max_pages=max(1, _int("HERMES_TI_MAX_PAGES", 5)),
            recursion_depth=max(0, _int("HERMES_TI_RECURSION_DEPTH", 2)),
            max_nodes=max(1, _int("HERMES_TI_MAX_NODES", 50)),
            cache_ttl=max(0, _int("HERMES_TI_CACHE_TTL", 3600)),
            cache_dir=Path(os.environ.get("HERMES_TI_CACHE_DIR", str(Path(tempfile.gettempdir()) / "hermes-ti-cache"))),
            env_path=Path(env_path or os.environ.get("HERMES_TI_ENV_PATH", str(ENV_PATH_DEFAULT))),
        )

    def public_dict(self) -> dict:
        return {
            "concurrency": self.concurrency,
            "timeout": self.timeout,
            "max_retries": self.max_retries,
            "backoff_base": self.backoff_base,
            "max_retry_wait": self.max_retry_wait,
            "max_bytes": self.max_bytes,
            "page_limit": self.page_limit,
            "max_pages": self.max_pages,
            "recursion_depth": self.recursion_depth,
            "max_nodes": self.max_nodes,
            "cache_ttl": self.cache_ttl,
            "cache_dir": str(self.cache_dir),
        }


class Redactor:
    """Removes loaded secrets and common credential shapes from any string."""

    def __init__(self, env: dict[str, str], extra_secrets: list[str] | None = None):
        vals = [v for k, v in env.items() if SECRET_NAME_RE.search(k) and len(v) >= 6]
        if extra_secrets:
            vals.extend(v for v in extra_secrets if v)
        self._secrets = sorted(set(vals), key=len, reverse=True)

    def redact(self, text: object) -> object:
        if text is None:
            return None
        s = str(text)
        for value in self._secrets:
            if value and value in s:
                s = s.replace(value, "***REDACTED***")
        s = SECRET_ARG_RE.sub(r"\1***REDACTED***", s)
        s = SECRET_QUERY_RE.sub(r"\1***REDACTED***", s)
        s = SECRET_HEADER_RE.sub(r"\1***REDACTED***", s)
        return s

    def safe_url(self, url: str) -> str:
        """Return scheme://host/path only; query strings may contain credentials."""
        try:
            from urllib.parse import urlsplit
            p = urlsplit(url)
            host = p.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{p.port}" if p.port else ""
            return f"{p.scheme}://{host}{port}{p.path}"
        except Exception:
            return str(self.redact(url))

    def truncate_error(self, text: object, limit: int = 240) -> str:
        return str(self.redact(text))[:limit]
