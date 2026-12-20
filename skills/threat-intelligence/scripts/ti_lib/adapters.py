"""Modular adapter interface and shared read-only probe adapter.

Full per-provider query/response adapters are intentionally deferred to Phase 3A-3C.
Phase 2A provides the interface, authentication helper, and a generic health/probe adapter.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from .config import Redactor, Settings
from .health import HealthTracker
from .http import HttpExecutor, HttpResult
from .registry import BY_ID, PROVIDERS, auth_env_names, credential_status


class AdapterError(RuntimeError):
    pass


class BaseAdapter(ABC):
    """Contract for Phase 3 provider adapters.

    Adapters must be passive/read-only by default, return normalized schemas from
    ti_lib.schemas, and never expose credentials in requests metadata or errors.
    """

    provider_id: str = ""

    def __init__(self, provider: dict, env: dict[str, str], settings: Settings,
                 redactor: Redactor, executor: HttpExecutor):
        self.provider = provider
        self.env = env
        self.settings = settings
        self.redactor = redactor
        self.executor = executor

    def capabilities(self) -> list[str]:
        return list(self.provider.get("capabilities") or [])

    def credentials_available(self) -> bool:
        cred = credential_status(self.provider, self.env)
        return cred["state"] in ("configured", "not_required", "optional_missing")

    @abstractmethod
    def build_request(self, operation: str, entity: dict, options: dict | None = None) -> dict:
        """Return HttpExecutor.request kwargs with auth applied (never logged)."""

    @abstractmethod
    def parse_response(self, result: HttpResult, query: dict) -> dict:
        """Normalize a provider response into ProviderResult schema (Phase 3)."""


class GenericProbeAdapter(BaseAdapter):
    """Minimal shared adapter for health/credential validation; no domain parsing."""

    def __init__(self, provider: dict, env: dict[str, str], settings: Settings,
                 redactor: Redactor, executor: HttpExecutor):
        super().__init__(provider, env, settings, redactor, executor)
        self.provider_id = provider["id"]

    def build_request(self, operation: str = "probe", entity: dict | None = None, options: dict | None = None) -> dict:
        probe = self.provider.get("probe")
        if not probe:
            raise AdapterError(f"provider {self.provider_id} has no validation probe")
        auth_headers, auth_params = apply_auth(self.provider, self.env, self.redactor)
        probe_path = str(probe.get("path", "")).lstrip("/")
        base_url = self.provider.get("base_url", "")
        if not probe_path:
            # base_url already includes the endpoint path (e.g., MB/ThreatFox/MalShare)
            url = base_url
        else:
            url = base_url.rstrip("/") + "/" + probe_path
        params = dict(probe.get("params") or {})
        params.update(auth_params)
        headers = dict(probe.get("headers") or {})
        headers.update(auth_headers)
        return {
            "provider": self.provider_id,
            "method": probe.get("method", "GET"),
            "url": url,
            "headers": headers,
            "params": params or None,
            "json_body": probe.get("json"),
            "data": probe.get("data"),
        }

    def parse_response(self, result: HttpResult, query: dict) -> dict:
        return {
            "provider": self.provider_id,
            "status": "ok" if result.ok else "error",
            "http_status": result.status,
            "schema": schema_summary(result.json_data) if result.json_data is not None else None,
            "content_type": result.content_type,
            "bytes_read": result.bytes_read,
            "truncated": result.truncated,
            "error": result.error,
            "note": "Phase 2A probe adapter returns structural summary only; full parsing deferred to Phase 3.",
        }


@dataclass
class ProbeOutcome:
    provider: str
    status: str
    detail: dict

    def to_dict(self) -> dict:
        return {"provider": self.provider, "status": self.status, "detail": self.detail}


def apply_auth(provider: dict, env: dict[str, str], redactor: Redactor) -> tuple[dict, dict]:
    """Build auth headers/params from registry metadata. Never logs values."""
    auth = provider.get("auth", {})
    atype = auth.get("type", "none")
    headers: dict[str, str] = {}
    params: dict[str, Any] = {}
    if atype == "none":
        return headers, params
    key = ""
    if auth.get("env"):
        key = env.get(auth["env"], "")
        if not key:
            if auth.get("optional") or not provider.get("credential_required", False):
                key = ""
            else:
                raise AdapterError(f"missing credential variable: {auth['env']}")
    if atype == "header":
        if key:
            headers[auth["header"]] = (auth.get("prefix") or "") + key
    elif atype == "bearer":
        if key:
            headers["Authorization"] = f"Bearer {key}"
    elif atype == "query":
        if key:
            params[auth["param"]] = key
    elif atype == "basic":
        import base64
        if key:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{auth.get('user', '')}:{key}".encode()).decode()
    else:
        raise AdapterError(f"unknown auth type: {atype}")
    for qname, envvar in (auth.get("query_env") or {}).items():
        val = env.get(envvar, "")
        if val:
            params[qname] = val
    return headers, params


def schema_summary(obj: Any, depth: int = 2) -> dict:
    """Structural summary without scalar values (prevents accidental secret/PII leakage)."""
    def _summarize(x, d):
        if isinstance(x, dict):
            keys = list(x.keys())
            out = {"type": "object", "keys": keys[:30]}
            if d > 0:
                nested = {}
                for k in keys[:15]:
                    v = x[k]
                    if isinstance(v, (dict, list)):
                        nested[k] = _summarize(v, d - 1)
                if nested:
                    out["children"] = nested
            return out
        if isinstance(x, list):
            out = {"type": "array", "length": len(x)}
            if x and isinstance(x[0], (dict, list)) and d > 0:
                out["item"] = _summarize(x[0], d - 1)
            return out
        return {"type": type(x).__name__}
    return _summarize(obj, depth)


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, type[BaseAdapter]] = {}
        self._instances: dict[str, BaseAdapter] = {}

    def register(self, provider_id: str, adapter_cls: type[BaseAdapter]) -> None:
        self._adapters[provider_id] = adapter_cls
        self._instances.pop(provider_id, None)

    def make(self, provider_id: str, env: dict[str, str], settings: Settings,
             redactor: Redactor, executor: HttpExecutor) -> BaseAdapter:
        if provider_id in self._instances:
            return self._instances[provider_id]
        cls = self._adapters.get(provider_id, GenericProbeAdapter)
        provider = BY_ID[provider_id]
        inst = cls(provider, env, settings, redactor, executor)
        inst.provider_id = provider_id
        self._instances[provider_id] = inst
        return inst

    def clear(self) -> None:
        self._instances.clear()


def select_providers(ids: list[str] | None = None, categories: list[str] | None = None,
                     status_filter: str | None = None) -> list[dict]:
    selected = []
    for p in PROVIDERS:
        if ids and p["id"] not in ids:
            continue
        if categories and p["category"] not in categories:
            continue
        if status_filter and p.get("status") != status_filter:
            continue
        selected.append(p)
    return selected
