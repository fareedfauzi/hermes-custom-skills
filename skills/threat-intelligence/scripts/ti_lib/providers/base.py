"""Shared adapter base for Phase 3A provider adapters."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from ..adapters import BaseAdapter, apply_auth
from ..http import HttpResult
from ..schemas import (SCHEMA_VERSION, make_evidence_ref, make_error, make_observation,
                       make_provider_result, make_query, make_relationship, normalize_entity,
                       utc_now)


class AdapterError(RuntimeError):
    pass


class ProviderAdapter(BaseAdapter):
    """Read-only provider adapter base.

    Subclasses declare OPERATIONS metadata and implement build_request/parse_response.
    Pagination is driven by next_page(); acquisition executes requests through HttpExecutor.
    """

    OPERATIONS: dict[str, dict] = {}
    min_interval: float = 0.0
    default_timeout: float | None = None

    def __init__(self, provider, env, settings, redactor, executor):
        super().__init__(provider, env, settings, redactor, executor)
        self.provider_id = provider["id"]

    # ---------------- metadata / selection ----------------
    def operation_metadata(self, operation: str) -> dict:
        if operation not in self.OPERATIONS:
            raise AdapterError(f"{self.provider_id}: unknown operation '{operation}'")
        return self.OPERATIONS[operation]

    def operations_info(self) -> list[dict]:
        out = []
        for name, meta in self.OPERATIONS.items():
            out.append({
                "provider": self.provider_id, "operation": name, "method": meta.get("method", "GET"),
                "entity_types": meta.get("entity_types", []), "capabilities": meta.get("capabilities", []),
                "query": bool(meta.get("query")), "auto": bool(meta.get("auto", True)),
                "priority": meta.get("priority", 50), "description": meta.get("description", ""),
            })
        return out

    def select_operations(self, entity: dict | None = None, capabilities: list[str] | None = None,
                          options: dict | None = None) -> list[str]:
        options = options or {}
        explicit = options.get("operations") or ([options["operation"]] if options.get("operation") else None)
        if explicit:
            if isinstance(explicit, str):
                explicit = [explicit]
            for name in explicit:
                self.operation_metadata(name)
            return list(explicit)
        caps = set(capabilities or [])
        ranked: list[tuple[int, int, str]] = []
        if entity is not None and entity.get("valid", True) and entity.get("type") not in ("query",):
            et = entity.get("type")
            for name, meta in self.OPERATIONS.items():
                if not meta.get("auto", True):
                    continue
                types = meta.get("entity_types") or []
                if types and et not in types:
                    continue
                # Query-only search/list operations (no entity_types) must not be auto-selected
                # for entity enrichment; they require explicit query text.
                if meta.get("query") and not types:
                    continue
                mcaps = set(meta.get("capabilities") or [])
                if mcaps and caps and not (mcaps & caps):
                    continue
                if mcaps and not caps and not meta.get("default_for_type"):
                    continue
                ranked.append((int(meta.get("priority", 50)), 0 if (mcaps & caps) else 1, name))
        elif options.get("query") or options.get("q"):
            qcaps = set(capabilities or [])
            for name, meta in self.OPERATIONS.items():
                if not meta.get("query") or not meta.get("auto", True):
                    continue
                # Entity-typed operations require an entity; do not auto-select them for a
                # query-only plan (explicit operation specs can still use options/query).
                if meta.get("entity_types"):
                    continue
                mcaps = set(meta.get("capabilities") or [])
                if mcaps and qcaps and not (mcaps & qcaps):
                    continue
                if mcaps and not qcaps and not meta.get("default_query"):
                    continue
                ranked.append((int(meta.get("priority", 50)), 0, name))
        ranked.sort()
        names = [name for _, _, name in ranked]
        limit = options.get("max_operations")
        if isinstance(limit, int) and limit > 0:
            names = names[:limit]
        return names

    # ---------------- request helpers ----------------
    def _auth(self) -> tuple[dict, dict]:
        return apply_auth(self.provider, self.env, self.redactor)

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        raw_base = self.provider.get("base_url", "")
        if not path:
            return raw_base
        base = raw_base.rstrip("/")
        return base + "/" + path.lstrip("/")

    def build_request(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        raise NotImplementedError

    def parse_response(self, result: HttpResult, query: dict) -> dict:
        raise NotImplementedError

    def next_page(self, result_json: Any, query: dict, result: HttpResult | None = None) -> dict | None:
        return None

    def make_provider_query(self, operation: str, entity: dict | None = None, options: dict | None = None) -> dict:
        opts = dict(options or {})
        opts["operation"] = operation
        if entity is None and (opts.get("query") or opts.get("q")):
            qtext = str(opts.get("query") or opts.get("q"))
            ind = {"schema_version": SCHEMA_VERSION, "type": "query", "value": qtext,
                   "canonical": qtext, "valid": True, "reason": ""}
        else:
            ind = entity or {"schema_version": SCHEMA_VERSION, "type": "query", "value": operation,
                             "canonical": operation, "valid": True, "reason": ""}
        # Avoid huge/volatile pagination keys in the deterministic query id.
        id_opts = {k: v for k, v in opts.items() if k not in ("cursor", "page", "page_token", "start", "offset", "skip")}
        query = make_query(self.provider_id, ind, id_opts)
        query["options"] = opts
        return query

    def _request_kwargs(self, method: str, url: str, query: dict, *, params: dict | None = None,
                        json_body: Any = None, data: Any = None, headers: dict | None = None,
                        timeout: float | None = None, max_bytes: int | None = None,
                        min_interval: float | None = None, safe_redirects: bool = False) -> dict:
        ah, ap = self._auth()
        merged_params = dict(params or {})
        merged_params.update(ap)
        merged_headers = dict(headers or {})
        for k, v in ah.items():
            merged_headers[k] = v
        req = {"provider": self.provider_id, "method": method, "url": url, "params": merged_params or None,
               "json_body": json_body, "data": data, "headers": merged_headers or None,
               "query": query}
        tmo = timeout if timeout is not None else (query.get("options", {}).get("timeout") or self.default_timeout)
        if tmo:
            req["timeout"] = float(tmo)
        if max_bytes:
            req["max_bytes"] = int(max_bytes)
        if safe_redirects:
            req["safe_redirects"] = True
        req["min_interval"] = self.min_interval if min_interval is None else float(min_interval)
        return req

    # ---------------- response helpers ----------------
    def _operation(self, query: dict) -> str:
        return str((query.get("options") or {}).get("operation", "unknown"))

    def _meta(self, result: HttpResult, query: dict, **extra) -> dict:
        meta = {
            "operation": self._operation(query),
            "http_status": result.status,
            "url": self.redactor.safe_url(result.url),
            "content_type": result.content_type,
            "bytes_read": result.bytes_read,
            "truncated": result.truncated,
            "incomplete": bool(result.truncated or not result.ok),
            "attempts": result.attempts,
            "native_query": {k: v for k, v in (query.get("options") or {}).items()
                             if k in ("q", "query", "filters", "sections", "fields", "scope", "type", "limit", "page")},
        }
        meta.update(extra)
        return meta

    def _digest(self, result: HttpResult) -> str:
        return hashlib.sha256((result.text or "").encode("utf-8", errors="replace")).hexdigest()[:16]

    def _evidence(self, result: HttpResult, query: dict, retrieved_at: str | None = None) -> dict:
        return make_evidence_ref(self.provider_id, query.get("query_id", "unknown"),
                                 retrieved_at or utc_now(), raw_ref=f"{self.provider_id}:{self._operation(query)}:{result.url}",
                                 digest=self._digest(result))

    def _redact_obj(self, obj: Any) -> Any:
        """Recursively redact loaded secrets/credential shapes from observation values."""
        if isinstance(obj, str):
            return self.redactor.redact(obj)
        if isinstance(obj, list):
            return [self._redact_obj(x) for x in obj]
        if isinstance(obj, tuple):
            return [self._redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self._redact_obj(v) for k, v in obj.items()}
        return obj

    def _obs(self, result: HttpResult, query: dict, entity: dict | None, attribute: str, value: Any, *,
             provider_fields: dict | None = None, verdict: str | None = None, confidence: str | None = None,
             first_seen: str | None = None, last_seen: str | None = None,
             observation_type: str = "enrichment", retrieved_at: str | None = None) -> dict:
        ent = entity if isinstance(entity, dict) and "canonical" in entity else (query.get("indicator") or {})
        value = self._redact_obj(value)
        provider_fields = self._redact_obj(provider_fields or {})
        return make_observation(
            self.provider_id, ent, attribute, value, observation_type=observation_type, verdict=verdict,
            confidence=confidence, first_seen=first_seen, last_seen=last_seen, retrieved_at=retrieved_at,
            provider_fields=provider_fields or {}, query_id=query.get("query_id"),
            evidence_refs=[self._evidence(result, query, retrieved_at)],
        )

    def _rel(self, result: HttpResult, query: dict, source: dict | str, relation: str, target: dict | str, *,
             confidence: str | None = None, provider_fields: dict | None = None,
             retrieved_at: str | None = None) -> dict | None:
        src = source if isinstance(source, dict) and "canonical" in source else normalize_entity(str(source))
        tgt = target if isinstance(target, dict) and "canonical" in target else normalize_entity(str(target))
        if not src.get("valid", False) or not tgt.get("valid", False):
            return None
        return make_relationship(src, relation, tgt, provider=self.provider_id, query_id=query.get("query_id"),
                                 confidence=confidence, retrieved_at=retrieved_at or utc_now(),
                                 evidence_refs=[self._evidence(result, query, retrieved_at)],
                                 provider_fields=provider_fields or {})

    def _make_result(self, query: dict, *, observations=None, relationships=None, status="ok",
                     provider_meta=None, error=None, raw_ref=None) -> dict:
        return make_provider_result(self.provider_id, query.get("query_id", "unknown"), status=status,
                                    observations=observations or [], relationships=[r for r in (relationships or []) if r],
                                    raw_ref=raw_ref, error=error, provider_meta=provider_meta or {})

    def _error_result(self, result: HttpResult, query: dict) -> dict:
        op = self._operation(query)
        http = result.status
        meta = self._meta(result, query)
        if result.status == 404:
            meta["not_found"] = True
            return self._make_result(query, provider_meta=meta)
        if result.truncated:
            err = make_error(self.provider_id, "truncated_response",
                             result.error or f"response truncated at {result.bytes_read} bytes",
                             retryable=True, status_code=http, query_id=query.get("query_id"),
                             details={"incomplete": True})
            meta["incomplete"] = True
            return self._make_result(query, status="partial", provider_meta=meta, error=err)
        if result.auth_failed:
            code, status = "auth_failed", "unsupported"
        elif result.rate_limited:
            code, status = "rate_limited", "quota_blocked"
        elif result.permission_denied:
            code, status = "permission_denied", "quota_blocked"
        elif result.quota_signal:
            code, status = "quota_exhausted", "quota_blocked"
        else:
            code, status = "provider_error", "error"
        err = make_error(self.provider_id, code,
                         self.redactor.truncate_error(result.error or f"HTTP {http}", 300), retryable=bool(http and 500 <= http < 600),
                         status_code=http, query_id=query.get("query_id"), details={"operation": op})
        return self._make_result(query, status=status, provider_meta=meta, error=err)

    @staticmethod
    def _find_entity(item: Any, fallback: dict | None = None) -> dict | None:
        if isinstance(item, dict):
            for key in ("ip", "ip_address", "ipAddress", "host", "hostname", "domain", "name", "url",
                        "sha256_hash", "sha256", "sha1", "md5", "indicator", "value", "resource"):
                val = item.get(key)
                if isinstance(val, str):
                    ent = normalize_entity(val)
                    if ent["valid"]:
                        return ent
            ent = item.get("entity")
            if isinstance(ent, dict) and ent.get("canonical"):
                return ent
        return fallback if isinstance(fallback, dict) and fallback.get("canonical") else None

    def _safe_dict(self, obj: Any, max_keys: int = 60) -> dict:
        if not isinstance(obj, dict):
            return {}
        return {k: obj[k] for k in list(obj.keys())[:max_keys]}


def summarize_records(items: list, max_items: int = 50) -> dict:
    """Bounded structural summary for tests/logging without scalar secret values."""
    items = list(items or [])[:max_items]
    return {"count": len(items), "keys": sorted({k for x in items if isinstance(x, dict) for k in x.keys()})[:40]}
