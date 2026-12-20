"""Shared, bounded HTTP execution layer: auth-agnostic, secret-redacting, retrying."""
from __future__ import annotations

import json
import threading
import time
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

import requests

from .config import Redactor, Settings

RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}
RATE_HEADER_PREFIXES = ("x-ratelimit", "rate-limit", "retry-after", "x-limited-for", "x-rate-limit")


@dataclass
class HttpResult:
    provider: str
    method: str
    url: str
    status: int | None = None
    ok: bool = False
    content_type: str = ""
    bytes_read: int = 0
    truncated: bool = False
    attempts: int = 0
    elapsed_ms: int = 0
    error: str | None = None
    retry_after: float | None = None
    rate_limited: bool = False
    quota_signal: bool = False
    auth_failed: bool = False
    permission_denied: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    json_data: Any = None
    text: str = ""
    raw: bytes = b""

    def summary(self) -> dict:
        out = {
            "provider": self.provider,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "ok": self.ok,
            "content_type": self.content_type,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
            "attempts": self.attempts,
            "elapsed_ms": self.elapsed_ms,
        }
        if self.error:
            out["error"] = self.error
        if self.retry_after is not None:
            out["retry_after"] = self.retry_after
        if self.rate_limited:
            out["rate_limited"] = True
        if self.quota_signal:
            out["quota_signal"] = True
        if self.auth_failed:
            out["auth_failed"] = True
        if self.permission_denied:
            out["permission_denied"] = True
        if self.headers:
            out["rate_headers"] = self.headers
        return out


@dataclass
class PaginationResult:
    items: list[Any] = field(default_factory=list)
    pages: int = 0
    complete: bool = False
    error: str | None = None
    cursors: list[Any] = field(default_factory=list)


class RateLimiter:
    """Simple per-provider minimum interval limiter (thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: dict[str, float] = {}

    def wait(self, key: str, min_interval: float, sleep_fn: Callable[[float], None] = time.sleep) -> None:
        if min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            last = self._last.get(key, 0.0)
            wait_for = min_interval - (now - last)
            if wait_for > 0:
                sleep_fn(wait_for)
                now = time.monotonic()
            self._last[key] = now


class HttpExecutor:
    """Deterministic, read-only HTTP execution with bounded response processing.

    Auth headers/params are supplied by adapters. Secrets must never be placed in
    returned metadata: only scheme://host/path is retained, and errors are redacted.
    """

    def __init__(self, settings: Settings, redactor: Redactor,
                 session: Any | None = None, sleep_fn: Callable[[float], None] = time.sleep,
                 rate_limiter: RateLimiter | None = None, health=None):
        self.settings = settings
        self.redactor = redactor
        self.session = session or requests.Session()
        self.sleep = sleep_fn
        self.rate_limiter = rate_limiter or RateLimiter()
        self.health = health

    def _rate_headers(self, headers: dict[str, str]) -> dict[str, str]:
        out = {}
        for k, v in headers.items():
            lk = k.lower()
            if any(lk.startswith(p) or p in lk for p in RATE_HEADER_PREFIXES):
                out[lk] = str(self.redactor.redact(v))[:120]
        return out

    def request(self, provider: str, method: str, url: str, *, headers: dict[str, str] | None = None,
                params: dict[str, Any] | None = None, json_body: Any = None, data: Any = None,
                max_bytes: int | None = None, timeout: float | None = None,
                max_retries: int | None = None, min_interval: float = 0.0,
                retry_statuses: Iterable[int] = RETRYABLE_STATUS,
                allow_status: Iterable[int] = (),
                safe_redirects: bool = False) -> HttpResult:
        method = method.upper()
        safe_url = self.redactor.safe_url(url)
        res = HttpResult(provider=provider, method=method, url=safe_url)
        limit_bytes = max_bytes or self.settings.max_bytes
        req_timeout = timeout or self.settings.timeout
        retries = self.settings.max_retries if max_retries is None else max_retries
        allow = set(allow_status)
        retry_set = set(retry_statuses)
        req_headers = {"User-Agent": "HermesTI/2.0", "Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        start = time.monotonic()
        last_error: str | None = None
        for attempt in range(1, retries + 2):
            res.attempts = attempt
            try:
                self.rate_limiter.wait(provider, min_interval, self.sleep)
                if safe_redirects:
                    # Explicit public-URL guard for generic external feed/article fetches:
                    # validate the initial URL and every redirect hop before following it.
                    from .extraction import safe_public_url
                    current_url = url
                    current_params = params
                    current_method = method
                    current_headers = dict(req_headers)
                    for hop in range(6):
                        try:
                            safe_public_url(current_url)
                        except ValueError as exc:
                            res.status = 403
                            res.ok = False
                            res.url = self.redactor.safe_url(current_url)
                            res.permission_denied = True
                            res.error = self.redactor.truncate_error(f"unsafe_url: {exc}")
                            res.elapsed_ms = int((time.monotonic() - start) * 1000)
                            if self.health is not None:
                                self.health.record_failure(provider, "unsafe_url", res.error)
                            return res
                        resp = self.session.request(current_method, current_url, headers=current_headers,
                                                    params=current_params, json=json_body, data=data,
                                                    timeout=req_timeout, stream=True, allow_redirects=False)
                        status = int(resp.status_code)
                        if status in (301, 302, 303, 307, 308):
                            loc = resp.headers.get("location") or resp.headers.get("Location")
                            resp.close()
                            if not loc:
                                res.status = status
                                res.ok = False
                                res.error = "redirect_missing_location"
                                res.elapsed_ms = int((time.monotonic() - start) * 1000)
                                if self.health is not None:
                                    self.health.record_failure(provider, "redirect_error", res.error)
                                return res
                            next_url = urljoin(current_url, str(loc))
                            try:
                                safe_public_url(next_url)
                            except ValueError as exc:
                                res.status = 403
                                res.ok = False
                                res.url = self.redactor.safe_url(current_url)
                                res.permission_denied = True
                                res.error = self.redactor.truncate_error(f"unsafe_redirect: {exc}")
                                res.elapsed_ms = int((time.monotonic() - start) * 1000)
                                if self.health is not None:
                                    self.health.record_failure(provider, "unsafe_redirect", res.error)
                                return res
                            current_url = next_url
                            current_params = None
                            if status == 303:
                                current_method = "GET"
                            continue
                        url = current_url
                        res.url = self.redactor.safe_url(current_url)
                        break
                    else:
                        res.status = 310
                        res.ok = False
                        res.url = self.redactor.safe_url(current_url)
                        res.error = "too_many_redirects"
                        res.elapsed_ms = int((time.monotonic() - start) * 1000)
                        return res
                else:
                    resp = self.session.request(method, url, headers=req_headers, params=params,
                                                json=json_body, data=data, timeout=req_timeout,
                                                stream=True, allow_redirects=True)
                    status = int(resp.status_code)
                content_type = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
                chunks: list[bytes] = []
                size = 0
                truncated = False
                try:
                    for chunk in resp.iter_content(chunk_size=32768):
                        if not chunk:
                            continue
                        if size + len(chunk) > limit_bytes:
                            keep = max(0, limit_bytes - size)
                            if keep:
                                chunks.append(chunk[:keep])
                                size += keep
                            truncated = True
                            break
                        chunks.append(chunk)
                        size += len(chunk)
                finally:
                    resp.close()
                raw = b"".join(chunks)
                text = raw.decode("utf-8", errors="replace")
                res.status = status
                res.content_type = content_type
                res.bytes_read = size
                res.truncated = truncated
                res.headers = self._rate_headers(dict(resp.headers))
                res.text = text
                res.raw = raw
                res.ok = (200 <= status < 300) or (status in allow)
                # Signals for health/quota handling
                body_lower = text[:2000].lower()
                res.rate_limited = status == 429 or "rate limit" in body_lower or "too many requests" in body_lower
                res.quota_signal = status == 429 or status == 402 or (
                    status == 422 and ("credit" in body_lower or "quota" in body_lower or "limit" in body_lower)
                ) or ("quota" in body_lower and status in (403, 422, 429))
                res.auth_failed = status == 401 or ("invalid api key" in body_lower) or ("bad credentials" in body_lower)
                res.permission_denied = status == 403 and not res.auth_failed
                retry_after = None
                ra = resp.headers.get("retry-after") or resp.headers.get("x-limited-for")
                if ra:
                    try:
                        retry_after = float(str(ra).strip().replace("ms", "")) / (1000.0 if str(ra).strip().endswith("ms") else 1.0)
                    except ValueError:
                        retry_after = None
                res.retry_after = retry_after
                # Parse JSON if plausible and not truncated
                if res.ok and not truncated:
                    if "json" in content_type or (text.lstrip().startswith(("{", "["))):
                        try:
                            res.json_data = json.loads(text)
                        except Exception:
                            res.json_data = None
                elif res.ok and truncated:
                    res.json_data = None
                elif not res.ok:
                    msg = None
                    try:
                        parsed = json.loads(text) if text.strip() else None
                        if isinstance(parsed, dict):
                            for key in ("error", "message", "detail", "errors"):
                                if key in parsed:
                                    msg = parsed[key]
                                    break
                    except Exception:
                        msg = None
                    if msg is None:
                        msg = text[:240]
                    res.error = self.redactor.truncate_error(msg if isinstance(msg, str) else json.dumps(msg), 300)
                elapsed_ms = int((time.monotonic() - start) * 1000)
                res.elapsed_ms = elapsed_ms
                if self.health is not None:
                    self.health.record_from_result(provider, res)
                if not res.ok and status in retry_set and attempt <= retries:
                    wait_for = retry_after if retry_after is not None else self.settings.backoff_base * (2 ** (attempt - 1))
                    if wait_for <= self.settings.max_retry_wait:
                        self.sleep(wait_for)
                        continue
                elif not res.ok and status in (408, 425) and attempt <= retries:
                    self.sleep(self.settings.backoff_base * (2 ** (attempt - 1)))
                    continue
                return res
            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                if attempt <= retries:
                    self.sleep(min(self.settings.backoff_base * (2 ** (attempt - 1)), self.settings.max_retry_wait))
                    continue
                break
            except Exception as exc:
                last_error = self.redactor.truncate_error(f"{type(exc).__name__}: {exc}")
                break
        res.ok = False
        res.error = last_error or "request failed"
        res.elapsed_ms = int((time.monotonic() - start) * 1000)
        if self.health is not None:
            self.health.record_failure(provider, "network_error", res.error)
        return res

    def execute_many(self, calls: list[dict]) -> list[HttpResult]:
        """Run independent requests concurrently; preserve order; partial failures returned per call."""
        if not calls:
            return []
        results: list[HttpResult | None] = [None] * len(calls)

        def _run(idx: int, kwargs: dict) -> tuple[int, HttpResult]:
            try:
                return idx, self.request(**kwargs)
            except Exception as exc:  # defensive: executor should not raise
                provider = str(kwargs.get("provider", "unknown"))
                return idx, HttpResult(provider=provider, method=str(kwargs.get("method", "GET")).upper(),
                                       url=self.redactor.safe_url(str(kwargs.get("url", ""))), ok=False,
                                       error=self.redactor.truncate_error(f"{type(exc).__name__}: {exc}"))

        workers = max(1, min(self.settings.concurrency, len(calls)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_run, i, c) for i, c in enumerate(calls)]
            for fut in as_completed(futures):
                idx, result = fut.result()
                results[idx] = result
        return [r for r in results if r is not None]


def paginate(fetch_page: Callable[..., Any], *, max_pages: int = 5, page_limit: int = 50,
             start_cursor: Any = None, max_items: int | None = None) -> PaginationResult:
    """Generic bounded pagination helper.

    fetch_page(cursor, limit) must return either:
      - a dict with items (list) and next_cursor/cursor/next (optional), or
      - a tuple (items, next_cursor).
    Duplicate cursors, partial failures and max-page boundaries are reported, never hidden.
    """
    out = PaginationResult()
    cursor = start_cursor
    seen: set[str] = set()
    while out.pages < max_pages:
        if cursor is not None:
            key = str(cursor)
            if key in seen:
                out.error = "duplicate_cursor"
                break
            seen.add(key)
        try:
            page = fetch_page(cursor, page_limit)
        except Exception as exc:
            out.error = f"partial_failure: {type(exc).__name__}: {exc}"[:240]
            break
        out.pages += 1
        if isinstance(page, tuple) and len(page) == 2:
            items, next_cursor = page
        elif isinstance(page, dict):
            items = page.get("items")
            if items is None:
                items = page.get("data", page.get("results", []))
            next_cursor = page.get("next_cursor", page.get("next", page.get("cursor")))
        else:
            out.error = "malformed_page"
            break
        if not isinstance(items, list):
            out.error = "malformed_items"
            break
        out.items.extend(items)
        out.cursors.append(cursor)
        if max_items is not None and len(out.items) >= max_items:
            out.items = out.items[:max_items]
            out.complete = False
            out.error = out.error or "max_items_reached"
            break
        if not next_cursor:
            out.complete = True
            break
        cursor = next_cursor
    else:
        out.complete = False
        out.error = out.error or "max_pages_reached"
    return out
