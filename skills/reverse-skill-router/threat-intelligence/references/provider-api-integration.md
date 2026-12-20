# Provider API Integration — Verified Patterns

Use this reference when wiring or validating threat-intelligence provider APIs. Re-verify base URLs, auth headers, and current entitlement with a safe read-only probe before relying on a quirk; provider APIs change.

## Non-negotiable operational rules

- Read API keys at runtime from the approved environment variables or secret store inside the process. Never print values, headers, or full request URLs; never persist them in evidence/reports.
- Print only variable names, HTTP status, content/schema summaries (top-level keys, array lengths, pagination fields), and rate-limit headers.
- Sanitize exception strings: HTTP client errors often embed full query-string URLs (keys leak). Replace known secret values and `key=`/`token=` patterns before output.
- Strip response fields that echo credentials (for example Netlas profile responses include an `api_key` field).
- Probe with benign indicators (`8.8.8.8`, `example.com`) or a known public test hash. Default to GET or read-only query POSTs; never submit samples, initiate scans, download malicious files, or create/modify alarms/rules during validation.
- Treat 401/403 as authentication/permission failure; treat 402/422/429 with quota/entitlement text as a separate health state. Health-gate exhausted providers; do not retry around a quota error.
- Validate content/schema, not status alone. Capture pagination signals (`meta.cursor`, `links.next`, `limit/offset/total`, `has_next`) and per-response rate headers when present.

## Verified provider auth and endpoint patterns

| Provider | Auth / base | Useful verified endpoints and quirks |
|---|---|---|
| VirusTotal | `x-apikey`; `https://www.virustotal.com/api/v3` | `/ip_addresses/{ip}`, `/files/{sha256}`, `/domains/{domain}?relationships=...`, `/intelligence/search` (premium; `query`, `limit`, `cursor`, `descriptors_only`), `/collections`, `/intelligence/hunting_rulesets`, `/intelligence/retrohunt_jobs`. Collections use cursor pagination (`meta.cursor`, `links.next`). |
| Etugen | `Authorization: Bearer`; `https://app.etugen.io/api`; MCP `https://mcp.etugen.io/mcp` | REST verified: `/search?q=`, `/hosts/{ip}` (host context; bare `/hosts` is 404), `/threats`, `/threats/facets`, `/trashpile`, `/trashpile/host/{ip}`, `/whois/domain?domain=`, `/loot` (metadata only), read-only `POST /sql` (`{"query": "..."}`, single SELECT/WITH only), `/alarms` (GET list only; writes approval-gated), `/usage`. For API keys `/api/me/quota` returns 403 (API keys cannot access account/management endpoints); use `/usage`. Pagination `limit`/`offset`/`total` on threats; trashpile returns `cap`/`planLimited`/`total`. Never persist raw loot values or credentials; MCP-only file/session tools and `/api/internal`/`/api/admin` routes excluded. |
| Shodan | `key` query parameter; `https://api.shodan.io` | `/api-info`, `/shodan/host/{ip}`, `/shodan/host/search`, `/shodan/host/count`, `/shodan/host/search/facets`, `/dns/domain/{domain}`. Treat query-param keys as URL-secret; never log the URL. Keyless `internetdb.shodan.io/{ip}` returns ports/CPEs/tags/vulns. |
| Censys Platform v3 | `Authorization: Bearer` + `organization_id` query parameter (or `X-Organization-ID`; query param preferred); `https://api.platform.censys.io` | `GET /v3/global/asset/host/{host_id}`, `POST /v3/global/search/query` (JSON `{query, page_size}`), plus aggregate/collections/adversary-investigation endpoints. Use v3 PAT auth, not legacy API-ID/secret. |
| FOFA | `key` query param; `https://en.fofa.info/api/v1` | `/info/my`; `/search/all?qbase64=<base64 query>&fields=...&page=&size=`; `/search/next`; `/search/stats`; `/host/{host}`. Queries are base64-encoded; key is URL-secret. |
| ZoomEye | `API-KEY` header; `https://api.zoomeye.ai` | `POST /v2/userinfo`; `POST /v2/search` with JSON `qbase64`, `page`, `pagesize`, `sub_type`, `fields`, `facets`. Response `code: 60000` indicates success; `data` is a list of matches while `total`, `billing` and `pagination` are top-level keys. |
| Netlas | `Authorization: Bearer`; `https://app.netlas.io` | `/api/users/current/`, `/api/users/profile_data/`, `/api/host/{host}/`, `/api/responses/?q=...`, `/api/domains/?q=...`. Rate limits ~60 req/min search/count, 3/min cert. Strip `api_key` from profile response. |
| LeakIX | `api-key` header + `Accept: application/json`; `https://leakix.net` | `/domain/{domain}`, `/host/{ip}`, `/search?scope=service|leak&q=&page=`, `/api/subdomains/{domain}`. Throttle ~1 req/s and honor `x-limited-for` on 429; host responses can be large—byte-cap them. |
| URLScan | `API-Key` header; `https://urlscan.io` | `/user/quotas/`, `/api/v1/search/?q=...&size=...`; honor `X-Rate-Limit-*` headers. Scan submission is a write/active action and approval-gated; passive mode uses existing search/result data only. |
| Validin | `Authorization: Bearer`; `https://app.validin.com` | `/api/ping`, `/api/profile/usage`, `/api/axon/domain/dns/history/{domain}?limit=`, `/api/axon/ip/pivots/{ip}`. Quota can exhaust quickly; read `/api/profile/usage` first and stop on 429. Python SDK/CLI wrap the same REST; MCP `/mcp` is documented as Enterprise beta and may be unavailable—probe before adopting; REST-first avoids duplicate implementation. |
| Ransomware.live Pro | `X-API-KEY` header; `https://api-pro.ransomware.live` | `/validate`, `/stats`, `/groups`, `/victims/recent`, `/victims/search`; rate limit headers ~60/min. Free v2 endpoints at `api.ransomware.live/v2` may return 404—verify before relying. Victim data can contain PII; minimize/redact in reports. |
| OTX | `X-OTX-API-KEY` header; `https://otx.alienvault.com` | `/api/v1/indicators/IPv4/{ip}/general`; public indicator endpoint can work keyless. |
| AbuseIPDB | `Key` header; `https://api.abuseipdb.com/api/v2` | `/check?ipAddress=...&maxAgeInDays=30`; capture `X-RateLimit-*` headers. Do not submit reports in passive mode. |
| abuse.ch | `Auth-Key` header; local variable may be named `ABUSECH_API_KEY` | MalwareBazaar `POST https://mb-api.abuse.ch/api/v1/` form `query=get_recent`/`get_info`; ThreatFox `POST https://threatfox-api.abuse.ch/api/v1/` JSON `{"query":"get_iocs","days":1}`; URLhaus `POST https://urlhaus-api.abuse.ch/v1/url/` lookup. `query_status` distinguishes auth/query results (`ok`, `hash_not_found`, `no_results`). |
| Kaspersky TIP | `Authorization: Bearer`; `https://tip.kaspersky.com/api` | `/zonelookup/ip/{ip}` (fast general info), `/ip/{ip}?sections=IpGeneralInfo` (select `sections` from fast groups; unsectioned full lookup can exceed 45s; allow up to 180s), plus `/hash/{hash}`, `/domain/{domain}`, `/url/{url}`, and `POST /search` (JSON query/skip/count/optional sources). OpenTIP `/api/v1/...` is a different token class—do not assume the same key works. |

## Keyless baseline (revalidate with safe GETs)

- Shodan `internetdb.shodan.io/{ip}`, and (when available) host/DNS lookups.
- OTX public indicator general endpoint.
- URLScan public search (lower quota than authenticated).
- RDAP (e.g., `rdap.arin.net/registry/ip/{ip}`), Google DoH `dns.google/resolve`.
- CertSpotter, crt.sh JSON, CVE Services (`cveawg.mitre.org`), FIRST EPSS.

## Validation output contract

For each probe record: provider, endpoint label (never full URL when it contains a key), HTTP status, content-type, response-schema summary (keys/array lengths/pagination), selected rate-limit headers, and timestamp. Never record request headers or secret values. Convert exhausted-quota or missing-key states into health states rather than false 'provider broken' claims.

## Integration constraints

Providers are complementary sources (fan out per IOC type and merge with provenance), not sequential fallbacks. Make recursion depth, node limits, concurrency, and temp-cache TTL configurable. Use case-scoped ephemeral files only; no local TI warehouse, vector DB, or graph DB. Preserve MARE AI-Workspace and DFIR evidence→finding→path contracts.

## Phase 2A shared execution layer — verified patterns

- **Modular deterministic CLI:** `scripts/ti.py` + `scripts/ti_lib/` (`config`, `registry`, `http`, `cache`, `health`, `schemas`, `adapters`). `BaseAdapter` exposes `capabilities()`, `credentials_available()`, `build_request(operation, entity, options)`, `parse_response(result, query)`; `AdapterRegistry` registers Phase 3 adapters. Phase 2A ships only `GenericProbeAdapter` (structural health probe) — do not implement full provider adapters early.
- **Auth mapping:** header (`x-apikey`, `API-KEY`, `api-key`, `Auth-Key`, `X-API-Key`, `X-API-KEY`, `Key`, `X-OTX-API-KEY`), bearer, query param, keyless. Censys is bearer `CENSYS_API_TOKEN` + `organization_id` from `CENSYS_ORG_ID`; abuse.ch family shares `ABUSECH_API_KEY`; optional keys (`OTX`, `Pulsedive`, `RansomLook` export) must not block keyless probes. Missing mandatory credentials classify `unconfigured` with variable names only.
- **Secret hygiene in execution:** return only `scheme://host/path` (drop query strings); redact loaded secret values plus Bearer/key query/header patterns from all errors; summarize provider payloads structurally (keys, types, lengths, nested keys) and never include scalar values — protects Netlas profile `api_key`, Driftnet `token`, and provider PII. Scan CLI output and cache for secret values after live validation.
- **Bounded HTTP/pagination:** stream in chunks to `max_bytes`; mark `truncated` and skip JSON parsing when truncated. Retry 408/425/429/5xx/timeouts with exponential backoff; honor `Retry-After`/`x-limited-for` only up to a configured wait cap; fail fast on 401/403. `execute_many` preserves order and per-provider partial failures. `paginate` stops on duplicate cursor, max pages/items, or partial failure while preserving earlier pages. Per-provider minimum-interval rate limiter supports LeakIX ~1 req/s.
- **Dynamic health and cache:** map 200 → `verified`, 401/auth failure → `unsupported`, 429/quota/422 credit/403 permission → `quota-blocked`; do not retry around quota errors. Lock health writes for concurrent probes. Store health state under `<cache>/health/health.json`, separate from TTL result cache, so `cache clean` does not wipe it. Missing mandatory credentials always beat cached verified state. `unsupported` is a health bucket, not a failure category: derive `invalid_authentication` vs `unsupported_capability` from the stored HTTP status/reason text instead of mapping every cached `unsupported` entry to invalid authentication. Cached failures obey TTL and can block a provider after the adapter is fixed; before re-validating use `--refresh-health`, a fresh cache directory, or clear that health entry.
- **Live validation discipline:** probe a representative subset across categories; report status/HTTP/bytes/truncated/latency/attempts/structural schema only; never print bodies or headers. Test truncation end-to-end by setting a small byte cap on a large response (e.g., RSS). Measure wall time and max RSS, and hash existing skill trees before/after to prove MARE/DFIR untouched.

### Additional verified providers (Phase 2A)

| Provider | Auth / base | Verified probe and quirks |
|---|---|---|
| Pulsedive | `key` query param optional; `https://pulsedive.com/api` | `/indicator.php?indicator=8.8.8.8` keyless verified; key raises limits. |
| Driftnet | `Authorization: Bearer`; `https://api.driftnet.io/v1` | `/admin/user` verified (quota fields; response contains a `token` field—summary must not expose values). |
| DNSDumpster | `X-API-Key`; `https://api.dnsdumpster.com` | `/domain/{domain}` verified with `google.com`; `example.com` can be rejected HTTP 400 by API domain validation. |
| Silent Push | `x-api-key`; `https://api.silentpush.com/api/v1/merge-api` | Domain-info probe returned HTTP 403 `permission_denied` — treat as plan/endpoint entitlement (`quota-blocked`), not invalid auth. |
| Triage | `Authorization: Bearer`; `https://tria.ge/api/v0` | `/samples?limit=1` verified; retrieval of existing reports only, no submission/sandbox execution. |
| Hybrid Analysis | `api-key`; `https://hybrid-analysis.com/api/v2` | `/key/submission-quota` verified; existing reports only, no submissions. |
| MalShare | `api_key` query param; `https://malshare.com/api.php` | `action=getlimit` verified; key is URL-secret. |
| YARAify | `Auth-Key` (shared `ABUSECH_API_KEY`); `https://yaraify-api.abuse.ch/api/v1/` | POST JSON `{"query":"recent_yararules"}` verified; shares abuse.ch key with MalwareBazaar/ThreatFox/URLhaus. |
| CIRCL Hashlookup | keyless; `https://hashlookup.circl.lu` | `/info` verified; md5/sha1/sha256 lookups. |
| RansomLook | keyless; `https://www.ransomlook.io/api` | `/posts?days=1` verified; export endpoint key optional. |
| ORKL | keyless; `https://orkl.eu/api/v1` | `/library/info` verified; Swagger at `/api/v1/doc/doc.json`. |
| Malware.news | keyless RSS; `https://malware.news` | `/latest.rss` verified (~224 KB XML); apply byte cap. |
| Internet Archive | keyless; `https://archive.org` | `/advancedsearch.php?q=...&rows=1&output=json` verified. |
| GitHub | `Authorization: Bearer`; `https://api.github.com` | `/rate_limit` returned 401 Bad credentials for the provisioned `GITHUB_TOKEN`; report variable name only, no silent unauthenticated fallback. |
| TwitterAPI.io | `x-api-key`; `https://api.twitterapi.io` | Returned HTTP 410 `service_discontinued`; classify unsupported and build no adapter. |
| Kaspersky FF / ThreatBook / CyberBriefing | see provider references | Documented but unconfigured (`KASPERSKYFF_API_KEY`, `THREATBOOK_API_KEY`, `CYBERBRIEFING_API_KEY`); re-check docs/entitlement before adapter work. |

### Validation gotchas

- `ThreatFox` `get_iocs days=1` returns ~1.2 MB; `LeakIX` host responses can be ~1.5 MB; both need the byte cap. `Malware.news` returns XML, so structural JSON schema is null — validate status/content-type/bytes instead.
- `Kaspersky TIP` unsectioned lookups time out around 45 s; request only fast `sections` or allow 180 s. `Validin` quota is small; preflight `/api/profile/usage` and stop on 429.
- `Ransomware.live` Free v2 endpoints may be 404; Pro uses `api-pro.ransomware.live`. Do not treat a Free 404 as an auth failure when Pro is configured.
- A shared local HTTP fixture server makes auth/retry/pagination/truncation/partial-failure tests deterministic; keep live probes behind `TI_LIVE_TESTS=1` and never include credential values in assertions or output.
- **Preserve trailing slashes on POST endpoints.** Stripping the slash from abuse.ch base URLs (MalwareBazaar/ThreatFox/YARAify) triggers a redirect that converts POST to GET and returns HTTP 405 `http_post_expected`. Fix the URL, not the auth or HTTP method; classify that 405 as a capability/request-shape issue, not invalid credentials.
- **OTX indicator paths are case-sensitive.** Use `/api/v1/indicators/IPv4/{ip}/general` and `/IPv6/{ip}/general`; deriving the segment with `str.capitalize()` produces `Ipv4` and HTTP 404. Build path segments explicitly.
- **Not-found is a successful empty lookup.** MalwareBazaar `hash_not_found`, ThreatFox/URLhaus `no_results`, MalShare HTTP 200 `[]`, and empty Triage search normalize to zero observations, not provider errors.