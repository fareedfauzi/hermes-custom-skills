# Hermes TI Federated Execution Layer (Phase 2A)

The Phase 2A layer extends this skill (it does not create a separate TI skill). It is a deterministic, passive, read-only execution substrate for Phase 3A–3C provider adapters. Full per-provider query/response adapters are intentionally **not** implemented yet.

## Files

```
threat-intelligence/
  SKILL.md                          # routing + methodology + this layer
  references/
    execution-layer.md              # this document
    provider-registry.md            # capability + credential status matrix
    schemas.md                      # normalized schemas and provenance
    x-public-intelligence.md        # existing Xquik guidance (unchanged)
  scripts/
    ti.py                           # deterministic CLI
    ti_lib/
      config.py                     # env loader, settings, secret redactor
      registry.py                   # 57-provider capability registry (Phase 3C)
      http.py                       # bounded HTTP, retries, backoff, concurrency, pagination
      cache.py                      # TTL temporary cache and cleanup
      health.py                     # dynamic health/quota state with TTL
      schemas.py                    # IOC normalization, schemas, dedup, provenance
      adapters.py                   # BaseAdapter contract + generic probe adapter
    tests/
      test_phase2a.py               # offline fixture tests (14)
      fixtures/                     # pagination, provider results, errors
```

## CLI

Run with the host Python that has `requests` (`/usr/bin/python3` or the Hermes venv):

```bash
cd /root/.agents/skills/threat-intelligence/scripts

python3 ti.py providers                       # status matrix
python3 ti.py providers --category Malware --status verified
python3 ti.py providers --verbose --json      # full registry metadata
python3 ti.py validate                        # offline credential/status check (no API calls)
python3 ti.py validate --live virustotal etugen shodan   # minimal read-only probes
python3 ti.py validate --live --json          # all non-blocked verified providers
python3 ti.py normalize --input case/results.json --summary
python3 ti.py plan --request "Investigate 8.8.8.8" --profile standard --json
python3 ti.py profiles
python3 ti.py ops --provider virustotal
python3 ti.py acquire --request "Investigate 8.8.8.8" --profile quick --json
python3 ti.py acquire --plan-file plan.json --no-cache --json --output result.json
python3 ti.py investigate --request "Investigate 8.8.8.8" --profile quick --workspace case.json
python3 ti.py workspace --file case.json --inspect summary --json   # Phase 4 workspace navigation
python3 ti.py schema observation
python3 ti.py cache stats
python3 ti.py cache clean
python3 ti.py config
```

Global option: `--env-path <path>` overrides `~/.hermes/.env`.

`validate --live` uses only the registry probe for each provider, runs through `HttpExecutor` (auth, rate limiting, concurrency, retries, byte caps), records dynamic health in the TTL cache, and prints only status/HTTP/bytes/latency/structural schema summary. It never prints response bodies or credentials.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `HERMES_TI_CONCURRENCY` | `4` | Max concurrent provider probes/requests |
| `HERMES_TI_TIMEOUT` | `30` | Per-request timeout (seconds) |
| `HERMES_TI_MAX_RETRIES` | `2` | Retry rounds for 408/425/429/5xx and transient network errors |
| `HERMES_TI_BACKOFF_BASE` | `0.5` | Exponential backoff base (seconds) |
| `HERMES_TI_MAX_RETRY_WAIT` | `5` | Cap for Retry-After/backoff wait; larger waits return rate-limited result |
| `HERMES_TI_MAX_BYTES` | `1500000` | Per-response byte budget; Phase 3C adapters may request a bounded larger budget (hard cap 12,000,000) for known large feeds/knowledge sources |
| `HERMES_TI_PAGE_LIMIT` | `50` | Default page size for pagination helper |
| `HERMES_TI_MAX_PAGES` | `5` | Pagination budget |
| `HERMES_TI_RECURSION_DEPTH` | `2` | Investigation recursion budget (Phase 3) |
| `HERMES_TI_MAX_NODES` | `50` | Investigation node budget (Phase 3) |
| `HERMES_TI_CACHE_TTL` | `3600` | TTL for temporary result/health cache |
| `HERMES_TI_CACHE_DIR` | `<tmp>/hermes-ti-cache` | Temporary cache root (TTL cleanup; no persistent store) |
| `HERMES_TI_ENV_PATH` | `~/.hermes/.env` | Credential source (loaded in-process only) |

## Execution behavior

- **Authentication:** `apply_auth()` maps registry auth spec to headers/params: header (`x-apikey`, `API-KEY`, `api-key`, `Auth-Key`, `X-API-Key`, `X-API-KEY`, `Key`, `X-OTX-API-KEY`), bearer, query param, or keyless. Censys uses bearer `CENSYS_API_TOKEN` + `organization_id` from `CENSYS_ORG_ID`. abuse.ch family shares `ABUSECH_API_KEY`. No auth value is written to logs/reports/result metadata.
- **Redaction:** env values of secret-like names plus common Bearer/key query/header patterns are replaced before errors or summaries are returned. Result `url` is stripped to `scheme://host/path` (query params never returned). Structural summaries report keys/types/lengths only — never scalar values.
- **Bounded processing:** HTTP responses stream in 32 KiB chunks; reading stops at `max_bytes` and marks `truncated`; truncated bodies are not JSON-parsed. Pagination is bounded by `max_pages`/`page_limit`/`max_items`; duplicate cursors and partial failures are explicit errors, with already-fetched items preserved. Phase 3C adapters may request larger bounded reads for known large machine-readable sources (acquisition honors adapter `max_bytes` up to a 12,000,000-byte hard cap); results are filtered/capped before returning to the LLM.
- **Generic external fetch URL safety (Phase 3C):** `feed`/`article`/`ioc_feed` validate the requested URL (public http/https only; blocks localhost/private/link-local/internal suffixes/onion/credentials/non-80/443 ports) and pass `safe_redirects=true` to `HttpExecutor`, which follows redirects manually and re-validates every hop with the same public-URL guard (including DNS private-address checks). Unsafe redirect destinations are never fetched and return a permission-denied/unsafe-redirect error. Article extraction additionally rejects IP-literal URLs and IOC-browsing intent.
- **Retries/backoff:** retries on 408/425/429/5xx and timeout/connection errors with exponential backoff; honors `Retry-After` / `x-limited-for` only when <= `max_retry_wait`, otherwise returns `rate_limited` result with metadata. 401/403 fail fast.
- **Dynamic health:** `HealthTracker` maps success → `verified`, 401 → `unsupported`, 429/quota/403 permission → `quota-blocked`, with TTL entries stored at `<cache>/health/health.json` (not a database). Entity/bad-request negative results (HTTP 400/404/405/409), server errors (5xx) and transient network failures are **not** persisted as provider capability/permission health; they remain per-run acquisition results/gaps (Phase 8B correction). `providers` merges baseline registry status with dynamic health; missing mandatory credentials always classify `unconfigured`.
- **Partial failures:** `execute_many` preserves input order and returns per-provider success/error results without failing the batch; `paginate` preserves earlier pages on a later page failure.
- **Rate limits:** `RateLimiter` supports per-provider minimum intervals; registry records known limits; 429/quota responses feed health state and cooldowns. Phase 3 adapters should pass provider-specific `min_interval` for LeakIX (~1s) and similar.
- **Caching:** `TempCache` is file-based JSON under `HERMES_TI_CACHE_DIR`, TTL-expired on read and via `ti.py cache clean`; no persistent bulk dataset, database, vector/graph store, or background service.

## Adapter interface (Phase 3 contract)

`ti_lib.adapters.BaseAdapter` requires:

- `capabilities()` — from registry
- `credentials_available()` — presence check only
- `build_request(operation, entity, options)` — returns `HttpExecutor.request` kwargs with auth applied
- `parse_response(result, query)` — returns normalized ProviderResult (Phase 3)

Phase 2A ships `GenericProbeAdapter` for credential/health probes and an `AdapterRegistry` where Phase 3 provider adapters register by provider id. Full provider adapters remain deferred.

## Status classification

`verified`, `documented`, `unconfigured`, `quota-blocked`, `unsupported` — see `references/provider-registry.md` for all 57 providers, credential variable names, capabilities, pagination/rate-limit notes, and validation evidence. Credential values never appear in this skill.

## Security invariants

- Passive, read-only by default; no sample submission, sandbox execution, scan submission, upload, or write actions.
- Triage and Hybrid Analysis are restricted to retrieving existing analysis reports; no automatic submission/execution.
- Prohibited: MANTIS dependency/integration, using leaked Etugen internal keys/routes, persistent bulk datasets, unapproved private reads/writes/monitoring.
- Existing MARE/DFIR/reporting/detection skills are not modified; evidence refs align without schema changes.
