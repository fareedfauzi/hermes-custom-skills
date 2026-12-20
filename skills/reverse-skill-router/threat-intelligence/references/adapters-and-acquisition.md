# Provider Adapters and Unified Acquisition (Phase 3A)

Use this reference when extending provider adapters, building structured acquisition plans, debugging acquisition gaps, or validating multi-provider read-only collection. Provider authentication/endpoint quirks and health-state rules live in `provider-api-integration.md`; planning and routing live in `investigation-orchestration.md`.

## Runtime layout and scope

- CLI: `/root/.agents/skills/threat-intelligence/scripts/ti.py` with `ops` and `acquire` alongside `providers`, `validate`, `plan`, `profiles`, `normalize`, `schema`, `cache`, `config`.
- Implementation: `scripts/ti_lib/acquisition.py`, `scripts/ti_lib/providers/{__init__,base,enterprise,malware,infrastructure,helpers}.py`; shared HTTP/auth/cache/health/schema code is reused from Phase 2A.
- Registry: 42 providers; 34 implemented adapters with 162 read-only operations. Phase 3B/3C adapters remain deferred and must be reported as `deferred_to_phase3c` gaps: `ransomware_live`, `ransomlook`, `orkl`, `cyberbriefing`, `malware_news`, `twitterapi_io`, `github`, `internet_archive`.
- No duplicate TI framework, MCP server, long-running service, new dependency, persistent bulk dataset, database, or vector/graph store.

## Adapter coverage

| Group | Adapters | Primary read-only operations |
|---|---|---|
| Enterprise | `virustotal` (32 ops), `etugen` (11), `kaspersky_tip` (6), `kaspersky_ff` (placeholder) | See below |
| IOC / reputation | `otx`, `abuseipdb`, `pulsedive`, `threatbook` | Indicator reports, passive DNS, pulses, blacklist/reports, explore/feeds |
| Malware | `malwarebazaar`, `threatfox`, `urlhaus`, `yaraify`, `triage`, `hybrid_analysis`, `malshare`, `circl_hashlookup` | Hash/URL/host/IOC lookups, recent/tag/signature queries, existing sandbox reports, quotas/limits |
| Infrastructure | `shodan`, `censys`, `fofa`, `zoomeye`, `netlas`, `leakix`, `validin`, `urlscan`, `silentpush`, `driftnet`, `dnsdumpster` | Host/search/facets, DNS history/records, certificates, WHOIS, reverse DNS, exposure metadata, URLScan search/results |
| Keyless helpers | `rdap`, `whois`, `dns`, `certspotter`, `crt_sh`, `cve_services`, `first_epss` | RDAP, RDAP-over-HTTP WHOIS, Google DoH, certificate transparency, CVE lookup, EPSS |

### Primary enterprise adapters

- **VirusTotal Enterprise:** `file_report`, `url_report`, `domain_report`, `ip_report`; relationships for domain resolutions/subdomains/historical SSL/historical WHOIS/URLs/communicating and downloaded files; IP resolutions/communicating and downloaded files/URLs/historical SSL/historical WHOIS; file contacted IPs/domains/URLs, behaviours, crowdsourced YARA, similar files, dropped/bundled files, execution parents/children; `intelligence_search` (full VT modifier syntax, cursor, descriptors-only, sort/order), `collections_search`, `collection_get`, `hunting_rulesets`, `retrohunt_jobs`. Preserve provider-native fields, timestamps, relationships and evidence refs. Never upload/download/scan/comment/vote/write or enable feeds/deltas.
- **Etugen Enterprise:** `search`, `host_context` (`/hosts/{ip}`), `threats`, `threat_facets`, `trashpile`, `trashpile_host`, `whois_domain`, `loot` (metadata only), `alarms` (read-only list), `sql` (single read-only `SELECT`/`WITH` only), `usage`. MCP-only file read/download/transcript/session tools and `/api/internal` or `/api/admin` routes are excluded; no alarm/workspace writes or file downloads.
- **Kaspersky TIP:** `zonelookup`, `ip_lookup`, `domain_lookup`, `url_lookup`, `hash_lookup` (selective `sections`, `count`, `format=json|stix`), `search` (POST with query, skip, count and optional sources). Prefer fast sections; avoid unsectioned lookups that can hit read timeouts.
- **Kaspersky FF:** `feed_catalog` / `feed_status` are credential/endpoint-gated placeholders. If the key or validated endpoint is absent, raise an explicit configuration error and emit `missing_credential`; never guess an endpoint.

## Structured plan input

`ti.py acquire --plan-file plan.json` accepts a planner plan (`hermes-ti.plan/1.0`) or an LLM-authored structured plan (`hermes-llm-plan/1.0` or plain object). There is no extra NLP engine; deterministic planner parsing remains available via `--request`.

```json
{
  "schema_version": "hermes-llm-plan/1.0",
  "entities": ["8.8.8.8"],
  "capabilities": ["ip_report", "infrastructure_search"],
  "providers": ["virustotal", "shodan"],
  "operations": [
    {"provider": "virustotal", "operation": "ip_report", "entity": "8.8.8.8"},
    {"provider": "shodan", "operation": "host", "entity": "8.8.8.8", "options": {"history": true}}
  ],
  "options": {"max_pages": 2}
}
```

- Entities may be strings or `{type, value}`; provider entries may be ids or `{id, operations, options}`; operations may specify `query` or `options` for query-only endpoints; `steps` may carry per-step entities/providers/operations.
- Explicit operations take precedence; otherwise auto-select by entity type + capability + priority using adapter metadata.
- If providers are omitted, route via `route_providers_for_capabilities()` using Phase 2B tags, profile and health. Providers listed explicitly but blocked, unconfigured or deferred are never called; record explicit gaps instead.
- `--providers` filters the selected provider ids without changing the plan file. `--refresh-health` selectively re-probes only selected providers with valid probes.

## Acquisition behavior

- **Task execution:** per-provider/per-operation tasks; concurrency, timeout, page, byte, entity and operation caps come from plan/profile/CLI budgets. Provider-level quota/auth/permission failures short-circuit that provider's remaining tasks and add a categorized gap.
- **Pagination:** adapters expose `next_page()` for cursor/page/offset/start/search_after/after pagination. At the page budget boundary return `status: partial` and add an `incomplete_pagination` gap; do not silently drop pages.
- **Truncation:** bounded response reading marks oversized responses truncated. If an adapter has a size/limit option, retry once with a narrower query; otherwise return `partial` plus `truncated_response` gap. Never parse truncated JSON.
- **Normalization and provenance:** each result carries observations, relationships, evidence refs (provider/query/timestamp/raw_ref/digest), provider-native fields, timestamps and conflicts. Merge via Phase 2A dedup while preserving unique findings and conflicting observations; never fabricate observations.
- **Caching and health:** temporary TTL cache keyed by provider/operation/entity/options (disable with `--no-cache`); cache hits marked. Health is separate under `<cache>/health/health.json`; use `--refresh-health` when stale state blocks a provider. No persistent bulk store.
- **Result schema:** `hermes-ti.acquisition/1.0` with `plan_id`, profile, timestamps, `execution_mode: read_only_acquisition`, `budgets`, task counts, `cache_hits`, `elapsed_ms`, `provider_results`, `merged`, `provider_summary`, `gaps` and `stats`.

## CLI recipes

```bash
cd /root/.agents/skills/threat-intelligence/scripts
python3 ti.py ops [--provider virustotal] [--json]
python3 ti.py acquire --request "Investigate 8.8.8.8" --profile quick --json
python3 ti.py acquire --plan-file plan.json --max-pages 3 --no-cache --json --output result.json
python3 ti.py acquire --plan-file plan.json --providers virustotal,etugen --refresh-health
```

## Safety and gap rules

- Passive read-only only: no sample submission, uploads, scan submission, sandbox execution, exploitation, downloads, writes, comments, votes, alarm edits or unauthorized endpoints.
- Triage and Hybrid Analysis retrieve existing reports only. Etugen SQL rejects multi-statement/non-SELECT queries; loot metadata never includes raw secret/value fields. LeakIX exposure metadata only; Driftnet `token` and similar echoed secrets stripped.
- DNS/WHOIS/RDAP/DNSDumpster responses may include PII; retain only fields required for the intelligence question, summarize large responses and respect byte caps.
- Classify provider failures precisely: invalid authentication vs permission restriction vs quota exhaustion vs unsupported capability vs missing credential vs deferred phase. Preserve blocked providers as gaps even when other providers cover the capability.
- Report capped/partial results as incomplete; do not present a subset as complete coverage.

## Validation recipe

1. Run prior-phase regression plus Phase 3A tests: `/usr/bin/python3 -m pytest tests/test_phase2a.py tests/test_phase2b.py tests/test_phase3a.py -q`.
2. Fixture-test every implemented adapter: build request, parse response, validate normalized schema/provenance, planted synthetic secrets stripped, and explicit failure for credential-gated placeholders. Use fixtures for providers that are unconfigured/quota-blocked/permission-restricted and never fabricate live results.
3. Run representative read-only live acquisition with a fresh cache: primary providers (VT/Etugen/Kaspersky TIP) and additional categories; verify auth, pagination/partial gaps, failure short-circuit, cache hits, health refresh and byte caps. Keep optional live smoke behind `TI_LIVE_TESTS=1`.
4. Scan skill files and live outputs for loaded credential values; verify other skill trees unchanged by hash; remove transient pytest/pycache artifacts before finishing.
5. Measure wall time and max RSS; report implementation counts, fixture/live validation classes, remaining gaps and unconfigured/quota/permission-restricted providers without exposing secrets.
