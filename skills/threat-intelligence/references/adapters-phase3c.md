# Phase 3C Adapters — CTI, OSINT, Feeds & Knowledge

Status at Phase 3C close: **57 providers registered, 57 adapters implemented, 0 deferred adapters, 246 read-only operations**. Totals: 49 verified, 4 unconfigured, 3 quota-blocked, 1 unsupported. All requests remain passive, authorized, read-only; credentials are loaded in-process and never emitted.

Phase 3C reuses the existing `HttpExecutor`, registry, health/quota handling, planner, acquisition engine, redaction, and temporary cache. It adds generic parameterized processors rather than per-website adapters, plus specific adapters where the service needs one.

## New and expanded adapters

### `orkl` — ORKL CTI library (14 read-only operations, keyless)

Base: `https://orkl.eu/api/v1`. Operations:

| Operation | Request | Notes |
|---|---|---|
| `library_search` | `GET /library/search?query=&limit=&origin=` | full-text CTI library search; bounded entry excerpts + deterministic extraction |
| `library_entries` | `GET /library/entries?limit=&offset=&origin=&order_by=&order=` | recent entries, bounded |
| `library_entry` | `GET /library/entry/{uuid}` | one entry; plain-text excerpt bounded (never bulk stored) |
| `library_entry_by_sha1` | `GET /library/entry/sha1/{sha1}` | 40-char SHA1 |
| `library_entry_iocs` | `GET /library/entry/{uuid}/iocs` | report IOCs with warninglists/labels; report→IOC relationships |
| `library_entry_related` | `GET /library/entry/{uuid}/related` | duplicate/copy/related/infrastructure metadata |
| `ioc_lookup` | `GET /ioc?value=&type=&limit=&offset=` | **IOC-to-CTI-report matching**; returns report list + excerpt fields + indicator→report relationships. ORKL HTTP 404 (`no report in the library mentions this indicator`) is treated as a valid negative match (`matched: false`), not a provider failure. |
| `news_entries` | `GET /news/entries?limit=&offset=&order_by=&feed_name=` | ORKL news aggregation; classified `syndicated_reporting`; summaries bounded/extracted |
| `ta_entries` | `GET /ta/entries?limit=&offset=` | threat actor profiles/aliases/tools/report counts |
| `ta_entry` | `GET /ta/entry/{uuid}` | actor detail |
| `source_entries` / `source_entry` | `GET /source/entries` / `/source/entry/{uuid}` | source metadata |
| `library_info` / `library_version` | `GET /library/info` / `/library/version` | library metadata |

Notes: ORKL `ioc_lookup` requires `value` (Swagger-verified); `q`/`query` are rejected by ORKL. Plain text is untrusted data; excerpts are capped and recursively redacted. `library_search` accepts raw ORKL query syntax plus limits <=100. Pagination by `offset/limit` where the API exposes lists; `ioc_lookup` reports are bounded to 100.

### `malware_news` — Malware.news RSS (4 keyless operations)

Operations: `latest` (`/latest.rss`), `news` (`/c/news.rss`), `malware_analysis` (`/c/malwareanalysis.rss`), `forensics` (`/c/forensics.rss`).
All feed items are classified `syndicated_reporting`; filters: keyword (all terms substring), language, temporal bounds, optional match IOC; extraction adds IOCs/actors/campaigns/malware/tools/TTPs/victimology/dates with excerpts/URLs. Linked articles are **not** automatically fetched; use the generic article adapter explicitly for trusted sources.

### `github` — GitHub public research (7 keyless read-only operations)

Operations: `repository_search` (`/search/repositories`), `issue_search` (`/search/issues`), `commit_search` (`/search/commits`), `repo_metadata` (`/repos/{owner}/{repo}`), `releases`, `contents` (metadata only for files/dirs), `rate_limit`.
- Auth is deliberately `none`: the configured `GITHUB_TOKEN` is invalid (401) and is **never sent**.
- `code_search` is an explicit operation that raises a clear unavailability error requiring a valid token; never issues an unauthenticated code-search request.
- Pagination follows `Link: <...>; rel="next"` (`page`). Keyless limits: search ~10/min, core 60/hr shared; rate-limit metadata operation reports remaining quota.
- Contents operation returns path/type/size/sha/html/download URL metadata only; no raw arbitrary repo file downloads.

### `internet_archive` — historical web/archive research (4 keyless operations)

| Operation | Request | Notes |
|---|---|---|
| `search` | `GET /advancedsearch.php?q=&rows=&page=&output=json&fl[]=` | metadata items; extract bounded description text; pagination capped by profile |
| `metadata` | `GET /metadata/{identifier}` | item metadata; no files downloaded |
| `wayback_availability` | `GET /wayback/available?url=&timestamp=` | snapshot availability metadata only |
| `cdx_search` | `GET https://web.archive.org/cdx/search/cdx?url=&output=json&limit=` | capture metadata records (timestamp/original/mimetype/status/digest/length); no archived page content fetched |

URL safety guard applies to wayback/CDX targets; no local archive, no bulk mirror. IA search is Lucene-based and can be noisy for unquoted free text; callers can pass exact phrase/boolean syntax via options.

### `feed` — generic RSS/Atom/JSON Feed processor (1 operation, keyless, parameterized)

`fetch_feed`: requires explicit `feed_url`/`url` (public http/https, no private/loopback/link-local/onion/IP-literal/credentials/odd ports) or a known preset, and `trusted_source=true` (or preset). Presets: `feodo_tracker`, `feodo_tracker_csv`, `cisab`/`cisa_advisories` (`https://www.cisa.gov/cybersecurity-advisories/all.xml`).
- Parses RSS 2.0, Atom and JSON Feed (dependency-free). Public URL + **redirect-hop** validation is enforced both at build time (`safe_public_url`) and in `HttpExecutor` (`safe_redirects=true`): redirect targets to private/internal/localhost/onion/credential/non-standard-port URLs are blocked before fetching.
- Filters before returning: keyword/query, `match_ioc` (defanged/refanged aware, returns matching excerpts), language (e.g., `ms`, `ar`, `zh`), temporal `start`/`end`, item `limit` (bounded).
- Default maximum read is 4 MB (max 6 MB); the 3.08 MB CISA advisory feed was live-read completely and filtered without truncation. A larger/truncated feed emits an explicit `truncated_response` gap instead of partial XML.
- Emits `cti_article` + bounded `article_extraction` observations/relationships with source URL, published date, excerpts, classification, `untrusted_content: true`. No local feed mirror.

### `article` — generic trusted CTI article extractor (1 operation, keyless, parameterized)

`extract_article`: requires explicit `article_url` and `trusted_source=true` (news/vendor/cert/research/authorized).
Refuses: private/loopback/onion/localhost/metadata hosts, internal suffixes, URLs with credentials, non-80/443 ports, **IP-literal URLs** (treated as suspected IOC infrastructure), and any request flagged as IOC-browsing (`purpose=ioc_browsing`, `entity_role=ioc`, `browse_ioc_url=true`). Redirect hops are validated by `HttpExecutor` (`safe_redirects=true`) before following; unsafe redirects return an explicit permission-denied/unsafe-redirect error. It is never auto-selected for planned query workflows (explicit URL required).
Parses title/description/published/updated/author(s)/JSON-LD basics/body text/links without executing scripts; body capped 20k chars; emits article + extraction observations and relationships with `source_url`, `published`, excerpts, classification, `untrusted_content: true`. Embedded prompt instructions are preserved as untrusted data and flagged by extraction (`contains_embedded_instructions`), never executed.

### `ioc_feed` — on-demand external IOC feed processor (1 operation, keyless, parameterized)

`fetch_ioc_feed`: explicit public `feed_url`/`url` + `trusted_source=true`, or presets `feodo_tracker` (JSON) / `feodo_tracker_csv` (CSV).
Supports TXT (one indicator/line), CSV (header-based), JSON list (dict items with `indicator`/`value`/`ip_address`, optional type/source/status metadata) and JSON `{"indicators":[...]}`. Normalizes/dedupes indicators, skips invalid entries, bounds output (default cap 300, `output_capped` when capped), and reads at most 3 MB (max 5 MB). Public URL + redirect-hop safety guard applies (`safe_redirects=true`). No local mirror or storage.

### `knowledge` — on-demand multi-source knowledge/hunting lookup (1 operation, keyless, parameterized)

`lookup` with `options.source` + query/id/path:

| Source | Request used | Limits / caveats |
|---|---|---|
| `mitre_attack` | official ATT&CK page for ID: `T####[.###]`, `TA####`, `G####`, `S####`, `C####`, `DS####` | Full STIX JSON is >12 MB uncompressed and **not fetched**; keyword-only ATT&CK lookup is rejected with an explicit error. Page HTML parsed for title/description/tactics/platforms. |
| `malpedia` | family JSON for `win.<family>` or family catalog list | list filtered keyword; bounded fields |
| `lolbas` | `lolbas-project.github.io/api/lolbas.json` | ~457 KB; filter name/description/author/category/commands |
| `gtfobins` | raw markdown/YAML for a binary name; or GitHub tree filter (`tree:true`) | functions parsed from YAML frontmatter; no repo mirror |
| `loldrivers` | compact official CSV (~1.06 MB) | JSON API is 36 MB and **not fetched**; filters product/description/filename/tag/hash fields |
| `hijacklibs` | `hijacklibs.net/api/hijacklibs.json` (~1 MB decompressed) | filter name/vendor/CVE/location/description |
| `sigmahq` | GitHub tree filtered by query, or raw file by `options.path` | excludes tests/deprecated; tree is metadata only (path/sha/raw URL); raw parse extracts title/id/description/tags |
| `yara_rules` | GitHub tree filtered by query, or raw file by path | metadata-only tree results |
| `elastic_detection_rules` | GitHub tree filtered by query, or raw TOML/YAML by path | rules/ prefix; parse tolerant |
| `splunk_security_content` | GitHub tree filtered by query, or raw YAML by path | detections/ prefix; parse tolerant |

Large source responses use bounded larger reads (<=12 MB hard cap; actual live sizes: ATT&CK site ~137 KB, LOLBAS ~457 KB, HijackLibs ~1 MB, LOLDrivers CSV ~1.06 MB, GitHub trees ~0.6–1.5 MB). Filtered results are capped (25 tree rows, 30 JSON lookups, 100 observations) and never mirrored. Every observation preserves source URL/raw URL/IDs/versions/timestamps where present.

### `offensive_ai_intel` — expanded for machine-readable feeds (5 operations)

Preferred machine-readable operations:
- `articles_rss`: `https://fareedfauzi.github.io/offensive-ai-intel/articles/rss.xml` (filtered/extracted)
- `knowledge_rss`: `.../knowledge-base/rss.xml`
- `ioc_feed`: `.../downloads/iocs.json` (349 IOC rows live; defanged indicators normalized; filters type/actor/campaign/tool/keyword/date; emits article→IOC relationship using `reference`/`article`; `machine_readable_preferred: true`)
- `infrastructure_summary`: `.../downloads/infrastructure-summary.json` (25 external-scan sources; exposed offensive AI software metadata with notice; no active scanning)

Legacy `overview` (dashboard-embedded `rows` JSON) is retained but `auto: false`/`default_query: false`; planner auto-selection uses the machine-readable feeds first.

### `virustotal` — `feed_batch` delta operation added (33 operations total)

`feed_batch`: authorized VT Enterprise minute feed delta, `GET /feeds/{feed_type}/{YYYYMMDDhhmm}`.
- `feed_type`: `urls`, `files`, `domains`, `ip_addresses`. Default time = now-65 min (documented 60-min lag), or explicit `time`.
- Bounded request read (default 1.5 MB compressed, max 3 MB) and bounded incremental bzip2 decompression (default 4 MB, max 8 MB). NDJSON lines are filtered (keyword/constraints) then capped (`limit` default 50, max 200).
- Emits `vt_feed_url`/`vt_feed_file`/`vt_feed_indicator` observations (`ioc_feed_indicator` type) and meta `delta: true`, `no_storage: true`, `stream_truncated`, `output_capped`. Truncated streams return `partial` with preserved observations and explicit flags; no local feed storage.
- Live entitlement on 2026-12-20: `urls` and `files` return authorized batches (302→storage), `ip_addresses`/`domains` returned 403 Forbidden (`permission_restriction` gap). Hourly `.tar.bz2` batches are intentionally not fetched (size/tar handling out of scope).

### Placeholders

- `cyberbriefing`: `articles_search` raises explicit missing-credential/unavailable error (`CYBERBRIEFING_API_KEY` not configured; official docs/site returned HTTP 522 during validation). No guessed endpoints.
- `twitterapi_io`: `tweet_search` raises explicit discontinued error (HTTP 410 service_discontinued 2026-12-19); no request performed.

## CLI

```bash
# Deterministic extraction from untrusted text (no network)
python3 scripts/ti.py extract --text-file article.txt --json --output extracted.json
python3 scripts/ti.py extract --text "..." --match-ioc evil.example.com --json

# Provider inventory and validation
python3 scripts/ti.py providers --json
python3 scripts/ti.py ops --provider orkl --json
python3 scripts/ti.py validate --provider knowledge --json

# Acquire curated structured plan / natural-language plan
python3 scripts/ti.py acquire --plan-file phase3c_malaysia_plan.json --json --output result.json
python3 scripts/ti.py plan --request "Research the Malaysia threat landscape for healthcare and finance over the last 90 days using CTI reports and RSS feeds" --json
```

## Validation classification (Phase 3C)

- **Live-validated**: ORKL (all key operations), Malware.news latest/forensics, GitHub keyless endpoints, Internet Archive search/Wayback/CDX, generic feed (Malware.news + 3.08 MB CISA RSS complete read, filtered), generic article (CISA page live extraction), IOC feed (Feodo JSON preset), knowledge all 10 sources, Offensive AI machine feeds + overview, VT feed_batch urls/files + entitlement denial for ip_addresses/domains.
- **Fixture-validated**: all 55 Phase 3C fixture payloads; ORKL entry/news/ta/source/related/no-match; generic feed RSS/Atom/JSON + multilingual; article EN/MS; IOC feed CSV/TXT/JSON; knowledge all sources incl. raw rule parsing; Offensive AI filters; VT feed_batch compressed/truncated/403.
- **Unavailable/blocked**: CyberBriefing (missing credential/docs 522), TwitterAPI.io (discontinued), VT `ip_addresses`/`domains` feeds (403), full ATT&CK STIX (>12 MB), LOLDrivers JSON API (36 MB), hourly VT tar.bz2 (not fetched), PhishTank keyless feed (429, existing Phase 3B gap), Censys (0 credits), Silent Push (403).
- **Deferred (future phases)**: recursive investigation engine, advanced tradecraft/attribution reasoning (not adapter work). No adapters deferred.
