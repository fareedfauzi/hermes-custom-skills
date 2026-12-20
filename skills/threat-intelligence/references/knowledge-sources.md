# Evaluated Knowledge, Hunting, Feed & IOC Sources (Phase 3C)

Validated 2026-12-20 UTC. Retrieval is on demand only; **no local mirrors or bulk knowledge databases**. All sources are public/keyless unless noted; secrets are never stored in this doc.

## Knowledge & hunting sources

| Source | Method selected | Access / request | Live measurement (2026-12-20) | Status | Notes / limitations |
|---|---|---|---|---|---|
| MITRE ATT&CK | Official ATT&CK pages by ATT&CK ID | `https://attack.mitre.org/techniques/T1059/` (also tactics/groups/software/campaigns/datasources) | T1059 page ~137 KB; title/tactics/platforms parsed | Live-validated (ID lookups) | Full STIX JSON >12 MB uncompressed; TAXII object pages large; not fetched. Keyword-only ATT&CK lookup explicitly rejected. Use ID (T####, TA####, G####, S####, C####, DS####). |
| Malpedia | Family JSON or family catalog list | `/api/get/family/{family}` / `/api/list/families` | `win.emotet` detail + catalog live | Live-validated | Free API; bounded fields; no bulk mirror. |
| SigmaHQ | GitHub repo tree filter or raw rule file | `api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1` / raw YAML | Tree ~6,729 rule files; filter excludes tests/deprecated | Live-validated | Tree is metadata-only (path/sha/raw URL); raw parse yields title/id/description/tags. |
| YARA repositories (Yara-Rules/rules) | GitHub repo tree filter or raw file | `api.github.com/repos/Yara-Rules/rules/git/trees/master` | 603 files live | Live-validated | Tree metadata; raw `.yar` bounded; no corpus mirror. |
| Elastic Detection Rules | GitHub tree filter or raw TOML/YAML | `api.github.com/repos/elastic/detection-rules/git/trees/main` | 3,825 files live | Live-validated | `rules/` prefix; parse tolerant of TOML/YAML; raw by path. |
| Splunk Security Content | GitHub tree filter or raw YAML | `api.github.com/repos/splunk/security_content/git/trees/develop` | 4,527 files live | Live-validated | `detections/` prefix; parse title/id/description/tags/search excerpt. |
| LOLBAS | Machine-readable JSON | `https://lolbas-project.github.io/api/lolbas.json` | ~457 KB; Certutil lookup live | Live-validated | Filter Name/Description/Author/Category/Commands; bounded. |
| GTFOBins | Raw YAML markdown per binary or tree | raw `_gtfobins/{name}` / GitHub tree `GTFOBins/GTFOBins.github.io` | 526 binary files live; `python` live with functions `download/file-read/file-write/library-load/reverse-shell/shell/upload` | Live-validated | Frontmatter parsed; tree mode returns binary names/paths; no repo clone. |
| LOLDrivers | Compact CSV from official repo | `raw.githubusercontent.com/magicsword-io/LOLDrivers/main/loldrivers.io/content/api/drivers.csv` | ~1.06 MB; `Capcom` live match | Live-validated | JSON API is **36 MB** and not fetched; CSV may have sparse fields depending on driver; use hashes/filenames where present. |
| HijackLibs | Machine-readable JSON | `https://hijacklibs.net/api/hijacklibs.json` | ~88 KB compressed / ~984 KB decompressed; `tpsvc` live | Live-validated | Filter Name/Vendor/CVE/ExpectedLocation/Description. |
| CISA KEV | JSON feed (Phase 3B adapter) | `known_exploited_vulnerabilities.json` | ~1.5 MB live | Existing live-validated | Bounded/filtered; not re-implemented in Phase 3C. |
| CISA Advisories | RSS via generic feed preset | `https://www.cisa.gov/cybersecurity-advisories/all.xml` | 3,082,773 bytes complete read; filtered query Malaysia returned 0 | Live-validated | Adapter max 4 MB; no partial XML on truncation. |
| OpenPhish / PhishTank / Feodo / CISA KEV / OSV etc | Existing Phase 3B adapters | — | Existing 3B validation | Existing | Reused, not duplicated; PhishTank 429 and OpenSSF via OSV documented in Phase 3B. |

## CTI, OSINT, feed & enterprise feed sources

| Source | Method | Live measurement / access | Status | Notes |
|---|---|---|---|---|
| ORKL | API v3 library/news/TA/source/IOC-to-report | Malaysia search 5 entries; `ioc_lookup 162.243.103.246` → 2 reports; `50.16.16.211` → 404 no-report | Live-validated | Keyless; `ioc_lookup` requires `value`; 404 treated as negative match; excerpts bounded; no bulk storage. |
| Malware.news | RSS feeds (4 categories) | latest/forensics live ~XML; latest query Malaysia 0 items | Live-validated | Syndicated reporting classification; linked articles not auto-fetched. |
| GitHub | Public REST read-only keyless | repo/issue/commit search, metadata/releases/contents/rate_limit live | Live-validated (keyless) | Invalid `GITHUB_TOKEN` not used; `code_search` unavailable without valid token. |
| Internet Archive | advancedsearch/metadata/Wayback/CDX | Search 5 rows; Wayback availability; CDX metadata live | Live-validated | No archived content fetch; free-text search may be noisy; pagination capped. |
| Offensive AI Intelligence | Machine-readable RSS + IOC JSON + infrastructure summary; legacy rows explicit | `articles/rss.xml`, `knowledge-base/rss.xml` (255 items), `downloads/iocs.json` (349 rows), `infrastructure-summary.json` live; overview Malaysia filter returned 2 Malaysia-inclusive rows | Live-validated | Optional external source, not dependency; machine-readable preferred over dashboard scraping; evidence labels preserved. |
| Virustotal Enterprise feeds | `GET /feeds/{type}/{YYYYMMDDhhmm}` minute bzip2 delta | `urls`/`files` batches 200; compressed ~6.7–9.6 MB full batch; adapter read 300 KB capped → 68–76 lines/3 obs partial; `ip_addresses`/`domains` 403 | Live-validated (urls/files); permission gap for ip/domains | Authorized feed entitlement only; bounded compressed/decompressed stream; no persistence; hourly tar.bz2 not fetched. |
| CyberBriefing | Placeholder | Official docs/site HTTP 522; no key | Unavailable/unconfigured | No guessed requests; explicit missing-credential error. |
| TwitterAPI.io | Placeholder | HTTP 410 discontinued 2026-12-19 | Unsupported | Explicit error; no requests. |

## Evaluation conclusions

1. **Machine-readable preferred**: Offensive AI RSS/IOC JSON/infrastructure JSON replace dashboard scraping for machine workflows; legacy embedded rows remain only as explicit fallback. Knowledge sources use JSON/CSV/raw rules or small official pages instead of multi-megabyte bundles.
2. **Large-source economy**: ATT&CK full STIX (>12 MB) and LOLDrivers JSON (36 MB) are rejected in favor of ID pages and compact CSV; GitHub trees provide metadata-only filtered discovery; raw files only on explicit path.
3. **No local knowledge base**: every lookup is on demand and filtered; no local mirrors, vector stores, article archives or historical IOC DBs.
4. **Reuse first**: existing Phase 3A/3B adapters (CISA KEV, NVD, OSV, GHSA, OpenSSF via OSV, MSRC, OpenPhish, PhishTank, VT, OTX, URLhaus, ThreatFox, etc.) were reused rather than reimplemented.
