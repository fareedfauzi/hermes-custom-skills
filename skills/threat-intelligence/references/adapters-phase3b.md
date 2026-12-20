# Phase 3B Specialized Threat Intelligence Adapters

Phase 3B added 13 read-only adapters (53 registry providers at Phase 3B close), 12 specialized capabilities and 8 specialized intents. **Phase 3C closure update:** all previously deferred provider adapters are now implemented or explicit placeholders (ORKL, Malware.news, GitHub public endpoints, Internet Archive operational; CyberBriefing/TwitterAPI.io explicit placeholders); current totals are 57 registry providers / 57 adapters / 0 deferred — see `references/adapters-phase3c.md` and `references/provider-registry.md`.

## New adapters and operation counts

| Adapter | Source type | Operations | Live status | Notes |
|---|---|---:|---|---|
| `ransomware_live` | RansomwareLiveAdapter | 17 | verified/live | Ransomware.live Pro; metadata-focused victims/groups/IOCs/press/sectors; no leak-site/chat/note body fetch; infostealer raw value reduced to presence flag. |
| `ransomlook` | RansomLookAdapter | 7 | verified/live | Public RansomLook; posts/groups/group detail/actors/crypto/notes/stats; `/api/search` observed malformed/truncated chunked response, not implemented. |
| `cisa_kev` | CisaKevAdapter | 1 | verified/live | Public CSV KEV catalog (~1.22MB, 1,861 entries); CVE/vendor/product/keyword/ransomware/date filters. |
| `nvd` | NvdAdapter | 2 | verified/live | Keyless NVD API 2.0; CVE lookup/search, CVSS/CWE/CPE/date filters; optional NVD_API_KEY absent; keyless pacing enforced. |
| `osv` | OsvAdapter | 3 | verified/live | OSV public API; package/version or commit query, batch query, advisory lookup. |
| `ghsa` | GhsaAdapter | 2 | verified/live | GitHub Security Advisories keyless public API; invalid GITHUB_TOKEN deliberately unused; list/detail + Link pagination. |
| `openssf_malicious` | OpenssfMaliciousAdapter | 3 | verified/live | OpenSSF Malicious Packages MAL- advisories via OSV; filters MAL- only; query_batch/query_package/vuln_lookup. |
| `msrc` | MsrcAdapter | 2 | verified/live (updates); detail fixture | Microsoft MSRC CVRF updates + advisory detail; vendor advisories; filters keyword/severity/alias/year/date. |
| `openphish` | OpenPhishAdapter | 1 | verified/live | Public phishing URL feed (300 URLs live, bounded observations). |
| `phishtank` | PhishTankAdapter | 1 | quota-blocked (429); fixture | CSV phishing feed; keyless live HTTP 429 rate-limited (quota-blocked); fixture-validated; optional PHISHTANK_API_KEY absent. |
| `offensive_ai_intel` | OffensiveAiIntelAdapter | 1 | verified/live (optional) | Optional external public offensive-AI dashboard; embedded JSON parsed at runtime (255 rows live); not a project dependency. |
| `telegram_public` | TelegramPublicAdapter | 1 | verified/live (public preview) | Public t.me/s/<channel> preview only; optional HERMES_TI_TELEGRAM_CHANNELS allowlist; no login/private channels; untrusted text. |
| `discord_authorized` | DiscordAuthorizedAdapter | 2 | unconfigured; fixture | Authorized Discord Bot API; requires DISCORD_TI_BOT_TOKEN + DISCORD_TI_CHANNEL_IDS (unconfigured); fixture-validated; never uses Hermes bot token. |

## Operation catalog

### `ransomware_live`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `stats` | GET | query | True | ransomware_tracking,sector_intel,geography_intel | Global ransomware tracking statistics |
| `groups` | GET | query | True | ransomware_tracking,threat_actor_intel | Tracked ransomware groups and victim counts |
| `group_detail` | GET | query | True | ransomware_tracking,threat_actor_intel,campaign_research | Group profile: TTPs, tools, vulnerabilities, leak-site locations |
| `victims_recent` | GET | query | True | ransomware_victim_search,geography_intel,sector_intel | 100 most recent victim claims with infostealer/press presence metadata |
| `victims_search` | GET | query | True | ransomware_victim_search,geography_intel,sector_intel | Search victim claims by keyword/group/sector/country |
| `victims_filter` | GET | query | False | ransomware_victim_search,sector_intel,geography_intel | Filter victims by group/sector/country/year+month |
| `victim_detail` | GET | query | False | ransomware_victim_search | Single victim claim metadata by base64 id |
| `iocs_groups` | GET | query | True | ransomware_tracking,detection_engineering | Groups with IOC counts/types (optional type filter) |
| `iocs_group` | GET | query | True | ransomware_tracking,detection_engineering | IOC values for one ransomware group |
| `negotiations_groups` | GET | query | True | ransomware_tracking,campaign_research | Groups with leaked negotiation metadata (counts only) |
| `negotiations_group` | GET | query | False | ransomware_tracking | Negotiation chat list metadata for a group (no message bodies) |
| `ransomnotes_groups` | GET | query | True | ransomware_tracking | Groups with ransom-note metadata (counts only) |
| `ransomnotes_group` | GET | query | False | ransomware_tracking | Ransom-note filenames metadata for a group (no note bodies) |
| `yara_groups` | GET | query | True | ransomware_tracking,detection_engineering | Groups with YARA rule metadata (counts only) |
| `yara_group` | GET | query | False | ransomware_tracking,detection_engineering | YARA rule names metadata for a group (no rule body fetch) |
| `press_recent` | GET | query | True | threat_news,ransomware_tracking,geography_intel | Recent cyberattack press entries (optional country) |
| `sectors` | GET | query | True | sector_intel | Victim sector taxonomy with counts |

### `ransomlook`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `posts` | GET | query | True | ransomware_victim_search,ransomware_tracking | Recent ransomware leak-site posts (days window, max 90) |
| `groups` | GET | query | True | ransomware_tracking,threat_actor_intel | Ransomware group name catalogue |
| `group_detail` | GET | query | True | ransomware_tracking,threat_actor_intel,campaign_research | Group profile/locations metadata |
| `actors` | GET | query | True | threat_actor_intel,ransomware_tracking | Tracked ransomware actors and aliases |
| `crypto` | GET | query | True | ransomware_tracking | Ransomware-related cryptocurrency/group names |
| `notes` | GET | query | True | ransomware_tracking | Ransomware note group catalogue metadata |
| `stats` | GET | query | True | ransomware_tracking,sector_intel,geography_intel | RansomLook aggregate statistics |

### `cisa_kev`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `catalog` | GET | query | True | vulnerability_intel,exploit_intel,vendor_advisory_intel | CISA KEV catalog; filter by CVE, vendor, product, keyword, ransomware use, dateAdded |

### `nvd`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `cve_lookup` | GET | cve | True | vulnerability_intel,exploit_intel,vendor_advisory_intel | Lookup one CVE by identifier |
| `cve_search` | GET | query | True | vulnerability_intel,exploit_intel,vendor_advisory_intel,cloud_security_intel | Search CVEs with keyword/severity/CWE/date filters and pagination |

### `osv`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `query_package` | POST | query | True | vulnerability_intel,supply_chain_intel,malicious_package_intel,repository_search | Query vulnerabilities/malicious packages for package+ecosystem+version |
| `query_batch` | POST | query | False | vulnerability_intel,supply_chain_intel,malicious_package_intel | Batch OSV package queries (up to 100) |
| `vuln_lookup` | GET | query | True | vulnerability_intel,supply_chain_intel,malicious_package_intel | Fetch OSV/GHSA/MAL/CVE advisory by identifier |

### `ghsa`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `list_advisories` | GET | query | True | vulnerability_intel,supply_chain_intel,malicious_package_intel,repository_search | List/filter GitHub security advisories (ecosystem, severity, CVE, dates) |
| `advisory_detail` | GET | query | False | vulnerability_intel,supply_chain_intel,malicious_package_intel | Fetch one GHSA advisory by GHSA id |

### `openssf_malicious`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `query_package` | POST | query | True | malicious_package_intel,supply_chain_intel,vulnerability_intel | Check package+ecosystem+version against OpenSSF MAL advisories via OSV |
| `query_batch` | POST | query | False | malicious_package_intel,supply_chain_intel | Batch malicious-package queries (up to 100) |
| `vuln_lookup` | GET | query | False | malicious_package_intel,supply_chain_intel | Fetch a MAL- advisory by ID |

### `msrc`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `updates` | GET | query | True | vulnerability_intel,vendor_advisory_intel,exploit_intel,cloud_security_intel | List MSRC security update advisories with keyword/severity/date filters |
| `cvrf_detail` | GET | query | False | vulnerability_intel,vendor_advisory_intel,exploit_intel | Fetch one MSRC CVRF advisory document by alias |

### `openphish`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `feed` | GET | query | True | phishing_url_lookup,financial_crime_intel,credential_exposure_intel | Current public phishing URL feed (bounded lines) |

### `phishtank`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `feed` | GET | query | True | phishing_url_lookup,financial_crime_intel,credential_exposure_intel | PhishTank online-valid phishing feed (optional PHISHTANK_API_KEY) |

### `offensive_ai_intel`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `overview` | GET | query | True | offensive_ai_intel,emerging_threat_intel,threat_actor_intel,campaign_research | Filtered offensive-AI incident rows (country/sector/year/month/category/evidence/actor/tool) |

### `telegram_public`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `channel_preview` | GET | query | True | social_osint,threat_news,emerging_threat_intel,initial_access_broker_intel | Public Telegram channel preview messages (metadata/text; no login/private access) |

### `discord_authorized`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `channel_messages` | GET | query | True | social_osint,threat_news,emerging_threat_intel,initial_access_broker_intel | Read authorized Discord channel messages (bot token + configured channel ids) |
| `channel_metadata` | GET | query | False | social_osint | Read authorized channel metadata (no member/message enumeration beyond scope) |

## Shared ransomware components

`providers/ransomware.py` defines `RansomwareAdapterBase`, shared by `RansomwareLiveAdapter` and `RansomLookAdapter`: victim-claim normalization (`criminal_claim` observations + `claims_victim` relationships), group profile normalization, leak-site location metadata (`exposed_infrastructure`), bounded observations with `output_capped` metadata, and timestamp/provenance handling. Raw client email fields, infostealer values, negotiation message bodies, ransom-note bodies and leak-site page contents are never parsed or fetched.

## Specialized research playbooks

See `references/specialized-playbooks.md` for the reusable methodology across ransomware/credential exposure/IAB, phishing/financial crime/hacktivism, vulnerabilities/supply chain, offensive AI/emerging threats, Telegram/Discord/underground, and cloud/identity/mobile/ICS/OT.

## Filters and pagination

- **Ransomware.live:** `victims/search?q=&group=&sector=&country=&order=`, `victims/?group=&sector=&country=&year=&month=&date=`, `/groups/{name}`, `/victim/{id}`, `/iocs?type=`, `/iocs/{group}`, `/negotiations*` (metadata), `/ransomnotes*` (metadata), `/yara*` (metadata), `/press/recent?country=`, `/listsectors`. No cursor; output cap 300 per operation (`status=partial`, `provider_meta.output_capped=true`).
- **RansomLook:** `posts?days=1..90` (constraints temporal.days used when no explicit days), `/groups`, `/group/{name}`, `/actors`, `/crypto`, `/notes`, `/stats`. Output cap 300. `/api/search` not implemented (observed truncated/malformed chunked responses).
- **CISA KEV:** CVE/vendor/product/keyword/ransomware/date filters; CSV full feed 1.22MB fits standard max_bytes; quick profile 0.5MB truncates to partial; output cap 400; no pagination.
- **NVD:** `cveId`, `keywordSearch`, `cvssV3Severity`, `cweId`, `cpeName`/`virtualMatchString`, `pubStartDate`/`pubEndDate`/`lastModStartDate`/`lastModEndDate`, `resultsPerPage`≤2000, `startIndex`; planner temporal constraints mapped to publication dates; output cap 200.
- **OSV / OpenSSF:** `query_package` requires ecosystem+package+version or commit; `query_batch` up to 100; `vuln_lookup` by OSV/GHSA/MAL/CVE id; OpenSSF returns MAL- only and sets `no_malicious_matches=true` when a query has no MAL advisory.
- **GHSA:** list filters (`cve_id`, `affect`, `ecosystem`, `severity`, `cwes`, `published`, `updated`, etc.), `per_page`/`page`; `Link rel=next` `after`/`page` pagination; detail by GHSA id; keyless (invalid `GITHUB_TOKEN` not sent).
- **MSRC:** updates list client-side filters (keyword/query, severity, alias/id, year, date range via planner temporal); CVRF detail by alias; output cap 300.
- **Offensive AI:** embedded JSON rows filter by country (ISO/name), sector/industry, year, month, category, evidence, actor, tool, keyword/query, start/end; output cap 300; metadata records total/matched/returned and labels.
- **Telegram public:** channel handle validation; optional allowlist; parses public preview messages (message id, URL, datetime, views, bounded text); empty/private preview flagged; cap 100.
- **Discord authorized:** channel id validation/config; messages limit≤100, `before` pagination; metadata; output text bounded; missing token/channel config raises explicit error.

## Evidence classification and security

- New observation types: `criminal_claim` (ransomware victim claims, negotiation/note metadata), `exposed_infrastructure` (leak-site locations/IOC metadata), `unverified_reporting` (press/social/offensive-AI reported/unverified rows), `confirmed_exploitation` (CISA KEV), `reported_incident` (offensive-AI evidence=observed), `security_research`/`proof_of_concept` (offensive-AI research/poc rows), `vulnerability_advisory`, `malicious_package_advisory`, `vendor_advisory`, `phishing_indicator`, `social_osint_unverified`. See `references/specialized-playbooks.md` for the vocabulary and escalation rules.
- Credential/exposure minimization: Etugen loot and LeakIX already exclude raw secret contents; Ransomware.live adapter reduces infostealer strings to `infostealer_present`, omits `client` emails, raw descriptions, chat/note bodies, and never fetches leak-site/onion URLs. Telegram/Discord text is treated as untrusted and bounded; no media downloads.
- No active/write operations: no sample submission, sandbox execution, scanning, exploitation, package installation, advisory/issue creation, channel joins or provider writes. Phishing URLs are parsed/recorded, not fetched. Leak-site URLs are metadata only.
- No credentials in outputs: credentials loaded in-process; errors/messages redacted; tests assert dummy secrets and synthetic fixture secrets never survive parsing; GHSA deliberately avoids invalid `GITHUB_TOKEN`; Discord uses separate `DISCORD_TI_BOT_TOKEN` (not Hermes bot token).
- Resource bounds: output caps per adapter; CISA full CSV 1.22MB (quick profile truncates); NVD keyless pacing 6.1s; OpenPhish/RansomLook/Ransomware/Telegram polite intervals; temporary TTL cache; no persistent datasets; no new dependencies.

