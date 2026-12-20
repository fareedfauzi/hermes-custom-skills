# Hermes TI Provider Capability Registry (Phase 3C)

Validated 2026-12-20 (UTC); registry covers 57 providers (35 Phase 2A + 7 Phase 3A keyless helpers + 11 Phase 3B specialized/public sources + 4 Phase 3C generic/knowledge adapters; 6 previously deferred providers promoted where available). Credentials and optional config variables are referenced by name only; no values stored.

**Totals:** 57 providers — 3 quota-blocked, 4 unconfigured, 1 unsupported, 49 verified.

**Adapter coverage:** 57 implemented; 0 deferred. Phase 3C adds generic RSS/Atom/JSON feed, trusted article, on-demand IOC feed and on-demand multi-source knowledge adapters; expands Offensive AI Intel with machine-readable feeds and VT Enterprise with bounded feed deltas.

Status definitions: `verified` (live read-only probe returned content/schema), `documented` (docs reviewed only), `unconfigured` (documented but required credential/config variable missing), `quota-blocked` (credentials/config present but plan/quota/permission/rate limit blocks data), `unsupported` (service disabled or credential invalid).

## Credential status matrix

| Provider | Category | Status | Adapter | Credential variable(s) | Auth | Notes / validation evidence |
|---|---|---|---|---|---|---|
| `virustotal` — VirusTotal Enterprise | Threat Intelligence | **verified** | implemented | `VIRUSTOTAL_API_KEY` | header (x-apikey) | Phase 3C: authorized VT Enterprise feed_batch delta operation (minute bzip2 batch; urls/files/domains/ip_addresses; bounded stream/decompress, filtered, no storage); live entitlement: urls/files 302->batch, ip_addresses/domains 403 (explicit gap); file download/private scanning not exercised. |
| `etugen` — Etugen Enterprise | Threat Intelligence | **verified** | implemented | `ETUGEN_API_KEY` | bearer | REST search/threats/trashpile/whois/SQL verified; MCP 16 tools incl download_file (approval-gated). |
| `kaspersky_tip` — Kaspersky TIP | Threat Intelligence | **verified** | implemented | `KASPERSKYTIP_API_KEY` | bearer | Use sections=IpGeneralInfo for fast lookups; full lookup without sections timed out at 45s. |
| `kaspersky_ff` — Kaspersky Threat Data Feeds (FF) | Threat Intelligence | **unconfigured** | implemented | `KASPERSKYFF_API_KEY` | bearer | No KASPERSKYFF_API_KEY configured; may be reusable through TIP entitlement only after separate verification. |
| `threatbook` — ThreatBook CTI | Threat Intelligence | **unconfigured** | implemented | `THREATBOOK_API_KEY` | query | No THREATBOOK_API_KEY configured; docs verified; API host/endpoint requires key binding. |
| `otx` — AlienVault OTX | Threat Intelligence | **verified** | implemented | `OTX_API_KEY` | header (X-OTX-API-KEY) | Verified keyed and keyless; optional key configured. |
| `pulsedive` — Pulsedive | Threat Intelligence | **verified** | implemented | `PULSEDIVE_API_KEY` | query | Keyless indicator lookup verified; PULSEDIVE_API_KEY not configured (optional). |
| `abuseipdb` — AbuseIPDB | Threat Intelligence | **verified** | implemented | `ABUSEIPDB_API_KEY` | header (Key) | Check endpoint verified; no report submissions performed. |
| `shodan` — Shodan | Infrastructure | **verified** | implemented | `SHODAN_API_KEY` | query | Auth requires key query parameter; X-API-Key header returned 401. Keyless host/DNS/InternetDB still work. |
| `censys` — Censys Platform API v3 | Infrastructure | **quota-blocked** | implemented | `CENSYS_API_TOKEN`<br>`CENSYS_ORG_ID` | bearer | Token + org accepted but 0 credits this cycle (422). Do not query until credits reset or are added. |
| `fofa` — FOFA | Infrastructure | **verified** | implemented | `FOFA_API_KEY` | query | Account info + search verified (domain=example.com); key in query param so never log URLs. |
| `zoomeye` — ZoomEye | Infrastructure | **verified** | implemented | `ZOOMEYE_API_KEY` | header (API-KEY) | Userinfo and search verified; hosted MCP unavailable per docs. |
| `netlas` — Netlas | Infrastructure | **verified** | implemented | `NETLAS_API_KEY` | bearer | Profile response echoes api_key field; adapters must strip/redact it. |
| `leakix` — LeakIX | Infrastructure | **verified** | implemented | `LEAKIX_API_KEY` | header (api-key) | Host detail can be ~1.5MB; enforce response byte cap and 1 req/s throttling. |
| `validin` — Validin | Infrastructure | **verified** | implemented | `VALIDIN_API_KEY` | bearer | Low quota; check /api/profile/usage before calls; MCP /mcp returned 404 (Enterprise beta); REST only. |
| `urlscan` — URLScan | Infrastructure | **verified** | implemented | `URLSCAN_API_KEY` | header (API-Key) | Read-only search/quotas verified; scan submissions disabled by default. |
| `silentpush` — Silent Push | Infrastructure | **quota-blocked** | implemented | `SILENTPUSH_API_KEY` | header (x-api-key) | Key recognized but endpoint returned 403 permission_denied (plan/endpoint entitlement); no data returned. |
| `driftnet` — Driftnet | Infrastructure | **verified** | implemented | `DRIFTNET_API_KEY` | bearer | Account/quota verified; no scans run. |
| `dnsdumpster` — DNSDumpster | Infrastructure | **verified** | implemented | `DNSDUMPSTER_API_KEY` | header (X-API-Key) | example.com was rejected as invalid domain; google.com returned A/CNAME/MX/NS/TXT schema. |
| `malwarebazaar` — MalwareBazaar (abuse.ch) | Malware Intelligence | **verified** | implemented | `ABUSECH_API_KEY` | header (Auth-Key) | get_recent returned 23 samples with full schema; no sample download/submission. |
| `threatfox` — ThreatFox (abuse.ch) | Malware Intelligence | **verified** | implemented | `ABUSECH_API_KEY` | header (Auth-Key) | Verified 1,279 IOCs for days=1; response ~1.2MB — apply byte cap. |
| `urlhaus` — URLhaus (abuse.ch) | Malware Intelligence | **verified** | implemented | `ABUSECH_API_KEY` | header (Auth-Key) | Lookup returned no_results with valid auth; no URL submission. |
| `yaraify` — YARAify (abuse.ch) | Malware Intelligence | **verified** | implemented | `ABUSECH_API_KEY` | header (Auth-Key) | Verified via shared ABUSECH_API_KEY (20 recent rules); changelog notes future withdrawal from abuse.ch API docs. |
| `triage` — Triage (Recorded Future Sandbox) | Malware Intelligence | **verified** | implemented | `TRIAGE_API_KEY` | bearer | Existing-report retrieval only; no submissions/sandbox execution by policy. |
| `hybrid_analysis` — Hybrid Analysis | Malware Intelligence | **verified** | implemented | `HYBRID_ANALYSIS_API_KEY` | header (api-key) | Existing-report retrieval only; no submissions/sandbox execution by policy. |
| `malshare` — MalShare | Malware Intelligence | **verified** | implemented | `MALSHARE_API_KEY` | query | Quota verified via getlimit; key in query param — never log URL. |
| `circl_hashlookup` — CIRCL Hashlookup | Malware Intelligence | **verified** | implemented | — (keyless/public) | none | Keyless public API verified. |
| `ransomware_live` — Ransomware.live Free/Pro | Ransomware | **verified** | implemented | `RANSOMWARE_LIVE_API_KEY` | header (X-API-KEY) | Phase 3B Pro adapter implemented (17 read-only metadata operations); Free v2 endpoints returned 404; raw negotiation/ransomnote bodies and infostealer values not parsed. |
| `ransomlook` — RansomLook | Ransomware | **verified** | implemented | — (keyless/public) | none | Phase 3B public adapter implemented (7 read-only operations); optional RANSOMLOOK_API_KEY not configured for export; /api/search not implemented due observed chunked/truncated live behavior. |
| `orkl` — ORKL | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Phase 3C adapter implemented (14 read-only operations incl. IOC-to-report matching); live-validated library search/entry/iocs/related/news/ta/source/info/version; bounded excerpts + deterministic extraction; no plain-text bulk storage. |
| `cyberbriefing` — CyberBriefing | CTI & OSINT | **unconfigured** | implemented | `CYBERBRIEFING_API_KEY` | header (X-API-Key) | Phase 3C placeholder: CYBERBRIEFING_API_KEY missing; official docs/site returned HTTP 522 during validation; explicit missing-credential/unavailable error; no guessed endpoints. |
| `malware_news` — Malware.news | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Phase 3C adapter implemented (4 feed operations); live-validated XML ~224KB; classified syndicated_reporting; linked articles not auto-fetched. |
| `twitterapi_io` — TwitterAPI.io | CTI & OSINT | **unsupported** | implemented | `TWITTERAPI_IO_API_KEY` | header (x-api-key) | API returned HTTP 410 service_discontinued effective 2026-12-19; Phase 3C placeholder raises explicit discontinued error; no requests performed; key should be rotated/refunded. |
| `github` — GitHub | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Phase 3C adapter implemented (7 keyless read-only operations); live-validated repo/issue/commit search + metadata/releases/contents/rate_limit; code_search explicitly unavailable (requires valid token; invalid GITHUB_TOKEN not used). |
| `internet_archive` — Internet Archive | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Phase 3C adapter implemented (4 historical operations); live-validated search/metadata/Wayback availability/CDX metadata; no archived-page content fetching or local archive. |
| `rdap` — RDAP (ARIN / rdap.org) | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless; IP/ASN via ARIN, domains via rdap.org; validates registration metadata. |
| `whois` — WHOIS (RDAP HTTP) | Public Helper | **verified** | implemented | — (keyless/public) | none | Structured WHOIS via RDAP HTTP lookup; keyless. |
| `dns` — DNS (Google DoH) | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless DNS resolution and reverse PTR via Google DoH JSON. |
| `certspotter` — CertSpotter | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless certificate transparency issuer search. |
| `crt_sh` — crt.sh | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless certificate transparency search; bounded parser. |
| `cve_services` — CVE Services (MITRE) | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless CVE record lookup. |
| `first_epss` — FIRST EPSS | Public Helper | **verified** | implemented | — (keyless/public) | none | Keyless EPSS score/percentile lookup. |
| `cisa_kev` — CISA KEV | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated: 1,861 entries, catalog dated 2026-12-18; CSV fits standard max_bytes; quick profile may truncate->partial. |
| `nvd` — NIST NVD | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated keyless; optional NVD_API_KEY absent; adapter enforces keyless pacing. |
| `osv` — OSV.dev | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated package query and advisory lookup. |
| `ghsa` — GitHub Security Advisories | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated keyless endpoint; invalid GITHUB_TOKEN deliberately unused; no advisory writes. |
| `openssf_malicious` — OpenSSF Malicious Packages | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | OpenSSF malicious-packages feed published as OSV MAL- advisories; live MAL-2024-1 verified; package query filters MAL- only. |
| `msrc` — Microsoft MSRC CVRF | Vulnerabilities & Exploits | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated vendor advisory list (221 updates); CVRF detail fixture-validated. |
| `openphish` — OpenPhish | Phishing & Financial Crime | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated public phishing feed; classified phishing_indicator/unverified_reporting. |
| `phishtank` — PhishTank | Phishing & Financial Crime | **quota-blocked** | implemented | — (keyless/public) | none | Phase 3B adapter fixture-validated; live feed quota/rate-limited; optional PHISHTANK_API_KEY absent. |
| `offensive_ai_intel` — Offensive AI Threat Intelligence | Offensive AI | **verified** | implemented | — (keyless/public) | none | Optional external public source (not a dependency); Phase 3C prefers machine-readable RSS/IOC JSON feeds over dashboard scraping; legacy embedded overview retained explicit/non-auto; live-validated RSS/IOC feeds and overview. |
| `telegram_public` — Telegram Public Channels | Social & Underground OSINT | **verified** | implemented | — (keyless/public) | none | Phase 3B live-validated public previews (CyberSecurityUpdates/vxunderground); no private channels, joins, or media downloads; post text treated as untrusted. |
| `discord_authorized` — Discord Authorized API | Social & Underground OSINT | **unconfigured** | implemented | `DISCORD_TI_BOT_TOKEN`<br>`DISCORD_TI_CHANNEL_IDS` | header (Authorization) | Phase 3B adapter fixture-validated; DISCORD_TI_BOT_TOKEN and DISCORD_TI_CHANNEL_IDS are not configured; never uses Hermes bot token or reads unauthorized guilds. |
| `feed` — Generic RSS/Atom/JSON Feed | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Operational generic feed processor; explicit trusted feed_url/preset; public URL + redirect-hop guard; bounded read up to 4MB (max 6MB), filter/extraction before return; live-validated Malware.news and complete 3.08MB CISA RSS; no feed mirror. |
| `article` — Generic Trusted Article Extractor | CTI & OSINT | **verified** | implemented | — (keyless/public) | none | Operational generic trusted article extractor; explicit article_url + trusted_source; rejects IOC-browsing intent, IP-literal and private/internal/onion/credential URLs; redirect-hop guard; never auto-selected; untrusted content; no JS; live-validated CISA page. |
| `ioc_feed` — On-Demand IOC Feed Processor | IOC Feeds | **verified** | implemented | — (keyless/public) | none | Operational on-demand external IOC feed processor; no local mirror/storage; URL + redirect-hop safety guard; bounded read up to 3MB (max 5MB); Feodo Tracker JSON live-validated (5 entries); generic TXT/CSV/JSON fixture-validated. |
| `knowledge` — On-Demand Knowledge Sources | Knowledge & Hunting | **verified** | implemented | — (keyless/public) | none | Operational multi-source knowledge adapter (no local mirrors); MITRE ATT&CK ID-based official pages (full STIX >12MB not fetched); LOLDrivers compact CSV (~1.06MB; 36MB JSON API not fetched); live-validated all 10 sources; filtered before return. |

## Capability matrix

| Provider | Registry capabilities |
|---|---|
| `virustotal` | file_lookup, url_lookup, domain_lookup, ip_lookup, relationships, intelligence_search, collections, livehunt_list, retrohunt_list, threat_landscape, port_info, enterprise_feeds, feed_batch_delta |
| `etugen` | indicator_search, threat_catalogue, trashpile_files, loot_secrets, whois_snapshots, sql_readonly, alarms_list, mcp_tools, stix_export_documented |
| `kaspersky_tip` | threat_lookup_ip, threat_lookup_hash, threat_lookup_domain, threat_lookup_url, zonelookup, search_darknet_surface_osint, stix_format, data_feeds_documented |
| `kaspersky_ff` | network_security_feeds, web_categories_feed, oss_threats_feed, malicious_hash_stream, malicious_url_stream, phishing_url_stream, taxii_documented |
| `threatbook` | ip_report_community, ip_intelligence_v2, domain_intelligence_v2, file_intelligence_v2, url_intelligence_v2, compromise_detection, feeds_documented |
| `otx` | ip_general, domain_general, file_general, url_general, pulses, passive_dns, reputation |
| `pulsedive` | indicator_lookup, explore_search, threat_lookup, feed_lookup, scan_queue_documented, stix_taxii_documented |
| `abuseipdb` | ip_check, blacklist_documented, reports_documented, cidr_documented |
| `shodan` | host_lookup, host_search, host_count, facets, filters, dns_domain, internetdb_keyless, alerts_documented, stream_documented |
| `censys` | host_lookup, host_search, web_property_lookup, certificate_lookup, aggregate_documented, collections_documented, adversary_investigation_documented |
| `fofa` | search_all, search_next, search_stats, host_aggregation, account_info |
| `zoomeye` | asset_search, userinfo_quota, vulnerability_search_documented, vulnerability_detail_documented, bugbounty_documented |
| `netlas` | host_summary, responses_search, responses_count, domains_search, whois_ip, whois_domains, certificates, scanner_documented |
| `leakix` | domain_details, host_details, search_service, search_leak, subdomains |
| `validin` | ping, profile_usage, dns_history, dns_extra, ptr_history, domain_pivots, ip_pivots, certificates, crawl_history, lookalikes, registration_history, threat_profiles, mcp_enterprise_beta |
| `urlscan` | search, result_lookup, dom_lookup, quotas, scan_submission_documented |
| `silentpush` | domain_enrichment, ip_enrichment, padns, spql_search, live_scan_documented, feeds_documented, threat_check_documented, stix_export_documented |
| `driftnet` | account_user, internet_scan_protocols, ip_whois, ip_pwhois, ip_reverse, dns_documented, certificates_documented |
| `dnsdumpster` | domain_dns_records, host_banners_documented, network_banners_plus_documented |
| `malwarebazaar` | hash_lookup, recent_samples, tag_query, signature_query, file_download_documented, sample_submission_documented |
| `threatfox` | ioc_search, recent_iocs, malware_info, hash_search |
| `urlhaus` | url_lookup, host_lookup, payload_lookup, recent_urls_documented |
| `yaraify` | recent_yararules, yara_lookup, task_lookup, hash_lookup, imphash_tlsh_query |
| `triage` | sample_list, sample_summary, sample_overview, static_report, triage_report, search_documented |
| `hybrid_analysis` | search_hash, search_terms, report_summary, report, key_quota, feed_documented |
| `malshare` | getlist, details, hashlookup, search, getlimit, gettypes, download_documented |
| `circl_hashlookup` | info, lookup_md5, lookup_sha1, lookup_sha256, dns_lookup_documented |
| `ransomware_live` | stats, groups, group_detail, victims_recent, victims_search, victims_filter, victim_detail, iocs, negotiations_metadata, ransomnotes_metadata, yara_metadata, press_recent, sectors |
| `ransomlook` | posts, groups, group_detail, actors, crypto, notes, stats |
| `orkl` | library_entries, library_entry, library_entry_by_sha1, library_search, library_iocs, library_related, ioc_lookup, news_entries, ta_entries, ta_entry, source_entries, source_entry, library_info, library_version |
| `cyberbriefing` | articles_search, cve_context, ioc_query, actor_intel, briefings |
| `malware_news` | rss_latest, rss_news, rss_malwareanalysis, rss_forensics, rss_feed_intel, cti_article_intel, cti_report_matching |
| `twitterapi_io` | user_info, tweet_advanced_search, user_search, tweets, lists, communities_documented |
| `github` | repository_search, issue_search, commit_search, repo_metadata, releases, contents, code_search_unavailable, rate_limit |
| `internet_archive` | advanced_search, metadata, wayback_availability, cdx_search, historical_web_intel, research_archive, cti_article_intel, cti_report_matching |
| `rdap` | ip_registration, domain_registration, asn_lookup, infrastructure_search |
| `whois` | whois_domain, infrastructure_search |
| `dns` | dns_resolution, passive_dns, infrastructure_search |
| `certspotter` | certificate_search, infrastructure_search |
| `crt_sh` | certificate_search, infrastructure_search |
| `cve_services` | vulnerability_intel, exploit_intel |
| `first_epss` | vulnerability_intel, exploit_intel |
| `cisa_kev` | kev_catalog, known_exploited_vulnerabilities, ransomware_campaign_use |
| `nvd` | cve_lookup, cve_search, cvss, cwe, cpe |
| `osv` | query_package, query_batch, vuln_lookup, supply_chain, malicious_packages |
| `ghsa` | list_advisories, advisory_detail, supply_chain, repository_advisories |
| `openssf_malicious` | malicious_package_query, malicious_advisory, supply_chain |
| `msrc` | vendor_updates, cvrf_detail, vendor_advisories |
| `openphish` | phishing_feed, phishing_url_lookup |
| `phishtank` | phishing_feed, phishing_url_lookup |
| `offensive_ai_intel` | offensive_ai_overview, offensive_ai_articles_rss, offensive_ai_knowledge_rss, offensive_ai_ioc_feed, offensive_ai_infrastructure_summary, geography, sector, evidence_classification, rss_feed_intel, ioc_feed_intel, cti_article_intel |
| `telegram_public` | public_channel_preview, social_osint |
| `discord_authorized` | authorized_channel_messages, channel_metadata, social_osint |
| `feed` | rss_feed_processing, cti_article_extraction, ioc_extraction, feed_filtering |
| `article` | article_extraction, cti_article_intel, cti_report_matching, ioc_extraction |
| `ioc_feed` | ioc_feed_processing, public_feed_indicators, feed_filtering |
| `knowledge` | knowledge_lookup, mitre_attack, malpedia, lolbas, gtfobins, loldrivers, hijacklibs, sigmahq, yara_rules, elastic_detection_rules, splunk_security_content |

## Phase 3C sources and validation

- `orkl` (public keyless): CTI library search/entries/entry/iocs/related, IOC-to-report lookup (`/api/v1/ioc?value=...`), news/ta/source/info/version; 14 read-only operations; live-validated Malaysia search, entry iocs/related, IOC lookup matched and 404 negative no-report handling, news/ta/source/version; plain-text excerpts bounded/redacted; no bulk archive.
- `malware_news`: 4 public RSS feeds (latest/news/malware-analysis/forensics); syndicated reporting classification; live latest/forensics validated; items filtered/extracted with URL/date provenance; linked articles not automatically fetched.
- `github`: 7 keyless public read-only operations (repository/issue/commit search, repo metadata, releases, contents, rate_limit); invalid `GITHUB_TOKEN` deliberately not sent; `code_search` explicit unavailable error requiring a valid token; live-validated keyless endpoints.
- `internet_archive`: 4 historical operations (advancedsearch, metadata, Wayback availability, CDX capture metadata); live-validated; no archived page content fetch and no local archive; CDX/search results bounded.
- `feed` / `article` / `ioc_feed`: generic parameterized processors (no per-website adapters); require explicit public/trusted URL or preset; public URL safety guard; article refusal for IOC-browsing/IP-literal/local URLs; bounded reads (feed up to 4MB, IOC feed up to 3MB), filtering/extraction before return; no local mirrors/storage.
- `knowledge`: on-demand single adapter for MITRE ATT&CK (ID-based official pages; full STIX >12MB not fetched), Malpedia, LOLBAS, GTFOBins, LOLDrivers (compact CSV ~1MB; JSON API 36MB not fetched), HijackLibs, SigmaHQ, YARA rules, Elastic Detection Rules, Splunk Security Content; repo trees filtered or raw rule files fetched explicitly; live-validated 10 sources.
- `offensive_ai_intel`: machine-readable RSS/IOC JSON/infrastructure JSON preferred; legacy dashboard rows retained explicit/non-auto; live-validated RSS/IOC feeds and Malaysia-filtered overview.
- `virustotal` `feed_batch`: authorized minute bzip2 delta batch for `urls`/`files`/`domains`/`ip_addresses`; bounded compressed/decompressed stream, filtered, no storage; live URLs/files batches validated; ip_addresses/domains 403 explicit permission gap; hourly tar.bz2 batches not fetched.
- `cyberbriefing`: credential-gated placeholder; `CYBERBRIEFING_API_KEY` missing and official docs/site HTTP 522 during validation; no guessed endpoint requests.
- `twitterapi_io`: discontinued placeholder (HTTP 410 service_discontinued 2026-12-19); explicit error; no request performed.

## Adapter classification (Phase 3C closure)

- **Operational adapters (implemented; live or fixture validated):** all 57 registry providers have an adapter. Phase 3C operational additions: ORKL, Malware.news, GitHub (keyless public endpoints), Internet Archive, generic feed, generic trusted article, on-demand IOC feed, on-demand knowledge; expanded Offensive AI Intel (machine-readable feeds) and VirusTotal (bounded feed_batch delta); existing Phase 3A/3B adapters unchanged in scope.
- **Operational live-validated in Phase 3C:** ORKL (library/ioc/news/TA/source), Malware.news RSS, GitHub keyless search/metadata/releases/contents/rate_limit, Internet Archive search/Wayback/CDX, generic feed + article, Feodo IOC feed, all 10 knowledge sources, Offensive AI RSS/IOC JSON/infrastructure/overview, VT feed_batch urls/files (ip_addresses/domains 403 entitlement gap).
- **Operational fixture-validated (no live claim for that subfeature):** ORKL secondary variants (entry_by_sha1, ta_entry, source_entry); generic feed Atom/JSON Feed, Malay/Arabic/Chinese language filtering, large-feed cap paths; generic article embedded-instruction/secret-redaction fixtures; IOC feed TXT/CSV/JSON and malformed-line cases; knowledge raw rule parsing and tree filters; Offensive AI filter/negative cases; VT truncated/403 feed paths; redirect-hop guard tests.
- **Explicit placeholders / unavailable:** `cyberbriefing` (unconfigured; docs/site HTTP 522), `twitterapi_io` (unsupported; HTTP 410 discontinued), `kaspersky_ff` (unconfigured placeholder, Phase 3A). Existing unavailable/quota-blocked providers: Censys (0 credits), Silent Push (403), PhishTank (keyless 429), Discord (unconfigured), Validin (low quota), ThreatBook (unconfigured).
- **Not implemented by design / limitations:** MITRE ATT&CK keyword search (ID pages only; full STIX >12MB not fetched), LOLDrivers JSON API (36MB not fetched; compact CSV used), VT hourly tar.bz2 batches, VT feed types ip_addresses/domains (403), full repo/knowledge mirrors. Phase 4 recursive investigation engine is implemented separately (`ti_lib/investigation.py`, `ti_lib/workspace.py`, `ti.py investigate/workspace`) on this registry.

## Write/active capabilities explicitly excluded by default

- `virustotal`: upload_file, comments, votes, livehunt_write, retrohunt_create, private_scan, download_sample
- `etugen`: alarms_create_update_delete, file_download, workspace_mutations, sql_write_not_available
- `kaspersky_tip`: file_scan_submission, agreement_acceptance
- `threatbook`: file_upload
- `otx`: pulse_create, pulse_subscribe
- `pulsedive`: analyze_scan_queue
- `abuseipdb`: report_submit
- `shodan`: scan_submit, alert_create, stream_open
- `censys`: live_rescan, collection_mutations
- `netlas`: scanner_create, download_export
- `leakix`: report_submission, alert_hook_documented
- `validin`: scan_submit, project_mutations, yara_rule_write
- `urlscan`: scan_submit
- `silentpush`: live_scan, feed_crud, export_bulk
- `malwarebazaar`: sample_submit
- `threatfox`: ioc_submit
- `urlhaus`: url_submit
- `yaraify`: deploy_yara_rule, delete_yara_rule, file_scan
- `triage`: sample_submit, profile_select, archive_submit
- `hybrid_analysis`: file_submit, url_submit, quick_scan
- `malshare`: upload_sample, download_url
- `twitterapi_io`: write_actions_discontinued (service discontinued)
- `github`: issue_create, repo_mutation (adapter exposes read-only operations only)

## Missing / restricted / unconfigured providers

- Unconfigured: `KASPERSKYFF_API_KEY`, `THREATBOOK_API_KEY`, `CYBERBRIEFING_API_KEY`, `DISCORD_TI_BOT_TOKEN`/`DISCORD_TI_CHANNEL_IDS`; optional absent: `PULSEDIVE_API_KEY`, `RANSOMLOOK_API_KEY`, `NVD_API_KEY`, `PHISHTANK_API_KEY`; optional config `HERMES_TI_TELEGRAM_CHANNELS` absent (public preview allowed).
- Invalid/disabled: `GITHUB_TOKEN` (401, deliberately unused; keyless public GitHub adapter used); `TWITTERAPI_IO_API_KEY` (410 discontinued).
- Quota/permission/rate blocks: Censys (0 credits, resets 2027-01-01), Silent Push (403 permission), PhishTank (429 keyless feed), Validin (low quota); VT enterprise feed entitlement: urls/files allowed, ip_addresses/domains 403.
- Deferred to Phase 3C: none. Subsequent phases (recursive investigation/tradecraft/attribution) are workflow/analysis layers, not deferred adapters.
