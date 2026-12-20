# Phase 3A Provider Adapters and Unified Acquisition

Phase 3A implements 34 read-only adapters (162 operations) on the Phase 2A shared execution layer, plus unified acquisition with capability routing and structured-plan support. Every adapter uses `HttpExecutor` for auth/redaction/timeouts/retries/byte caps; no adapter submits samples, starts scans, uploads files, or writes to providers.

## Implemented adapters (34)

| Adapter | Operations | Auto operations | Query ops | Key read-only capabilities |
|---|---:|---:|---:|---|
| `abuseipdb` | 3 | 2 | 1 |  |
| `censys` | 5 | 3 | 4 |  |
| `certspotter` | 1 | 1 | 0 |  |
| `circl_hashlookup` | 2 | 1 | 1 |  |
| `crt_sh` | 1 | 1 | 1 |  |
| `cve_services` | 1 | 1 | 1 |  |
| `dns` | 2 | 2 | 0 |  |
| `dnsdumpster` | 2 | 1 | 1 |  |
| `driftnet` | 5 | 4 | 1 |  |
| `etugen` | 11 | 5 | 8 |  |
| `first_epss` | 1 | 1 | 1 |  |
| `fofa` | 4 | 2 | 3 |  |
| `hybrid_analysis` | 5 | 2 | 4 |  |
| `kaspersky_ff` | 2 | 0 | 2 | Kaspersky Threat Data Feeds adapter (credential-gated; endpoints require feed entitlement). |
| `kaspersky_tip` | 6 | 6 | 1 |  |
| `leakix` | 4 | 4 | 1 |  |
| `malshare` | 6 | 4 | 4 |  |
| `malwarebazaar` | 4 | 4 | 3 |  |
| `netlas` | 3 | 3 | 2 |  |
| `otx` | 4 | 4 | 1 |  |
| `pulsedive` | 4 | 4 | 3 |  |
| `rdap` | 3 | 3 | 0 |  |
| `shodan` | 9 | 6 | 4 |  |
| `silentpush` | 2 | 2 | 0 |  |
| `threatbook` | 5 | 5 | 0 |  |
| `threatfox` | 4 | 4 | 2 |  |
| `triage` | 7 | 2 | 6 |  |
| `urlhaus` | 4 | 4 | 1 |  |
| `urlscan` | 4 | 1 | 4 |  |
| `validin` | 8 | 5 | 1 |  |
| `virustotal` | 32 | 20 | 5 |  |
| `whois` | 2 | 2 | 0 | WHOIS helper via RDAP HTTP lookup (structured, keyless). |
| `yaraify` | 4 | 4 | 2 |  |
| `zoomeye` | 2 | 1 | 2 |  |

**Deferred at Phase 3A close (8):** `cyberbriefing`, `github`, `internet_archive`, `malware_news`, `orkl`, `ransomlook`, `ransomware_live`, `twitterapi_io`. **Phase 3C closure update:** all are now implemented or explicit placeholders (`ransomware_live`/`ransomlook` in Phase 3B; ORKL, Malware.news, GitHub public endpoints, Internet Archive operational in Phase 3C; CyberBriefing/TwitterAPI.io explicit placeholders). Current totals: 57 providers / 57 adapters / 0 deferred; `DEFERRED_TO_3B_3C` is empty.

## Operation catalog

### `abuseipdb`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `check` | GET | ipv4,ipv6 | True | ioc_reputation,geography_intel | IP abuse confidence check |
| `blacklist` | GET | query | True | ioc_reputation,geography_intel | Blacklist by confidence |
| `reports` | GET | ipv4,ipv6 | False | ioc_reputation,attribution_evidence | Reports for IP (read-only) |

### `censys`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `host_lookup` | GET | ipv4,ipv6 | True | ioc_reputation,infrastructure_search,attack_surface,geography_intel | Censys v3 host asset lookup |
| `search_query` | POST | query | True | infrastructure_search,attack_surface,certificate_search,geography_intel | Censys v3 search query (CenQL) |
| `search_aggregate` | POST | query | True | geography_intel,sector_intel,attack_surface | Censys v3 aggregate search |
| `certificate_lookup` | GET | query | False | certificate_search | Censys v3 certificate asset lookup |
| `web_property_lookup` | GET | query | False | infrastructure_search | Censys v3 web property lookup |

### `certspotter`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `issuances` | GET | domain | True | certificate_search,infrastructure_search | CertSpotter certificate issuances |

### `circl_hashlookup`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `lookup` | GET | md5,sha1,sha256 | True | ioc_reputation,file_report,malware_hash_lookup | CIRCL Hashlookup known-file lookup |
| `info` | GET | query | False | file_report | Hashlookup dataset info |

### `crt_sh`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | GET | domain | True | certificate_search,infrastructure_search | crt.sh certificate transparency search |

### `cve_services`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `cve_lookup` | GET | cve | True | vulnerability_intel,exploit_intel,threat_news | CVE Services CVE record lookup |

### `dns`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `resolve` | GET | domain | True | dns_resolution,passive_dns,infrastructure_search | DNS resolution via Google DoH |
| `reverse` | GET | ipv4,ipv6 | True | dns_resolution,passive_dns | Reverse DNS PTR via Google DoH |

### `dnsdumpster`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `domain` | GET | domain | True | infrastructure_search,passive_dns,whois_domain,attack_surface | DNSDumpster domain DNS records/hosts |
| `banners` | GET | query | False | attack_surface,infrastructure_search | Banners for CIDR (Plus, /24 max) |

### `driftnet`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `ip_whois` | GET | ipv4,ipv6 | True | whois_domain,infrastructure_search,geography_intel | Driftnet IP WHOIS |
| `ip_pwhois` | GET | ipv4,ipv6 | True | passive_dns,infrastructure_search,attribution_evidence | Driftnet IP passive WHOIS |
| `scan_protocols` | GET | ipv4,ipv6 | True | attack_surface,infrastructure_search,certificate_search | Driftnet observed protocols/services |
| `ip_reverse` | GET | ipv4,ipv6 | True | infrastructure_search,attribution_evidence,campaign_research,threat_actor_intel | Driftnet reverse IP lookup |
| `account_user` | GET | query | False | commercial_feeds | Account/quota metadata |

### `etugen`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | GET | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | ioc_reputation,infrastructure_search,malware_hash_lookup,threat_actor_intel | Unified search across Etugen indicators/infrastructure/files |
| `host_context` | GET | ipv4,ipv6 | True | infrastructure_search,passive_dns,whois_domain,geography_intel | Host context: services, ports, DNS, trashpile metadata |
| `whois_domain` | GET | domain | True | whois_domain,infrastructure_search | WHOIS snapshots/history |
| `threats` | GET | query | True | threat_actor_intel,campaign_research,malware_research,emerging_threat_intel | Threat catalogue with filters + limit/offset |
| `trashpile_host` | GET | ipv4 | True | leak_exposure,attack_surface | Trashpile host metadata (no file download) |
| `threat_facets` | GET | query | False | geography_intel,sector_intel,emerging_threat_intel,malware_research | Threat facets (malware/hosting/countries/ports) |
| `trashpile` | GET | query | False | leak_exposure,attack_surface,malware_research | Trashpile catalogue with limit/offset |
| `loot` | GET | query | False | leak_exposure | Loot exposure metadata only; raw values/secrets are not retained |
| `alarms` | GET | query | False | threat_actor_intel,campaign_research | Read-only alarms list |
| `sql` | POST | query | False | ioc_reputation,infrastructure_search,threat_actor_intel,campaign_research | Read-only SQL (SELECT/WITH only; approval-sensitive) |
| `usage` | GET | query | False | commercial_feeds | API usage/quota metadata |

### `first_epss`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `epss` | GET | cve | True | vulnerability_intel,exploit_intel | FIRST EPSS score lookup |

### `fofa`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | GET | ipv4,ipv6,domain,url | True | infrastructure_search,attack_surface,geography_intel,certificate_search | FOFA search/all with qbase64 |
| `host` | GET | ipv4,ipv6,domain | True | infrastructure_search,attack_surface,geography_intel | FOFA host detail |
| `account_info` | GET | query | False | commercial_feeds | FOFA account/quota info |
| `search_stats` | GET | query | False | geography_intel,attack_surface | FOFA search stats |

### `hybrid_analysis`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search_hash` | GET | md5,sha1,sha256 | True | sandbox_report_lookup,file_report,malware_hash_lookup | Search existing reports by hash |
| `search_terms` | POST | query | True | malware_research,threat_actor_intel,campaign_research,threat_news | Search existing reports/terms |
| `key_quota` | GET | query | False | commercial_feeds | Submission quota metadata (read-only) |
| `report` | GET | query | False | sandbox_report_lookup | Existing full report by id |
| `report_summary` | GET | query | False | sandbox_report_lookup | Existing report summary by id |

### `kaspersky_ff`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `feed_catalog` | GET | query | False | commercial_feeds | List subscribed Kaspersky Data Feeds (requires FF entitlement/path) |
| `feed_status` | GET | query | False | commercial_feeds | Feed status/entitlement check (requires FF entitlement/path) |

### `kaspersky_tip`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `zonelookup` | GET | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | ioc_reputation,infrastructure_search | Fast Zone/GeneralInfo lookup |
| `domain_lookup` | GET | domain | True | ioc_reputation,infrastructure_search,passive_dns,whois_domain | Domain lookup sections (DNS, WHOIS, subdomains, files) |
| `hash_lookup` | GET | md5,sha1,sha256 | True | ioc_reputation,file_report,malware_hash_lookup,attribution_evidence | Hash lookup sections (detections, TTPs, actors, certificates, YARA/report links) |
| `ip_lookup` | GET | ipv4,ipv6 | True | ioc_reputation,infrastructure_search,passive_dns,whois_domain | IP lookup sections (DNS, WHOIS, hosted URLs, files) |
| `search` | POST | query | True | threat_actor_intel,campaign_research,threat_news,vulnerability_intel | Full-text search: dark web, surface web, OSINT, reporting, vulnerabilities |
| `url_lookup` | GET | url | True | ioc_reputation,phishing_url_lookup,url_scan_lookup,attribution_evidence | URL lookup sections (phishing/spam, WHOIS, referrals, files) |

### `leakix`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `domain` | GET | domain | True | leak_exposure,infrastructure_search,attack_surface,phishing_url_lookup | LeakIX domain exposure metadata |
| `host` | GET | ipv4,ipv6 | True | leak_exposure,infrastructure_search,attack_surface | LeakIX host exposure metadata |
| `search` | GET | query | True | leak_exposure,infrastructure_search,attack_surface,phishing_url_lookup | LeakIX search (scope service/leak) metadata |
| `subdomains` | GET | domain | True | infrastructure_search,passive_dns | LeakIX subdomains |

### `malshare`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `hashlookup` | GET | md5,sha1,sha256 | True | file_report,malware_hash_lookup | MalShare hash lookup |
| `details` | GET | md5,sha1,sha256 | True | file_report,malware_hash_lookup | MalShare details |
| `search` | GET | query | True | malware_research,threat_actor_intel | MalShare search |
| `getlist` | GET | query | True | emerging_threat_intel,malware_research | Recent sample list |
| `getlimit` | GET | query | False | commercial_feeds | Quota metadata |
| `gettypes` | GET | query | False | malware_research | File type counts |

### `malwarebazaar`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `hash_lookup` | POST | md5,sha1,sha256 | True | ioc_reputation,file_report,malware_hash_lookup | MalwareBazaar sample metadata by hash |
| `recent` | POST | query | True | emerging_threat_intel,malware_research,malware_hash_lookup,threat_news | Recent samples |
| `signature_query` | POST | query | True | malware_research,campaign_research | Samples by signature/family |
| `tag_query` | POST | query | True | malware_research,emerging_threat_intel | Samples by tag |

### `netlas`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `host_summary` | GET | ipv4,ipv6,domain | True | infrastructure_search,passive_dns,whois_domain,certificate_search | Netlas host summary |
| `responses_search` | GET | query | True | infrastructure_search,attack_surface,certificate_search,geography_intel | Netlas responses search (NetQL) |
| `domains_search` | GET | query | True | infrastructure_search,passive_dns,certificate_search | Netlas domains search |

### `otx`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `indicator_general` | GET | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | ioc_reputation,threat_actor_intel,campaign_research,threat_news | Indicator general reputation/pulse context |
| `passive_dns` | GET | ipv4,ipv6,domain | True | passive_dns,infrastructure_search | Passive DNS records |
| `search_pulses` | GET | query | True | threat_news,threat_actor_intel,campaign_research,emerging_threat_intel | Pulse search |
| `pulses_for_indicator` | GET | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | threat_actor_intel,campaign_research,threat_news | Pulses mentioning indicator |

### `pulsedive`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `indicator` | GET | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | ioc_reputation,infrastructure_search,threat_actor_intel,campaign_research | Indicator lookup |
| `explore` | GET | query | True | infrastructure_search,ioc_reputation,threat_news | Explore search |
| `threat` | GET | query | True | threat_actor_intel,campaign_research,threat_news | Threat lookup |
| `feed` | GET | query | True | threat_news,emerging_threat_intel | Feed lookup |

### `rdap`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `asn_lookup` | GET | asn | True | whois_domain,infrastructure_search,geography_intel | RDAP ASN/autnum lookup (ARIN) |
| `domain_lookup` | GET | domain | True | whois_domain,infrastructure_search | RDAP domain lookup |
| `ip_lookup` | GET | ipv4,ipv6 | True | whois_domain,infrastructure_search,geography_intel | RDAP IP registration lookup (ARIN) |

### `shodan`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `host` | GET | ipv4,ipv6 | True | ioc_reputation,infrastructure_search,attack_surface,geography_intel | Shodan host lookup |
| `dns_resolve` | GET | domain | True | dns_resolution,passive_dns | Shodan DNS resolve |
| `internetdb` | GET | ipv4,ipv6 | True | infrastructure_search,attack_surface | Keyless Shodan InternetDB |
| `dns_domain` | GET | domain | True | passive_dns,infrastructure_search,attack_surface | Shodan DNS domain/subdomains |
| `host_search` | GET | ipv4,ipv6,domain,url | True | infrastructure_search,attack_surface,geography_intel,sector_intel | Shodan search (filters/facets/pages) |
| `host_count` | GET | query | True | infrastructure_search,attack_surface,geography_intel,sector_intel | Shodan count/facets |
| `api_info` | GET | query | False | commercial_feeds | Account quota info |
| `dns_reverse` | GET | ipv4,ipv6 | False | passive_dns | Shodan DNS reverse |
| `search_facets` | GET | query | False | infrastructure_search | Available search facets |

### `silentpush`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `domain_info` | GET | domain | True | infrastructure_search,passive_dns,threat_actor_intel,campaign_research | Silent Push domain enrichment |
| `ip_info` | GET | ipv4,ipv6 | True | infrastructure_search,passive_dns,threat_actor_intel,campaign_research | Silent Push IP enrichment |

### `threatbook`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `community_ip` | POST | ipv4,ipv6 | True | ioc_reputation,geography_intel | ThreatBook community IP reputation (free tier) |
| `domain_query` | POST | domain | True | ioc_reputation,infrastructure_search,whois_domain | ThreatBook v2 domain intelligence |
| `file_query` | POST | md5,sha1,sha256 | True | ioc_reputation,file_report,malware_hash_lookup | ThreatBook v2 file intelligence |
| `ip_query` | POST | ipv4,ipv6 | True | ioc_reputation,infrastructure_search,geography_intel | ThreatBook v2 IP intelligence |
| `url_query` | POST | url | True | ioc_reputation,url_scan_lookup,phishing_url_lookup | ThreatBook v2 URL intelligence |

### `threatfox`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search_ioc` | POST | ipv4,ipv6,domain,url,md5,sha1,sha256 | True | ioc_reputation,malware_hash_lookup,campaign_research,emerging_threat_intel | Search IOC by value |
| `get_iocs` | POST | query | True | emerging_threat_intel,campaign_research,attribution_evidence,malware_research | Recent IOCs (1-7 days) |
| `search_hash` | POST | md5,sha1,sha256 | True | malware_hash_lookup,attribution_evidence | Search IOC by hash |
| `malware_info` | POST | query | True | malware_research,campaign_research | Malware family info |

### `triage`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | GET | md5,sha1,sha256 | True | sandbox_report_lookup,file_report,malware_hash_lookup | Search existing Triage sample reports by hash |
| `samples_list` | GET | query | True | sandbox_report_lookup,malware_research | List existing sample reports |
| `sample` | GET | query | False | sandbox_report_lookup | Existing sample metadata by sample id |
| `sample_overview` | GET | query | False | sandbox_report_lookup | Existing overview.json report |
| `sample_summary` | GET | query | False | sandbox_report_lookup | Existing summary report |
| `static_report` | GET | query | False | sandbox_report_lookup,file_report | Existing static analysis report |
| `triage_report` | GET | query | False | sandbox_report_lookup | Existing triage report |

### `urlhaus`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `payload_lookup` | POST | md5,sha1,sha256 | True | file_report,malware_hash_lookup | Payload lookup |
| `url_lookup` | POST | url | True | ioc_reputation,url_scan_lookup,phishing_url_lookup | URL lookup |
| `host_lookup` | POST | domain,ipv4,ipv6 | True | ioc_reputation,infrastructure_search,phishing_url_lookup | Host lookup |
| `recent_urls` | POST | query | True | emerging_threat_intel,malware_research,phishing_url_lookup,threat_news | Recent URLs |

### `urlscan`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | GET | domain,ipv4,ipv6,url,md5,sha1,sha256 | True | infrastructure_search,url_scan_lookup,phishing_url_lookup,campaign_research | URLScan search (existing scans) |
| `dom` | GET | query | False | url_scan_lookup | Existing DOM metadata by UUID (bounded) |
| `quotas` | GET | query | False | commercial_feeds | User quotas |
| `result` | GET | query | False | url_scan_lookup,phishing_url_lookup,infrastructure_search | Existing scan result by UUID |

### `validin`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `dns_history` | GET | domain | True | passive_dns,infrastructure_search,whois_domain | Validin domain DNS history |
| `ip_dns_history` | GET | ipv4,ipv6 | True | passive_dns,infrastructure_search | Validin IP DNS history |
| `domain_extra` | GET | domain | True | whois_domain,infrastructure_search | Validin domain extra/registration metadata |
| `ip_extra` | GET | ipv4,ipv6 | True | whois_domain,geography_intel,infrastructure_search | Validin IP extra metadata |
| `ip_pivots` | GET | ipv4,ipv6 | True | infrastructure_search,attribution_evidence,campaign_research | Validin IP pivots |
| `domain_ptr` | GET | domain | False | passive_dns | Validin domain PTR history |
| `ip_ptr` | GET | ipv4,ipv6 | False | passive_dns | Validin IP PTR history |
| `profile_usage` | GET | query | False | commercial_feeds | Quota usage metadata |

### `virustotal`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `domain_report` | GET | domain | True | ioc_reputation,infrastructure_search,whois_domain | Domain report with DNS/WHOIS/certificate/reputation attributes |
| `file_report` | GET | md5,sha1,sha256 | True | ioc_reputation,file_report,malware_hash_lookup,sandbox_report_lookup | File report with analysis stats, signatures, sandbox/Sigma/YARA metadata |
| `intelligence_search` | GET | query | True | ioc_reputation,infrastructure_search,threat_actor_intel,campaign_research | VT Intelligence search (full modifier syntax) |
| `ip_report` | GET | ipv4,ipv6 | True | ioc_reputation,infrastructure_search,geography_intel,whois_domain | IP report with ASN/network/geo/reputation attributes |
| `url_report` | GET | url | True | ioc_reputation,url_scan_lookup,phishing_url_lookup | URL report |
| `collections_search` | GET | query | True | threat_actor_intel,campaign_research,attribution_evidence,sector_intel | VT collections search/list |
| `domain_resolutions` | GET | domain | True | passive_dns,infrastructure_search | Domain historical DNS resolutions |
| `file_contacted_domains` | GET | md5,sha1,sha256 | True | infrastructure_search,attribution_evidence | Domains contacted by file |
| `file_contacted_ips` | GET | md5,sha1,sha256 | True | infrastructure_search,attribution_evidence | IPs contacted by file |
| `file_contacted_urls` | GET | md5,sha1,sha256 | True | url_scan_lookup,attribution_evidence | URLs contacted by file |
| `ip_resolutions` | GET | ipv4,ipv6 | True | passive_dns,infrastructure_search | IP historical DNS resolutions |
| `domain_historical_ssl_certificates` | GET | domain | True | certificate_search | Domain historical SSL certificates |
| `domain_historical_whois` | GET | domain | True | whois_domain | Domain historical WHOIS |
| `domain_subdomains` | GET | domain | True | infrastructure_search,attack_surface | Domain subdomains |
| `ip_historical_ssl_certificates` | GET | ipv4,ipv6 | True | certificate_search | IP historical SSL certificates |
| `ip_historical_whois` | GET | ipv4,ipv6 | True | whois_domain | IP historical WHOIS |
| `file_behaviours` | GET | md5,sha1,sha256 | True | attribution_evidence,sandbox_report_lookup | Existing sandbox behaviour reports |
| `file_similar` | GET | md5,sha1,sha256 | True | malware_hash_lookup,attribution_evidence | Similar files |
| `file_yara_rules` | GET | md5,sha1,sha256 | True | detection_engineering,file_report | Crowdsourced YARA rules matching file |
| `file_dropped_files` | GET | md5,sha1,sha256 | True | attribution_evidence | Files dropped by sample |
| `collection_get` | GET | query | False | attribution_evidence,threat_actor_intel | VT collection by id |
| `domain_communicating_files` | GET | domain | False | malware_hash_lookup,attribution_evidence | Files communicating with domain |
| `domain_downloaded_files` | GET | domain | False | malware_hash_lookup | Files downloaded from domain |
| `domain_urls` | GET | domain | False | infrastructure_search,url_scan_lookup | URLs detected on domain |
| `file_bundled_files` | GET | md5,sha1,sha256 | False | attribution_evidence | Files bundled with sample |
| `file_execution_children` | GET | md5,sha1,sha256 | False | attribution_evidence | Execution children |
| `file_execution_parents` | GET | md5,sha1,sha256 | False | attribution_evidence | Execution parents |
| `hunting_rulesets` | GET | query | False | detection_engineering,file_report | Livehunt YARA rulesets (read-only) |
| `ip_communicating_files` | GET | ipv4,ipv6 | False | malware_hash_lookup,attribution_evidence | Files communicating with IP |
| `ip_downloaded_files` | GET | ipv4,ipv6 | False | malware_hash_lookup | Files downloaded from IP |
| `ip_urls` | GET | ipv4,ipv6 | False | infrastructure_search | URLs hosted on IP |
| `retrohunt_jobs` | GET | query | False | detection_engineering | Retrohunt jobs (read-only) |

### `whois`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `domain` | GET | domain | True | whois_domain,infrastructure_search | WHOIS via RDAP domain lookup |
| `ip` | GET | ipv4,ipv6 | True | whois_domain,infrastructure_search,geography_intel | WHOIS via RDAP IP lookup |

### `yaraify`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `lookup_hash` | POST | md5,sha1,sha256 | True | file_report,malware_hash_lookup | YARAify hash lookup |
| `get_results` | POST | md5,sha1,sha256 | True | file_report,detection_engineering | YARA scan results by hash |
| `recent_yararules` | POST | query | True | detection_engineering,file_report,malware_research | Recent YARA rules |
| `get_yara` | POST | query | True | detection_engineering,file_report | Retrieve YARA rule metadata/rule by identifier |

### `zoomeye`

| Operation | Method | Entity types | Auto | Capabilities | Description |
|---|---|---|---|---|---|
| `search` | POST | ipv4,ipv6,domain,url | True | infrastructure_search,attack_surface,geography_intel,vulnerability_intel | ZoomEye v2 search |
| `userinfo` | POST | query | False | commercial_feeds | Account/quota info |

## Unified acquisition

The acquisition engine (`scripts/ti_lib/acquisition.py`) connects adapters to planner plans and structured LLM-supplied plans:

- **Structured plan format** (`hermes-llm-plan/1.0` or plain object): `entities` (strings or `{type,value}`), optional `providers`, `capabilities`, `operations` list (`[{provider, operation, entity?, query?, options?}]`), `options`, and optional `steps`. Missing providers are routed via `route_providers_for_capabilities()` using Phase 2B tags/profile/health; explicit unavailable/deferred providers produce gaps.
- **Automatic operation selection:** for each selected provider/entity, adapter metadata selects operations by entity type + capability + priority; explicit operation/query overrides are supported.
- **Query translation:** provider-native syntax is built in each adapter (VT modifiers/relationships/cursors/collections; Etugen search/host/threats/trashpile/whois/loot/SQL/facets; Kaspersky sections/search JSON/zonelookup; Shodan filters/facets; Censys CenQL; FOFA/ZoomEye qbase64; Netlas NetQL; LeakIX YQL; Validin Axon; URLScan query; etc.).
- **Pagination:** adapter `next_page()` drives cursor/page/offset/start/search_after/after pagination; bounded by `max_pages`/`page_limit`; max-pages boundary returns `partial` with explicit `incomplete_pagination` gap.
- **Adaptive budgets:** `max_pages`, `page_limit`, `timeout`, `concurrency`, `max_bytes`, `max_entities`, `max_operations` configurable from plan budgets/profile/CLI; truncation triggers one narrower-query retry where a size/limit option exists, otherwise marks `partial` + `truncated_response` gap; provider quota/auth/permission failure blocks subsequent tasks for that provider and records gaps.
- **Normalization & provenance:** parser outputs `ProviderResult` with observations, relationships, evidence refs, provider-native fields, timestamps and conflicts; final `merged` uses Phase 2A dedup/conflict preservation. No fabricated observations.
- **Caching/health:** temporary TTL acquisition cache keyed by provider/operation/entity/options (disable with `--no-cache`); selective health refresh via `--refresh-health`; dynamic health/quota/auth state reused from Phase 2A.

### CLI

```bash
cd /root/.agents/skills/threat-intelligence/scripts
python3 ti.py ops [--provider virustotal] [--json]
python3 ti.py acquire --request "Investigate 8.8.8.8" --profile quick
python3 ti.py acquire --plan-file plan.json --max-pages 3 --no-cache --json --output result.json
python3 ti.py acquire --plan-file plan.json --providers virustotal,etugen --refresh-health
```

`--providers` filters providers explicitly; `--max-pages`, `--page-limit`, `--timeout`, `--max-entities`, `--max-operations`, `--concurrency` override budgets; `--no-cache` disables result cache; `--refresh-health` selectively re-probes selected providers; `--json`/`--output` emit full acquisition JSON; default prints compact summary.

### Security controls

- Passive, read-only acquisition only; no sample submission/upload, sandbox execution, scan submission, exploitation, writes, or comments/votes.
- Triage and Hybrid Analysis adapters implement existing report retrieval only.
- Etugen loot and LeakIX exposure parsers retain metadata only; raw loot values/leak contents/credentials are never stored in observations or provider fields. Driftnet/account and other token fields are filtered.
- Credentials are loaded in-process, never logged/printed/returned; query-param providers never return URLs with query strings; error messages are redacted; structural test confirms no secret leakage.
- No MANTIS, no new dependencies, no persistent bulk datasets/DBs. Temporary cache is TTL-managed.
- Kaspersky FF is credential/endpoint-gated placeholder: raises explicit error and produces `missing_credential` gap; no endpoint guessed. Etugen SQL is read-only SELECT/WITH with keyword/statement validation; no downloads/reads of files.

