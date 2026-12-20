# Capability-Based Routing Matrix (Hermes TI Phase 3C)

Canonical capabilities are planner tags; provider registry entries keep provider-specific capability strings in `scripts/ti_lib/registry.py` and `references/provider-registry.md`. Phase 3C adds 11 CTI/feed/knowledge capabilities plus enterprise feed capability (32 intents, 56 canonical capabilities total).

## Investigation intents and required capabilities

| Intent | Required capabilities | Default outputs |
|---|---|---|
| `ioc_investigation` | `ioc_reputation` | ioc_enrichment_report |
| `bulk_ioc_investigation` | `ioc_reputation` | ioc_enrichment_report, findings_table |
| `malware_analysis` | `file_report`, `malware_hash_lookup`, `sandbox_report_lookup`, `malware_sample_repo`, `detection_engineering`, `ioc_reputation`, `campaign_research`, `attribution_evidence` | malware_analysis_summary, ioc_enrichment_report |
| `infrastructure_investigation` | `infrastructure_search`, `passive_dns`, `whois_domain`, `certificate_search`, `attack_surface`, `leak_exposure`, `url_scan_lookup`, `geography_intel` | infrastructure_map, ioc_enrichment_report |
| `actor_research` | `threat_actor_intel`, `campaign_research`, `threat_news`, `research_archive`, `attribution_evidence`, `ransomware_tracking`, `cti_article_intel` | actor_profile |
| `campaign_research` | `campaign_research`, `threat_actor_intel`, `threat_news`, `research_archive`, `attribution_evidence`, `infrastructure_search`, `passive_dns`, `cti_article_intel` | campaign_assessment |
| `attribution_investigation` | `attribution_evidence`, `threat_actor_intel`, `campaign_research`, `malware_hash_lookup`, `infrastructure_search`, `passive_dns`, `threat_news`, `research_archive` | attribution_assessment |
| `ransomware_investigation` | `ransomware_tracking`, `ransomware_victim_search`, `threat_actor_intel`, `campaign_research`, `leak_exposure`, `threat_news`, `sector_intel`, `geography_intel` | ransomware_assessment |
| `phishing_investigation` | `phishing_url_lookup`, `url_scan_lookup`, `ioc_reputation`, `infrastructure_search`, `passive_dns`, `whois_domain`, `certificate_search`, `threat_news` | phishing_assessment |
| `vulnerability_investigation` | `vulnerability_intel`, `exploit_intel`, `threat_news`, `infrastructure_search`, `attack_surface`, `research_archive`, `commercial_feeds` | vulnerability_assessment |
| `offensive_ai_investigation` | `offensive_ai_intel`, `threat_news`, `research_archive`, `threat_actor_intel`, `campaign_research`, `emerging_threat_intel` | offensive_ai_assessment |
| `geographic_investigation` | `geography_intel`, `threat_news`, `infrastructure_search`, `ransomware_victim_search`, `sector_intel`, `cti_article_intel`, `rss_feed_intel`, `historical_web_intel` | geographic_threat_assessment |
| `sector_investigation` | `sector_intel`, `threat_news`, `ransomware_victim_search`, `campaign_research`, `research_archive`, `emerging_threat_intel`, `cti_article_intel`, `rss_feed_intel` | sector_threat_assessment |
| `emerging_threat_investigation` | `emerging_threat_intel`, `threat_news`, `malware_research`, `research_archive`, `ioc_reputation`, `infrastructure_search`, `vulnerability_intel`, `cti_article_intel`, `rss_feed_intel`, `ioc_feed_intel` | emerging_threat_assessment |
| `threat_hunting` | `ioc_reputation`, `infrastructure_search`, `malware_hash_lookup`, `detection_engineering` | detection_rules, threat_hunting_hypotheses |
| `evidence_validation` | `threat_news`, `research_archive` | evidence_validation_report |
| `repository_research` | `repository_search`, `research_archive`, `threat_news`, `cti_article_intel` | repository_research_findings |
| `social_osint_investigation` | `social_osint`, `threat_news`, `emerging_threat_intel` | social_osint_findings |
| `dfir_enrichment` | `ioc_reputation`, `malware_hash_lookup`, `file_report`, `infrastructure_search`, `passive_dns`, `threat_actor_intel`, `attribution_evidence`, `ransomware_tracking`, `sector_intel` | dfir_enrichment_report, ioc_enrichment_report |
| `open_ended_investigation` | `threat_news`, `research_archive`, `ioc_reputation`, `infrastructure_search`, `threat_actor_intel`, `campaign_research`, `emerging_threat_intel`, `malware_research`, `cti_article_intel`, `rss_feed_intel`, `historical_web_intel` | intelligence_assessment |
| `credential_exposure_investigation` | `credential_exposure_intel`, `infostealer_intel`, `initial_access_broker_intel`, `leak_exposure`, `ransomware_victim_search`, `ioc_reputation`, `threat_actor_intel` | credential_exposure_assessment |
| `supply_chain_investigation` | `supply_chain_intel`, `malicious_package_intel`, `vulnerability_intel`, `repository_search`, `research_archive`, `threat_news` | supply_chain_assessment |
| `financial_crime_investigation` | `financial_crime_intel`, `phishing_url_lookup`, `ransomware_tracking`, `ransomware_victim_search`, `threat_news`, `threat_actor_intel` | financial_crime_assessment |
| `hacktivism_investigation` | `hacktivism_intel`, `social_osint`, `threat_news`, `emerging_threat_intel`, `threat_actor_intel` | hacktivism_assessment |
| `cloud_security_investigation` | `cloud_security_intel`, `infrastructure_search`, `attack_surface`, `vulnerability_intel`, `exploit_intel`, `identity_security_intel`, `leak_exposure`, `vendor_advisory_intel` | cloud_security_assessment |
| `identity_security_investigation` | `identity_security_intel`, `credential_exposure_intel`, `vulnerability_intel`, `exploit_intel`, `infostealer_intel`, `leak_exposure`, `vendor_advisory_intel` | identity_security_assessment |
| `mobile_security_investigation` | `mobile_security_intel`, `vulnerability_intel`, `exploit_intel`, `malware_hash_lookup`, `file_report`, `offensive_ai_intel`, `vendor_advisory_intel` | mobile_security_assessment |
| `ics_ot_investigation` | `ics_ot_intel`, `vulnerability_intel`, `exploit_intel`, `infrastructure_search`, `attack_surface`, `vendor_advisory_intel`, `geography_intel` | ics_ot_assessment |
| `cti_osint_investigation` | `cti_article_intel`, `rss_feed_intel`, `historical_web_intel`, `cti_report_matching`, `threat_news`, `research_archive`, `threat_actor_intel`, `campaign_research`, `repository_search` | cti_osint_assessment, ioc_enrichment_report |
| `ioc_feed_investigation` | `ioc_feed_intel`, `enterprise_feeds`, `ioc_reputation`, `malware_hash_lookup`, `infrastructure_search`, `cti_report_matching`, `threat_news` | ioc_feed_assessment, ioc_enrichment_report |
| `knowledge_research` | `knowledge_lookup`, `attack_knowledge`, `malpedia_intel`, `detection_rule_intel`, `lolbin_intel`, `knowledge_sources`, `detection_engineering`, `research_archive` | knowledge_lookup_report, detection_rules |
| `historical_web_research` | `historical_web_intel`, `research_archive`, `cti_article_intel`, `threat_news`, `cti_report_matching`, `dns_resolution` | historical_research_findings |

## Provider capability tags

| Provider | Planner tags |
|---|---|
| `virustotal` | attribution_evidence, campaign_research, certificate_search, cloud_security_intel, commercial_feeds, detection_engineering, emerging_threat_intel, enterprise_feeds, file_report, geography_intel, identity_security_intel, ioc_feed_intel, ioc_reputation, malware_hash_lookup, malware_research, mobile_security_intel, passive_dns, phishing_url_lookup, sandbox_report_lookup, sector_intel, threat_actor_intel, threat_news, url_scan_lookup, whois_domain |
| `etugen` | attribution_evidence, campaign_research, cloud_security_intel, credential_exposure_intel, emerging_threat_intel, geography_intel, ics_ot_intel, infrastructure_search, ioc_reputation, leak_exposure, malware_research, threat_actor_intel, whois_domain |
| `kaspersky_tip` | attribution_evidence, campaign_research, commercial_feeds, file_report, ioc_reputation, malware_hash_lookup, passive_dns, threat_actor_intel, whois_domain |
| `kaspersky_ff` | commercial_feeds, file_report, ioc_reputation, malware_hash_lookup |
| `threatbook` | campaign_research, commercial_feeds, exploit_intel, file_report, ioc_reputation, malware_hash_lookup, vulnerability_intel |
| `otx` | campaign_research, emerging_threat_intel, ioc_reputation, malware_hash_lookup, malware_research, offensive_ai_intel, passive_dns, threat_actor_intel, threat_news, url_scan_lookup, vulnerability_intel |
| `pulsedive` | campaign_research, emerging_threat_intel, infrastructure_search, ioc_reputation, malware_hash_lookup, phishing_url_lookup, threat_actor_intel, threat_news, url_scan_lookup |
| `abuseipdb` | geography_intel, infrastructure_search, ioc_reputation |
| `shodan` | attack_surface, certificate_search, cloud_security_intel, geography_intel, ics_ot_intel, infrastructure_search, passive_dns |
| `censys` | attack_surface, certificate_search, cloud_security_intel, geography_intel, ics_ot_intel, infrastructure_search, sector_intel |
| `fofa` | attack_surface, certificate_search, cloud_security_intel, geography_intel, ics_ot_intel, infrastructure_search |
| `zoomeye` | attack_surface, certificate_search, cloud_security_intel, exploit_intel, geography_intel, ics_ot_intel, infrastructure_search, vulnerability_intel |
| `netlas` | attack_surface, certificate_search, cloud_security_intel, geography_intel, ics_ot_intel, infrastructure_search, passive_dns, whois_domain |
| `leakix` | attack_surface, cloud_security_intel, credential_exposure_intel, infrastructure_search, leak_exposure, phishing_url_lookup |
| `validin` | attribution_evidence, campaign_research, certificate_search, commercial_feeds, infrastructure_search, passive_dns, threat_actor_intel, whois_domain |
| `urlscan` | attribution_evidence, campaign_research, infrastructure_search, passive_dns, phishing_url_lookup, threat_actor_intel, url_scan_lookup |
| `silentpush` | attack_surface, attribution_evidence, campaign_research, certificate_search, commercial_feeds, infrastructure_search, passive_dns, threat_actor_intel |
| `driftnet` | attack_surface, certificate_search, cloud_security_intel, geography_intel, infrastructure_search, passive_dns, whois_domain |
| `dnsdumpster` | attack_surface, infrastructure_search, passive_dns, whois_domain |
| `malwarebazaar` | detection_engineering, emerging_threat_intel, file_report, malware_hash_lookup, malware_research, malware_sample_repo, mobile_security_intel |
| `threatfox` | attribution_evidence, campaign_research, emerging_threat_intel, ioc_reputation, malware_hash_lookup, malware_research |
| `urlhaus` | emerging_threat_intel, ioc_reputation, malware_research, malware_sample_repo, phishing_url_lookup, url_scan_lookup |
| `yaraify` | detection_engineering, file_report, malware_hash_lookup, malware_sample_repo |
| `triage` | attribution_evidence, file_report, malware_hash_lookup, malware_research, malware_sample_repo, mobile_security_intel, sandbox_report_lookup |
| `hybrid_analysis` | attribution_evidence, file_report, malware_hash_lookup, malware_research, mobile_security_intel, sandbox_report_lookup |
| `malshare` | file_report, malware_hash_lookup, malware_sample_repo |
| `circl_hashlookup` | file_report, malware_hash_lookup |
| `ransomware_live` | attribution_evidence, campaign_research, credential_exposure_intel, emerging_threat_intel, financial_crime_intel, geography_intel, infostealer_intel, initial_access_broker_intel, ransomware_tracking, ransomware_victim_search, sector_intel, threat_actor_intel, threat_news |
| `ransomlook` | campaign_research, financial_crime_intel, geography_intel, ransomware_tracking, ransomware_victim_search, sector_intel, threat_actor_intel |
| `orkl` | attribution_evidence, campaign_research, cti_article_intel, cti_report_matching, geography_intel, malware_research, research_archive, rss_feed_intel, sector_intel, threat_actor_intel, threat_news, vulnerability_intel |
| `cyberbriefing` | cti_article_intel, emerging_threat_intel, exploit_intel, offensive_ai_intel, research_archive, sector_intel, threat_news, vulnerability_intel |
| `malware_news` | cti_article_intel, cti_report_matching, emerging_threat_intel, malware_research, research_archive, rss_feed_intel, threat_news, vulnerability_intel |
| `twitterapi_io` | emerging_threat_intel, offensive_ai_intel, social_osint, threat_news |
| `github` | cti_article_intel, detection_engineering, malware_research, repository_search, research_archive, threat_news |
| `internet_archive` | cti_article_intel, cti_report_matching, geography_intel, historical_web_intel, malware_research, phishing_url_lookup, research_archive, threat_actor_intel, threat_news |
| `rdap` | geography_intel, infrastructure_search, whois_domain |
| `whois` | infrastructure_search, whois_domain |
| `dns` | dns_resolution, infrastructure_search, passive_dns |
| `certspotter` | certificate_search, infrastructure_search |
| `crt_sh` | certificate_search, infrastructure_search |
| `cve_services` | exploit_intel, vulnerability_intel |
| `first_epss` | exploit_intel, vulnerability_intel |
| `cisa_kev` | cloud_security_intel, exploit_intel, ics_ot_intel, identity_security_intel, mobile_security_intel, ransomware_tracking, supply_chain_intel, vendor_advisory_intel, vulnerability_intel |
| `nvd` | cloud_security_intel, exploit_intel, ics_ot_intel, identity_security_intel, mobile_security_intel, supply_chain_intel, vendor_advisory_intel, vulnerability_intel |
| `osv` | malicious_package_intel, repository_search, supply_chain_intel, vulnerability_intel |
| `ghsa` | malicious_package_intel, repository_search, supply_chain_intel, vulnerability_intel |
| `openssf_malicious` | malicious_package_intel, supply_chain_intel, vulnerability_intel |
| `msrc` | cloud_security_intel, exploit_intel, ics_ot_intel, identity_security_intel, mobile_security_intel, vendor_advisory_intel, vulnerability_intel |
| `openphish` | credential_exposure_intel, financial_crime_intel, phishing_url_lookup |
| `phishtank` | credential_exposure_intel, financial_crime_intel, phishing_url_lookup |
| `offensive_ai_intel` | campaign_research, cti_article_intel, cti_report_matching, emerging_threat_intel, geography_intel, hacktivism_intel, ioc_feed_intel, malware_research, offensive_ai_intel, research_archive, rss_feed_intel, sector_intel, threat_actor_intel, threat_news |
| `telegram_public` | emerging_threat_intel, financial_crime_intel, hacktivism_intel, initial_access_broker_intel, social_osint, threat_news |
| `discord_authorized` | emerging_threat_intel, hacktivism_intel, initial_access_broker_intel, social_osint, threat_news |
| `feed` | cti_article_intel, cti_report_matching, emerging_threat_intel, research_archive, rss_feed_intel, threat_news, vulnerability_intel |
| `article` | campaign_research, cti_article_intel, cti_report_matching, malware_research, research_archive, threat_actor_intel, threat_news, vulnerability_intel |
| `ioc_feed` | ioc_feed_intel, ioc_reputation, threat_news |
| `knowledge` | attack_knowledge, detection_engineering, detection_rule_intel, knowledge_lookup, knowledge_sources, lolbin_intel, malpedia_intel, malware_research, research_archive, threat_actor_intel |

## Profiles

- **quick**: Fast triage: top providers per capability, single-page/short-timeout budget; deferred providers remain explicit. (providers_per_capability=2, max_pages=1, max_bytes=500000)
- **standard**: Balanced investigation: broad complementary provider coverage, bounded pagination and standard budgets. (providers_per_capability=6, max_pages=3, max_bytes=1500000)
- **deep**: Exhaustive research: all applicable verified providers and deeper pagination/budgets; no silent drops. (providers_per_capability=999, max_pages=10, max_bytes=3000000)

Routing notes:
- Providers are complementary; no single fallback provider replaces another. A verified provider with a capability is selected alongside others; unavailable/blocked providers are preserved as explicit gaps.
- Entity-typed operations are not auto-selected for query-only plans; explicit operation specs can still request them.
- CTI article/feed/archive/knowledge capabilities are capped per profile; discovery of unknown/new sources is via Hermes `web_search`/`web_extract` (external tools in plans), then generic trusted feed/article adapters with explicit URLs/presets.
- Large machine-readable feeds/knowledge sources are bounded and filtered before observations return; incomplete results are marked partial/output_capped with gaps (truncated_response, incomplete_pagination, permission_restriction, quota_exhaustion, missing_credential, unsupported_capability, capability_mismatch).
