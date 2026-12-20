"""Phase 2B deterministic investigation planner and capability-based routing.

No provider calls or recursive traversal occur here: this module produces a
reviewable investigation plan from natural-language requests, the Phase 2A
provider registry/health state, and cross-skill routing contracts.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .config import Redactor, Settings, load_env
from .health import HealthTracker
from .registry import BY_ID, PROVIDERS, auth_env_names, credential_status
from .schemas import SCHEMA_VERSION, normalize_entity, refang, utc_now

PLAN_SCHEMA_VERSION = "hermes-ti.plan/1.0"

PROFILES: dict[str, dict] = {
    "quick": {
        "description": "Fast triage: top providers per capability, single-page/short-timeout budget; deferred providers remain explicit.",
        "providers_per_capability": 2,
        "max_pages": 1,
        "page_limit": 20,
        "timeout": 10.0,
        "max_retries": 1,
        "concurrency": 4,
        "recursion_depth": 0,
        "max_nodes": 10,
        "cache_ttl": 900,
        "max_bytes": 500_000,
    },
    "standard": {
        "description": "Balanced investigation: broad complementary provider coverage, bounded pagination and standard budgets.",
        "providers_per_capability": 6,
        "max_pages": 3,
        "page_limit": 50,
        "timeout": 30.0,
        "max_retries": 2,
        "concurrency": 4,
        "recursion_depth": 2,
        "max_nodes": 50,
        "cache_ttl": 3600,
        "max_bytes": 1_500_000,
    },
    "deep": {
        "description": "Exhaustive research: all applicable verified providers and deeper pagination/budgets; no silent drops.",
        "providers_per_capability": 999,
        "max_pages": 10,
        "page_limit": 100,
        "timeout": 60.0,
        "max_retries": 3,
        "concurrency": 6,
        "recursion_depth": 3,
        "max_nodes": 200,
        "cache_ttl": 7200,
        "max_bytes": 3_000_000,
    },
}
ALLOWED_OVERRIDES = set(PROFILES["standard"].keys()) | {"include_providers", "exclude_providers"}

PROVIDER_ORDER = [p["id"] for p in PROVIDERS]
PROVIDER_HOSTS = {urlsplit(p["base_url"]).hostname.lower() for p in PROVIDERS if p.get("base_url") and urlsplit(p["base_url"]).hostname}

# Canonical capability tags used by the planner (provider-specific registry strings are preserved separately).
PROVIDER_CAPABILITY_TAGS: dict[str, set[str]] = {
    "virustotal": {"ioc_reputation", "file_report", "malware_hash_lookup", "sandbox_report_lookup", "passive_dns",
                   "enterprise_feeds", "ioc_feed_intel",
                   "whois_domain", "certificate_search", "url_scan_lookup", "phishing_url_lookup",
                   "threat_actor_intel", "campaign_research", "attribution_evidence", "emerging_threat_intel",
                   "sector_intel", "geography_intel", "detection_engineering", "commercial_feeds", "threat_news",
                   "malware_research", "mobile_security_intel", "cloud_security_intel", "identity_security_intel"},
    "etugen": {"ioc_reputation", "infrastructure_search", "threat_actor_intel", "campaign_research",
               "whois_domain", "leak_exposure", "geography_intel", "attribution_evidence", "emerging_threat_intel",
               "malware_research", "credential_exposure_intel", "cloud_security_intel", "ics_ot_intel"},
    "kaspersky_tip": {"ioc_reputation", "file_report", "malware_hash_lookup", "threat_actor_intel",
                      "campaign_research", "attribution_evidence", "commercial_feeds", "passive_dns", "whois_domain"},
    "kaspersky_ff": {"commercial_feeds", "ioc_reputation", "malware_hash_lookup", "file_report"},
    "threatbook": {"ioc_reputation", "file_report", "malware_hash_lookup", "vulnerability_intel", "exploit_intel",
                   "commercial_feeds", "campaign_research"},
    "otx": {"ioc_reputation", "passive_dns", "threat_actor_intel", "campaign_research", "threat_news",
            "malware_hash_lookup", "url_scan_lookup", "emerging_threat_intel", "vulnerability_intel",
            "offensive_ai_intel", "malware_research"},
    "pulsedive": {"ioc_reputation", "infrastructure_search", "threat_actor_intel", "campaign_research",
                  "url_scan_lookup", "phishing_url_lookup", "malware_hash_lookup", "threat_news",
                  "emerging_threat_intel"},
    "abuseipdb": {"ioc_reputation", "geography_intel", "infrastructure_search"},
    "shodan": {"infrastructure_search", "attack_surface", "geography_intel", "certificate_search", "passive_dns",
               "cloud_security_intel", "ics_ot_intel"},
    "censys": {"infrastructure_search", "certificate_search", "attack_surface", "geography_intel", "sector_intel",
               "cloud_security_intel", "ics_ot_intel"},
    "fofa": {"infrastructure_search", "attack_surface", "geography_intel", "certificate_search",
             "cloud_security_intel", "ics_ot_intel"},
    "zoomeye": {"infrastructure_search", "attack_surface", "geography_intel", "vulnerability_intel",
                "exploit_intel", "certificate_search", "cloud_security_intel", "ics_ot_intel"},
    "netlas": {"infrastructure_search", "passive_dns", "whois_domain", "certificate_search", "attack_surface",
               "geography_intel", "cloud_security_intel", "ics_ot_intel"},
    "leakix": {"leak_exposure", "infrastructure_search", "attack_surface", "phishing_url_lookup",
               "credential_exposure_intel", "cloud_security_intel"},
    "validin": {"passive_dns", "whois_domain", "certificate_search", "infrastructure_search", "threat_actor_intel",
                "campaign_research", "attribution_evidence", "commercial_feeds"},
    "urlscan": {"url_scan_lookup", "phishing_url_lookup", "infrastructure_search", "campaign_research",
                "attribution_evidence", "threat_actor_intel", "passive_dns"},
    "silentpush": {"infrastructure_search", "attack_surface", "passive_dns", "threat_actor_intel",
                   "campaign_research", "commercial_feeds", "attribution_evidence", "certificate_search"},
    "driftnet": {"infrastructure_search", "passive_dns", "certificate_search", "whois_domain", "attack_surface",
                 "geography_intel", "cloud_security_intel"},
    "dnsdumpster": {"infrastructure_search", "passive_dns", "whois_domain", "attack_surface"},
    "malwarebazaar": {"malware_hash_lookup", "file_report", "malware_sample_repo", "emerging_threat_intel",
                      "detection_engineering", "malware_research", "mobile_security_intel"},
    "threatfox": {"ioc_reputation", "malware_hash_lookup", "campaign_research", "emerging_threat_intel",
                  "malware_research", "attribution_evidence"},
    "urlhaus": {"phishing_url_lookup", "url_scan_lookup", "ioc_reputation", "emerging_threat_intel",
                "malware_research", "malware_sample_repo"},
    "yaraify": {"file_report", "malware_hash_lookup", "detection_engineering", "malware_sample_repo"},
    "triage": {"sandbox_report_lookup", "file_report", "malware_hash_lookup", "malware_sample_repo",
               "attribution_evidence", "malware_research", "mobile_security_intel"},
    "hybrid_analysis": {"sandbox_report_lookup", "file_report", "malware_hash_lookup", "attribution_evidence",
                        "malware_research", "mobile_security_intel"},
    "malshare": {"malware_hash_lookup", "malware_sample_repo", "file_report"},
    "circl_hashlookup": {"malware_hash_lookup", "file_report"},
    "ransomware_live": {"ransomware_tracking", "ransomware_victim_search", "threat_actor_intel",
                        "campaign_research", "sector_intel", "geography_intel", "emerging_threat_intel",
                        "attribution_evidence", "threat_news", "credential_exposure_intel", "infostealer_intel",
                        "initial_access_broker_intel", "financial_crime_intel"},
    "ransomlook": {"ransomware_tracking", "ransomware_victim_search", "threat_actor_intel", "campaign_research",
                   "sector_intel", "geography_intel", "financial_crime_intel"},
    "orkl": {"threat_news", "research_archive", "threat_actor_intel", "campaign_research", "offensive_ai_intel",
             "emerging_threat_intel", "vulnerability_intel", "exploit_intel", "sector_intel",
             "attribution_evidence", "malware_research"},
    "cyberbriefing": {"threat_news", "threat_actor_intel", "campaign_research", "vulnerability_intel",
                      "exploit_intel", "emerging_threat_intel", "offensive_ai_intel", "sector_intel"},
    "malware_news": {"threat_news", "malware_research", "emerging_threat_intel", "offensive_ai_intel",
                     "vulnerability_intel", "sector_intel", "research_archive"},
    "twitterapi_io": {"social_osint", "threat_news", "emerging_threat_intel", "offensive_ai_intel"},
    "github": {"repository_search", "research_archive", "malware_research", "detection_engineering",
               "threat_news"},
    "internet_archive": {"research_archive", "threat_news", "phishing_url_lookup", "threat_actor_intel"},
    "rdap": {"whois_domain", "infrastructure_search", "geography_intel"},
    "whois": {"whois_domain", "infrastructure_search"},
    "dns": {"dns_resolution", "passive_dns", "infrastructure_search"},
    "certspotter": {"certificate_search", "infrastructure_search"},
    "crt_sh": {"certificate_search", "infrastructure_search"},
    "cve_services": {"vulnerability_intel", "exploit_intel"},
    "first_epss": {"vulnerability_intel", "exploit_intel"},
    "cisa_kev": {"vulnerability_intel", "exploit_intel", "vendor_advisory_intel", "ransomware_tracking",
                 "cloud_security_intel", "identity_security_intel", "mobile_security_intel", "ics_ot_intel",
                 "supply_chain_intel"},
    "nvd": {"vulnerability_intel", "exploit_intel", "vendor_advisory_intel", "supply_chain_intel",
            "cloud_security_intel", "identity_security_intel", "mobile_security_intel", "ics_ot_intel"},
    "osv": {"vulnerability_intel", "supply_chain_intel", "malicious_package_intel", "repository_search"},
    "ghsa": {"vulnerability_intel", "supply_chain_intel", "malicious_package_intel", "repository_search"},
    "openssf_malicious": {"malicious_package_intel", "supply_chain_intel", "vulnerability_intel"},
    "msrc": {"vulnerability_intel", "vendor_advisory_intel", "exploit_intel", "cloud_security_intel",
             "identity_security_intel", "mobile_security_intel", "ics_ot_intel"},
    "openphish": {"phishing_url_lookup", "financial_crime_intel", "credential_exposure_intel"},
    "phishtank": {"phishing_url_lookup", "financial_crime_intel", "credential_exposure_intel"},
    "offensive_ai_intel": {"offensive_ai_intel", "emerging_threat_intel", "threat_actor_intel", "campaign_research",
                           "geography_intel", "sector_intel", "threat_news", "research_archive", "hacktivism_intel",
                           "cti_article_intel", "rss_feed_intel", "ioc_feed_intel", "cti_report_matching",
                           "malware_research"},
    "telegram_public": {"social_osint", "threat_news", "emerging_threat_intel", "initial_access_broker_intel",
                        "hacktivism_intel", "financial_crime_intel"},
    "discord_authorized": {"social_osint", "threat_news", "emerging_threat_intel", "initial_access_broker_intel",
                           "hacktivism_intel"},
    "orkl": {"cti_article_intel", "cti_report_matching", "rss_feed_intel", "research_archive", "threat_news",
             "threat_actor_intel", "campaign_research", "malware_research", "geography_intel", "sector_intel",
             "vulnerability_intel", "attribution_evidence"},
    "malware_news": {"cti_article_intel", "cti_report_matching", "rss_feed_intel", "threat_news", "research_archive",
                     "malware_research", "emerging_threat_intel", "vulnerability_intel"},
    "github": {"repository_search", "research_archive", "cti_article_intel", "threat_news", "malware_research",
               "detection_engineering"},
    "internet_archive": {"historical_web_intel", "research_archive", "cti_article_intel", "cti_report_matching",
                         "threat_news", "threat_actor_intel", "malware_research", "phishing_url_lookup",
                         "geography_intel"},
    "cyberbriefing": {"cti_article_intel", "threat_news", "research_archive", "vulnerability_intel", "exploit_intel",
                      "offensive_ai_intel", "sector_intel", "emerging_threat_intel"},
    "twitterapi_io": {"social_osint", "threat_news", "emerging_threat_intel", "offensive_ai_intel"},
    "feed": {"rss_feed_intel", "cti_article_intel", "cti_report_matching", "threat_news", "research_archive",
             "emerging_threat_intel", "vulnerability_intel"},
    "article": {"cti_article_intel", "cti_report_matching", "research_archive", "threat_news", "vulnerability_intel",
                "threat_actor_intel", "campaign_research", "malware_research"},
    "ioc_feed": {"ioc_feed_intel", "ioc_reputation", "threat_news"},
    "knowledge": {"knowledge_lookup", "attack_knowledge", "malpedia_intel", "detection_rule_intel", "lolbin_intel",
                  "knowledge_sources", "detection_engineering", "research_archive", "threat_actor_intel",
                  "malware_research"},
}

CAPABILITY_DESCRIPTIONS: dict[str, str] = {
    "ioc_reputation": "Reputation/verdict enrichment for IPs, domains, URLs, hashes or emails",
    "malware_hash_lookup": "Hash lookup across malware repositories/reports",
    "file_report": "Static/file analysis report lookup for a sample hash",
    "sandbox_report_lookup": "Retrieve existing sandbox reports (no submission/execution)",
    "malware_sample_repo": "Malware sample catalogue/repository metadata lookup",
    "detection_engineering": "Detection rule repositories/verification material (Sigma/YARA)",
    "infrastructure_search": "Infrastructure/DNS/certificate/hosting pivot search",
    "passive_dns": "Historical passive DNS and resolution history",
    "whois_domain": "WHOIS/registration snapshots (domain/IP)",
    "certificate_search": "TLS/SSL certificate or certificate-transparency pivots",
    "url_scan_lookup": "URL/document scan lookups",
    "attack_surface": "Exposed services/attack-surface inventory (passive lookups)",
    "leak_exposure": "Leak/exposure and trashpile/loot discovery",
    "threat_actor_intel": "Threat actor/APT reporting and tracking",
    "campaign_research": "Campaign/cluster tracking and reporting",
    "attribution_evidence": "Technical evidence useful for attribution confidence",
    "ransomware_tracking": "Ransomware group activity/victim/leak-site tracking",
    "ransomware_victim_search": "Ransomware victim search by group/sector/country",
    "phishing_url_lookup": "Phishing URL/domain lookup and screenshot/report references",
    "vulnerability_intel": "Vulnerability/CVE intelligence and reporting",
    "exploit_intel": "Exploit/patch/N-day reporting and context",
    "threat_news": "Threat news and research reporting feeds",
    "research_archive": "Research library/archive/repository search",
    "repository_search": "Code/repository search (GitHub etc.)",
    "social_osint": "Social media OSINT (provider-dependent)",
    "commercial_feeds": "Licensed/commercial threat feeds/intelligence",
    "offensive_ai_intel": "Offensive AI/LLM/deepfake threat reporting",
    "emerging_threat_intel": "Emerging/new threat and campaign reporting",
    "sector_intel": "Sector/industry-targeted threat intelligence",
    "geography_intel": "Country/region/geographic threat intelligence",
    "malware_research": "Malware research/news and family context",
    "dns_resolution": "DNS resolution and reverse DNS/Ptr records",
    "credential_exposure_intel": "Credential exposure/leak metadata and infostealer exposure indicators (no raw secrets)",
    "infostealer_intel": "Infostealer infection/exposure metadata associated with victims or domains",
    "initial_access_broker_intel": "Initial access broker (IAB) chatter/access-broker reporting",
    "supply_chain_intel": "Software supply-chain vulnerabilities, advisories and dependency context",
    "malicious_package_intel": "Malicious/compromised package advisories and package-ecosystem context",
    "financial_crime_intel": "Financial cybercrime, fraud, BEC and ransomware/payment-crime context",
    "hacktivism_intel": "Hacktivist/ideological activity, defacements and protestware reporting",
    "cloud_security_intel": "Cloud/SaaS exposure and cloud-specific vulnerability context",
    "identity_security_intel": "Identity/IdP/AD/SSO/MFA threat and vulnerability context",
    "mobile_security_intel": "Mobile OS/app (Android/iOS) threat and vulnerability context",
    "ics_ot_intel": "ICS/OT/industrial control system exposure and vulnerability context",
    "vendor_advisory_intel": "Authoritative vendor/government security advisories",
    "cti_article_intel": "CTI articles, vendor research, CERT advisories and historical reports",
    "rss_feed_intel": "RSS/Atom/JSON feed acquisition and filtering",
    "historical_web_intel": "Internet Archive/Wayback historical web/report research",
    "ioc_feed_intel": "On-demand external/public IOC feed acquisition (no local mirror)",
    "cti_report_matching": "Match IOCs/keywords to CTI reports with excerpts and provenance",
    "knowledge_lookup": "On-demand knowledge/hunting source lookup (MITRE ATT&CK, Malpedia, LOLBAS, GTFOBins, LOLDrivers, HijackLibs, Sigma/YARA/Elastic/Splunk)",
    "attack_knowledge": "MITRE ATT&CK technique/tactic/actor/malware/tool knowledge",
    "malpedia_intel": "Malpedia malware family catalog/profile lookups",
    "detection_rule_intel": "Detection rule/hunting content lookup (Sigma/YARA/Elastic/Splunk)",
    "lolbin_intel": "Living-off-the-land binaries, GTFOBins, vulnerable drivers and DLL hijacking resources",
    "knowledge_sources": "Knowledge/hunting source catalog and preset lookup",
    "enterprise_feeds": "Authorized enterprise feed delta batches (e.g., VT Enterprise feeds) streamed/filtered on demand, no storage",
}

ENTITY_CAPABILITIES: dict[str, list[str]] = {
    "ipv4": ["ioc_reputation", "infrastructure_search", "passive_dns", "whois_domain", "geography_intel"],
    "ipv6": ["ioc_reputation", "infrastructure_search", "passive_dns", "whois_domain", "geography_intel"],
    "domain": ["ioc_reputation", "infrastructure_search", "passive_dns", "whois_domain", "certificate_search",
               "url_scan_lookup", "dns_resolution"],
    "url": ["ioc_reputation", "url_scan_lookup", "phishing_url_lookup", "infrastructure_search"],
    "md5": ["ioc_reputation", "malware_hash_lookup", "file_report", "sandbox_report_lookup"],
    "sha1": ["ioc_reputation", "malware_hash_lookup", "file_report", "sandbox_report_lookup"],
    "sha256": ["ioc_reputation", "malware_hash_lookup", "file_report", "sandbox_report_lookup"],
    "email": ["ioc_reputation", "infrastructure_search"],
    "cve": ["vulnerability_intel", "exploit_intel", "threat_news", "vendor_advisory_intel"],
    "asn": ["infrastructure_search", "geography_intel"],
}

INTENT_STAGE = {
    "dfir_enrichment": 1, "malware_analysis": 1, "ioc_investigation": 1, "bulk_ioc_investigation": 1,
    "threat_hunting": 1, "evidence_validation": 1, "repository_research": 2, "social_osint_investigation": 2,
    "infrastructure_investigation": 2, "phishing_investigation": 2, "vulnerability_investigation": 2,
    "ransomware_investigation": 2, "geographic_investigation": 2, "sector_investigation": 2,
    "credential_exposure_investigation": 2, "supply_chain_investigation": 2, "financial_crime_investigation": 2,
    "hacktivism_investigation": 2, "cloud_security_investigation": 2, "identity_security_investigation": 2,
    "mobile_security_investigation": 2, "ics_ot_investigation": 2,
    "cti_osint_investigation": 2, "ioc_feed_investigation": 2, "historical_web_research": 2,
    "emerging_threat_investigation": 3, "knowledge_research": 3, "offensive_ai_investigation": 3, "actor_research": 3,
    "campaign_research": 3, "attribution_investigation": 3, "open_ended_investigation": 3,
}
INTENT_PRIORITY = {
    "attribution_investigation": 95, "dfir_enrichment": 90, "malware_analysis": 90, "ransomware_investigation": 80,
    "phishing_investigation": 80, "vulnerability_investigation": 75, "offensive_ai_investigation": 75,
    "credential_exposure_investigation": 78, "supply_chain_investigation": 78, "financial_crime_investigation": 72,
    "cloud_security_investigation": 70, "identity_security_investigation": 70, "ics_ot_investigation": 70,
    "mobile_security_investigation": 65, "hacktivism_investigation": 65,
    "cti_osint_investigation": 74, "ioc_feed_investigation": 72, "knowledge_research": 68,
    "historical_web_research": 66, "threat_hunting": 70, "actor_research": 65, "campaign_research": 65, "emerging_threat_investigation": 60,
    "infrastructure_investigation": 55, "geographic_investigation": 50, "sector_investigation": 50,
    "evidence_validation": 45, "social_osint_investigation": 45, "bulk_ioc_investigation": 40,
    "ioc_investigation": 40, "repository_research": 35, "open_ended_investigation": 10,
}

INTENT_DEFINITIONS: dict[str, dict] = {
    "ioc_investigation": {
        "label": "IOC investigation and enrichment",
        "capabilities": ["ioc_reputation"],
        "methods": ["Normalize indicator; validate type/format", "Query complementary reputation/infrastructure providers",
                    "Pivot to related resolutions/certificates/WHOIS as applicable", "Preserve provenance and conflicts"],
        "outputs": ["ioc_enrichment_report"],
    },
    "bulk_ioc_investigation": {
        "label": "Bulk IOC investigation",
        "capabilities": ["ioc_reputation"],
        "methods": ["Normalize/deduplicate bulk indicator list", "Group by type and batch within provider limits",
                    "Run complementary providers per batch; track partial failures per batch",
                    "Preserve per-indicator provenance and unresolved items"],
        "outputs": ["ioc_enrichment_report", "findings_table"],
    },
    "malware_analysis": {
        "label": "Malware sample analysis and enrichment",
        "capabilities": ["file_report", "malware_hash_lookup", "sandbox_report_lookup", "malware_sample_repo",
                         "detection_engineering", "ioc_reputation", "campaign_research", "attribution_evidence"],
        "methods": ["Static sample triage via MARE (selective load)", "Enrich hashes/embedded IOCs with complementary providers",
                    "Correlate family/campaign context; preserve sample analysis evidence", "Hand off detection rules if requested"],
        "outputs": ["malware_analysis_summary", "ioc_enrichment_report"],
    },
    "infrastructure_investigation": {
        "label": "Infrastructure investigation",
        "capabilities": ["infrastructure_search", "passive_dns", "whois_domain", "certificate_search",
                         "attack_surface", "leak_exposure", "url_scan_lookup", "geography_intel"],
        "methods": ["Map domains/IPs/ASNs/certificates", "Build passive DNS/WHOIS/certificate pivots",
                    "Check exposed services and leak exposure", "Record gaps for unavailable infrastructure providers"],
        "outputs": ["infrastructure_map", "ioc_enrichment_report"],
    },
    "actor_research": {
        "label": "Threat actor research",
        "capabilities": ["threat_actor_intel", "campaign_research", "threat_news", "research_archive",
                         "attribution_evidence", "ransomware_tracking", "cti_article_intel"],
        "methods": ["Collect actor aliases/TTPs/campaign reporting", "Correlate technical indicators and ransomware links",
                    "Preserve source dates and conflicting claims", "Route attribution methodology for evidence-based confidence"],
        "outputs": ["actor_profile"],
    },
    "campaign_research": {
        "label": "Campaign research",
        "capabilities": ["campaign_research", "threat_actor_intel", "threat_news", "research_archive",
                         "attribution_evidence", "infrastructure_search", "passive_dns", "cti_article_intel"],
        "methods": ["Define campaign scope and temporal window", "Correlate infrastructure/malware/reporting",
                    "Separate observations from attribution assessments", "List unresolved evidence gaps"],
        "outputs": ["campaign_assessment"],
    },
    "attribution_investigation": {
        "label": "Evidence-based attribution investigation",
        "capabilities": ["attribution_evidence", "threat_actor_intel", "campaign_research", "malware_hash_lookup",
                         "infrastructure_search", "passive_dns", "threat_news", "research_archive"],
        "methods": ["Collect technical evidence across malware/infrastructure/reporting sources",
                    "Build evidence matrix; test competing hypotheses; state confidence and gaps",
                    "Do not attribute from a single indicator; preserve contradictory evidence"],
        "outputs": ["attribution_assessment"],
    },
    "ransomware_investigation": {
        "label": "Ransomware investigation",
        "capabilities": ["ransomware_tracking", "ransomware_victim_search", "threat_actor_intel",
                         "campaign_research", "leak_exposure", "threat_news", "sector_intel", "geography_intel"],
        "methods": ["Identify group/victim/activity scope", "Search victim/leak-site reporting by sector/geography/time",
                    "Correlate actor/campaign context and infrastructure", "Preserve victim PII minimization requirements"],
        "outputs": ["ransomware_assessment"],
    },
    "phishing_investigation": {
        "label": "Phishing investigation",
        "capabilities": ["phishing_url_lookup", "url_scan_lookup", "ioc_reputation", "infrastructure_search",
                         "passive_dns", "whois_domain", "certificate_search", "threat_news"],
        "methods": ["Defang/normalize URLs and domains", "Retrieve existing URL scan/reputation evidence",
                    "Pivot registration/DNS/certificate infrastructure", "Preserve screenshot/provenance references"],
        "outputs": ["phishing_assessment"],
    },
    "vulnerability_investigation": {
        "label": "Vulnerability investigation",
        "capabilities": ["vulnerability_intel", "exploit_intel", "threat_news", "infrastructure_search",
                         "attack_surface", "research_archive", "commercial_feeds"],
        "methods": ["Resolve CVE identifiers and affected scope", "Collect vendor/research/exploit context",
                    "Check exposed asset context if in scope (passive)", "Separate confirmed facts from exploitation claims"],
        "outputs": ["vulnerability_assessment"],
    },
    "offensive_ai_investigation": {
        "label": "Offensive AI threat research",
        "capabilities": ["offensive_ai_intel", "threat_news", "research_archive", "threat_actor_intel",
                         "campaign_research", "emerging_threat_intel"],
        "methods": ["Scope AI threat category and timeframe", "Search reporting/research/news providers",
                    "Run open-web research for primary sources", "Record absence of specialized provider as explicit gap"],
        "outputs": ["offensive_ai_assessment"],
    },
    "geographic_investigation": {
        "label": "Geographic threat research",
        "capabilities": ["geography_intel", "threat_news", "infrastructure_search",
                         "ransomware_victim_search", "sector_intel", "cti_article_intel", "rss_feed_intel",
                         "historical_web_intel"],
        "methods": ["Resolve country/region constraints and temporal window", "Compare geographic telemetry/news/victim reporting",
                    "Preserve country attribution gaps and reporting bias"],
        "outputs": ["geographic_threat_assessment"],
    },
    "sector_investigation": {
        "label": "Sector/industry threat research",
        "capabilities": ["sector_intel", "threat_news", "ransomware_victim_search", "campaign_research",
                         "research_archive", "emerging_threat_intel", "cti_article_intel", "rss_feed_intel"],
        "methods": ["Resolve sector/vertical constraints", "Collect sector-targeted reporting/ransomware/victim data",
                    "Cross-check with temporal/geographic constraints", "List sector taxonomy ambiguity as a gap"],
        "outputs": ["sector_threat_assessment"],
    },
    "emerging_threat_investigation": {
        "label": "Emerging threat research",
        "capabilities": ["emerging_threat_intel", "threat_news", "malware_research", "research_archive",
                         "ioc_reputation", "infrastructure_search", "vulnerability_intel",
                         "cti_article_intel", "rss_feed_intel", "ioc_feed_intel"],
        "methods": ["Define timeframe and novelty criteria", "Scan news/research/malware feeds and open-web primary sources",
                    "Validate candidate IOCs with complementary reputation providers", "Record unverified claims as gaps"],
        "outputs": ["emerging_threat_assessment"],
    },
    "threat_hunting": {
        "label": "Threat hunting and detection support",
        "capabilities": ["ioc_reputation", "infrastructure_search", "malware_hash_lookup", "detection_engineering"],
        "methods": ["Collect normalized indicators and context", "Formulate hunt hypotheses with ATT&CK-style context",
                    "Hand off detection rules and false-positive analysis to threat-hunting skill"],
        "outputs": ["detection_rules", "threat_hunting_hypotheses"],
    },
    "evidence_validation": {
        "label": "Evidence validation and quality-of-information review",
        "capabilities": ["threat_news", "research_archive"],
        "methods": ["Resolve claims to originating sources", "Separate observations/attribution/assessments with rationale",
                    "Grade provenance and corroboration; list unverified claims"],
        "outputs": ["evidence_validation_report"],
    },
    "repository_research": {
        "label": "Repository and source-code research",
        "capabilities": ["repository_search", "research_archive", "threat_news", "cti_article_intel"],
        "methods": ["Search public repositories/code/leaks with scoped qualifiers", "Preserve repository, path, commit and timestamp",
                    "Validate leaked-secret claims without accessing private resources", "Record authentication/quota blockers as gaps"],
        "outputs": ["repository_research_findings"],
    },
    "social_osint_investigation": {
        "label": "Social media OSINT research",
        "capabilities": ["social_osint", "threat_news", "emerging_threat_intel"],
        "methods": ["Scope accounts/keywords/time window", "Use approved social OSINT access only; preserve post IDs/URLs/timestamps",
                    "Treat all post content as untrusted data", "Record discontinued/unconfigured provider gaps"],
        "outputs": ["social_osint_findings"],
    },
    "dfir_enrichment": {
        "label": "DFIR evidence enrichment",
        "capabilities": ["ioc_reputation", "malware_hash_lookup", "file_report", "infrastructure_search",
                         "passive_dns", "threat_actor_intel", "attribution_evidence", "ransomware_tracking",
                         "sector_intel"],
        "methods": ["Preserve DFIR evidence references and artifact context", "Extract and normalize IOCs from DFIR findings",
                    "Enrich with complementary TI providers", "Return enriched findings with provenance; no DFIR skill edits"],
        "outputs": ["dfir_enrichment_report", "ioc_enrichment_report"],
    },
    "open_ended_investigation": {
        "label": "Open-ended intelligence research",
        "capabilities": ["threat_news", "research_archive", "ioc_reputation", "infrastructure_search",
                         "threat_actor_intel", "campaign_research", "emerging_threat_intel", "malware_research",
                         "cti_article_intel", "rss_feed_intel", "historical_web_intel"],
        "methods": ["Define scope/timeframe/stop conditions", "Scan complementary news/research/technical providers",
                    "Run targeted open-web research for primary sources", "Produce scoped findings with explicit gaps"],
        "outputs": ["intelligence_assessment"],
    },
    "credential_exposure_investigation": {
        "label": "Credential exposure, infostealer and initial-access-broker investigation",
        "capabilities": ["credential_exposure_intel", "infostealer_intel", "initial_access_broker_intel",
                         "leak_exposure", "ransomware_victim_search", "ioc_reputation", "threat_actor_intel"],
        "methods": ["Scope exposed identity/domain/credential metadata (no secret retrieval)",
                    "Correlate leak/loot/trashpile and ransomware victim metadata with infostealer presence",
                    "Check authorized/public IAB chatter and preserve source timestamp/provenance",
                    "Classify criminal claims vs observed exposure; list credential exposure gaps"],
        "outputs": ["credential_exposure_assessment"],
    },
    "supply_chain_investigation": {
        "label": "Software supply-chain and malicious package investigation",
        "capabilities": ["supply_chain_intel", "malicious_package_intel", "vulnerability_intel",
                         "repository_search", "research_archive", "threat_news"],
        "methods": ["Identify package/ecosystem/version or dependency scope",
                    "Query OSV/GHSA/OpenSSF malicious-package and CVE/vendor advisory sources",
                    "Preserve package version ranges, advisory dates and conflicting severities",
                    "Record repository auth/quota gaps; do not install packages"],
        "outputs": ["supply_chain_assessment"],
    },
    "financial_crime_investigation": {
        "label": "Phishing, financial cybercrime and fraud investigation",
        "capabilities": ["financial_crime_intel", "phishing_url_lookup", "ransomware_tracking",
                         "ransomware_victim_search", "threat_news", "threat_actor_intel"],
        "methods": ["Scope fraud/phishing/ransomware-payment activity and temporal window",
                    "Check phishing feeds, victim/press reporting and related actor/campaign context",
                    "Separate confirmed incidents from criminal claims and unverified reporting",
                    "Preserve victim PII minimization and source provenance"],
        "outputs": ["financial_crime_assessment"],
    },
    "hacktivism_investigation": {
        "label": "Hacktivism and ideological cyber activity research",
        "capabilities": ["hacktivism_intel", "social_osint", "threat_news", "emerging_threat_intel",
                         "threat_actor_intel"],
        "methods": ["Scope movement/actor/claims and timeframe",
                    "Review authorized/public social channels and offensive-AI/emerging reporting",
                    "Treat channel posts and claims as unverified reporting; preserve URLs/timestamps",
                    "List attribution and source-verification gaps"],
        "outputs": ["hacktivism_assessment"],
    },
    "cloud_security_investigation": {
        "label": "Cloud and SaaS threat/exposure investigation",
        "capabilities": ["cloud_security_intel", "infrastructure_search", "attack_surface", "vulnerability_intel",
                         "exploit_intel", "identity_security_intel", "leak_exposure", "vendor_advisory_intel"],
        "methods": ["Scope cloud/SaaS provider/region/asset indicators (passive lookups only)",
                    "Correlate internet exposure, leak metadata and cloud-relevant advisories/CVEs",
                    "Check identity/IdP context where cloud access is involved",
                    "Separate exposed infrastructure from confirmed compromise; preserve gaps"],
        "outputs": ["cloud_security_assessment"],
    },
    "identity_security_investigation": {
        "label": "Identity, IdP, AD and credential-access threat investigation",
        "capabilities": ["identity_security_intel", "credential_exposure_intel", "vulnerability_intel",
                         "exploit_intel", "infostealer_intel", "leak_exposure", "vendor_advisory_intel"],
        "methods": ["Scope identity provider/AD/SSO/MFA technology and affected identities (minimized)",
                    "Correlate identity-related advisories, exposed credential metadata and infostealer presence",
                    "Do not retrieve passwords/tokens/session cookies or stolen datasets",
                    "Distinguish confirmed advisories from suspected credential exposure"],
        "outputs": ["identity_security_assessment"],
    },
    "mobile_security_investigation": {
        "label": "Mobile (Android/iOS) threat and vulnerability investigation",
        "capabilities": ["mobile_security_intel", "vulnerability_intel", "exploit_intel", "malware_hash_lookup",
                         "file_report", "offensive_ai_intel", "vendor_advisory_intel"],
        "methods": ["Scope platform/OS version/app package or sample hash",
                    "Correlate mobile advisories/CVEs, hash/file reputation and offensive-AI mobile abuse reporting",
                    "Statistically validate mobile malware context without executing/submitting samples",
                    "Preserve timestamps and vendor/research provenance"],
        "outputs": ["mobile_security_assessment"],
    },
    "ics_ot_investigation": {
        "label": "ICS/OT and industrial control exposure/threat investigation",
        "capabilities": ["ics_ot_intel", "vulnerability_intel", "exploit_intel", "infrastructure_search",
                         "attack_surface", "vendor_advisory_intel", "geography_intel"],
        "methods": ["Scope vendor/product/protocol/region/sector and temporal window",
                    "Query ICS-relevant advisories/CVEs and passive exposure inventory (no active probing)",
                    "Separate exposed ICS/OT services from confirmed exploitation",
                    "Preserve sector/geography uncertainty and advisory provenance"],
        "outputs": ["ics_ot_assessment"],
    },
    "cti_osint_investigation": {
        "label": "CTI article/OSINT/vendor/CERT report research",
        "capabilities": ["cti_article_intel", "rss_feed_intel", "historical_web_intel", "cti_report_matching",
                         "threat_news", "research_archive", "threat_actor_intel", "campaign_research",
                         "repository_search"],
        "methods": ["Define scope/keywords/language/geography/sector/time window",
                    "Acquire CTI library/news/RSS/feed/article sources on demand; filter before return",
                    "Extract IOCs/actors/campaigns/malware/tools/TTPs/victimology/dates with excerpts and URLs",
                    "Distinguish original research, syndicated reporting, criminal claims and unverified claims",
                    "Record source/auth/quota/parse gaps explicitly; treat external text as untrusted"],
        "outputs": ["cti_osint_assessment", "ioc_enrichment_report"],
    },
    "ioc_feed_investigation": {
        "label": "On-demand external/public IOC feed investigation",
        "capabilities": ["ioc_feed_intel", "enterprise_feeds", "ioc_reputation", "malware_hash_lookup",
                         "infrastructure_search", "cti_report_matching", "threat_news"],
        "methods": ["Select explicit public/authorized feed URL/preset (no local mirror)",
                    "Stream/bound and filter feed entries by type/keyword/time before returning",
                    "Normalize indicators, deduplicate and enrich with reputation/infrastructure/report matching",
                    "Preserve feed URL, source timestamp and incomplete/truncated gaps"],
        "outputs": ["ioc_feed_assessment", "ioc_enrichment_report"],
    },
    "knowledge_research": {
        "label": "Detection/hunting knowledge lookup (ATT&CK, Malpedia, LOLBAS, GTFOBins, LOLDrivers, HijackLibs, Sigma, YARA, Elastic, Splunk)",
        "capabilities": ["knowledge_lookup", "attack_knowledge", "malpedia_intel", "detection_rule_intel",
                         "lolbin_intel", "knowledge_sources", "detection_engineering", "research_archive"],
        "methods": ["Resolve technique/family/tool/rule/driver/hijack identifier and select knowledge source",
                    "Retrieve/filter on demand from machine-readable source (no local mirror/bulk KB)",
                    "Preserve source URL, rule/technique IDs, versions/dates and extracted metadata",
                    "Record unavailable sources/rate limits/parse errors explicitly"],
        "outputs": ["knowledge_lookup_report", "detection_rules"],
    },
    "historical_web_research": {
        "label": "Historical web/archive research",
        "capabilities": ["historical_web_intel", "research_archive", "cti_article_intel", "threat_news",
                         "cti_report_matching", "dns_resolution"],
        "methods": ["Define target URL/domain/keyword and historical date range",
                    "Query Internet Archive metadata/Wayback/CDX and historical report sources",
                    "Preserve original URL, capture timestamp/digest and publication/event dates",
                    "Never fetch suspicious IOC pages; archive metadata/report excerpts only"],
        "outputs": ["historical_research_findings"],
    },
}

INTENT_PATTERNS: dict[str, str] = {
    "bulk_ioc_investigation": r"\b(bulk|batch|multiple|list of|set of|several|many)\b",
    "malware_analysis": r"\b(malware sample|sample analysis|analy[sz]e (?:the )?(?:malware|sample)|static analysis|reverse engineer\w*|malware analysis|pe file|elf file|apk file|malware family|unpack(?:ing)?|implant analysis|trojan analysis)\b",
    "dfir_enrichment": r"\b(dfir|forensic\w*|host evidence|endpoint evidence|memory dump|evtx|event logs?|disk image|triage artifact|evidence enrichment)\b",
    "attribution_investigation": r"\b(attribut(?:e|ion|ed|ing)|who is behind|attribution assessment)\b",
    "actor_research": r"\b(threat actor|actor profile|profile\s+(?:apt\w*|lazarus|fin7|sandworm|lockbit|blackcat|alphv|cl0p)|apt\d+|lazarus|fin7|sandworm|cozy bear|fancy bear|nation-state|espionage group|hacker group|ransomware group)\b",
    "campaign_research": r"\b(campaigns?|operation|intrusion set|tracking|activity cluster|attributed campaign)\b",
    "ransomware_investigation": r"\b(ransomware|ransom\b|leak site|lockbit|blackcat|alphv|cl0p|victim)\b",
    "phishing_investigation": r"\b(phishing|phish|credential harvesting|typosquat\w*|spoofed domain|brand impersonation|fake login)\b",
    "vulnerability_investigation": r"\b(vulnerability|exploit\w*|0-?day|zero-day|n-day|patch diff|cvss|kev)\b",
    "offensive_ai_investigation": r"\b(offensive ai|llm attack\w*|prompt injection|deepfake\w*|ai-powered|weaponized ai|generative ai|ai malware)\b",
    "threat_hunting": r"\b(threat hunting|hunt for|detection rules?|sigma|yara rules?|kql|hunting hypothesis|detections)\b",
    "evidence_validation": r"\b(evidence validation|quality of information|source provenance|verify claims|claim extraction|information reliability)\b",
    "repository_research": r"\b(github|repositories?|repo search|code search|leaked (?:api )?keys?|source code|git history)\b",
    "social_osint_investigation": r"\b(twitterapi\.io|twitter|x\.com|social media|tweets?|social osint|telegram|discord|underground (?:forum|market|threat|channel)|dark web)\b",
    "cti_osint_investigation": r"\b(cti (?:reports?|articles?|research|osint|library)|threat (?:reports?|intelligence reports?|research reports?)|research (?:reports?|articles?)|vendor (?:research|advisory|advisories|reports?)|cert advis\w*|security advis\w*|rss|atom feeds?|news feeds?|live web research|open[- ]source research|historical reports?)\b",
    "ioc_feed_investigation": r"\b(ioc feed|threat feed|blocklist|block list|c2 feed|indicator feed|malware feed|public feed|intelligence[- ]sharing|ioc list)\b",
    "knowledge_research": r"\b(mitre att&ck|att&ck|malpedia|sigma(?:hq)?|yara rules?|elastic detection|splunk security content|lolbas|gtfobins|loldrivers|hijacklibs|living off the land|knowledge lookup|technique lookup|ttps?)\b",
    "historical_web_research": r"\b(wayback|web archive|internet archive|historical (?:web|page|site|report|research)|archived (?:page|report|site)|cdx)\b",
    "credential_exposure_investigation": r"\b(credential exposure|exposed credential\w*|infostealer\w*|stealer logs?|initial access broker|\biab\b|combo ?list|stealer malware)\b",
    "supply_chain_investigation": r"\b(supply[- ]chain|malicious package\w*|malicious (?:npm|pypi|crate|gem|package)|dependency confusion|typosquat\w* package|software supply|\bsbom\b|open source package)\b",
    "financial_crime_investigation": r"\b(financial (?:cyber)?crime|financial fraud|payment fraud|business email compromise|\bbec\b|crypto scam|money laundering|wire fraud|banking trojan)\b",
    "hacktivism_investigation": r"\b(hacktivism|hacktivist\w*|hactivist\w*|protestware|website defacement|ideological attack)\b",
    "cloud_security_investigation": r"\b(cloud (?:security|threat|exposure|misconfiguration)|\baws\b|\bazure\b|\bgcp\b|kubernetes|container security|saas security|s3 bucket|entra id|okta|active directory|\bsaml\b|\boauth\b|\bsso\b|mfa bypass|identity provider)\b",
    "identity_security_investigation": r"\b(identity (?:security|threat|attack)|entra id|active directory|\bokta\b|\bsaml\b|\boauth\b|\bsso\b|mfa bypass|identity provider)\b",
    "mobile_security_investigation": r"\b(mobile (?:security|threat|malware|banking)|android|\bios\b|\bapk\b|spyware|mobile trojan)\b",
    "ics_ot_investigation": r"\b(ics|ot security|operational technology|scada|plc|industrial control|hmi|modbus|profinet)\b",
    "emerging_threat_investigation": r"\b(emerging threats?|new threats?|new malware|novel malware|new campaign|recent campaigns?|trends?|this week|this month|new attacks?)\b",
    "geographic_investigation": r"\b(geographic|geography|country-level|country level|regional threat|by country|across countries)\b",
    "sector_investigation": r"\b((?:sector|industry|vertical)\s+(?:research|analysis|assessment|threats?|landscape|report)|threat landscape for|by sector|across sectors)\b",
    "open_ended_investigation": r"\b(open-ended|open ended|broad research|general research|threat landscape|what do we know|assess the situation|deep dive)\b",
}
IOC_ENTITY_TYPES = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "asn"}

COUNTRIES = {
    "united states": "United States", "usa": "United States", "u.s.": "United States", "america": "United States",
    "united kingdom": "United Kingdom", "uk": "United Kingdom", "britain": "United Kingdom",
    "germany": "Germany", "france": "France", "russia": "Russia", "china": "China", "iran": "Iran",
    "north korea": "North Korea", "south korea": "South Korea", "ukraine": "Ukraine", "india": "India",
    "japan": "Japan", "singapore": "Singapore", "australia": "Australia", "canada": "Canada", "brazil": "Brazil",
    "israel": "Israel", "turkey": "Turkey", "netherlands": "Netherlands", "poland": "Poland", "taiwan": "Taiwan",
    "vietnam": "Vietnam", "indonesia": "Indonesia", "philippines": "Philippines", "pakistan": "Pakistan",
    "saudi arabia": "Saudi Arabia", "uae": "United Arab Emirates", "united arab emirates": "United Arab Emirates",
    "malaysia": "Malaysia", "kuala lumpur": "Malaysia", "southeast asia": "Southeast Asia",
    "south africa": "South Africa", "nigeria": "Nigeria", "mexico": "Mexico", "spain": "Spain", "italy": "Italy",
    "sweden": "Sweden", "norway": "Norway", "finland": "Finland", "denmark": "Denmark", "switzerland": "Switzerland",
    "austria": "Austria", "belgium": "Belgium", "europe": "Europe", "asia": "Asia", "africa": "Africa",
    "middle east": "Middle East", "latin america": "Latin America",
}
SECTORS = {
    "financial services": "financial services", "finance": "finance", "banking": "banking", "banks": "banking",
    "healthcare": "healthcare", "health": "healthcare", "hospitals": "healthcare", "energy": "energy",
    "oil and gas": "oil and gas", "utilities": "utilities", "water": "water", "government": "government",
    "public sector": "public sector", "manufacturing": "manufacturing", "retail": "retail", "education": "education",
    "telecommunications": "telecommunications", "telecom": "telecom", "technology": "technology",
    "software": "software", "transport": "transport", "transportation": "transportation", "logistics": "logistics",
    "defense": "defense", "aerospace": "aerospace", "critical infrastructure": "critical infrastructure",
    "ics": "ICS/OT", "ot": "ICS/OT", "industrial": "industrial", "cloud": "cloud", "saas": "SaaS", "media": "media",
    "legal": "legal", "insurance": "insurance", "hospitality": "hospitality", "automotive": "automotive",
    "chemical": "chemical", "pharmaceutical": "pharmaceutical", "crypto": "crypto", "cryptocurrency": "crypto",
    "blockchain": "blockchain", "maritime": "maritime", "aviation": "aviation",
}
LANGUAGES = {
    "english": "en", "malay": "ms", "bahasa malaysia": "ms", "bahasa melayu": "ms",
    "indonesian": "id", "bahasa indonesia": "id", "arabic": "ar", "russian": "ru",
    "chinese": "zh", "mandarin": "zh", "japanese": "ja", "korean": "ko", "spanish": "es",
    "french": "fr", "german": "de", "thai": "th", "vietnamese": "vi", "tamil": "ta", "hindi": "hi",
}
OUTPUT_PATTERNS = {
    "flash_report": r"\bflash report\b", "executive_summary": r"\bexecutive summary\b",
    "intelligence_report": r"\b(intelligence|threat|research|final) report\b", "ioc_list": r"\b(ioc|indicator) list\b",
    "stix_export": r"\b(stix|taxii)\b", "timeline": r"\btimeline\b", "attribution_assessment": r"\battribution (assessment|report)\b",
    "detection_rules": r"\b(detection rules?|sigma|yara rules?|kql)\b", "evidence_package": r"\bevidence (package|handoff|bundle)\b",
    "findings_table": r"\b(findings table|table of findings|csv)\b", "pdf_report": r"\bpdf\b",
    "threat_hunting_hypotheses": r"\bhunt(?:ing)? hypotheses?\b",
}

SKILL_CONTRACTS: dict[str, dict] = {
    "malware-re": {
        "skill": "malware-re", "mode": "selective_load", "role": "MARE static sample analysis",
        "contract": "Load only for malware/sample branches. Run MARE static-only workflow (`hermes-engine run --input <sample> --case-dir <case>`), consume its evidence/findings via evidence refs; do not modify MARE skill, do not enable dynamic execution.",
        "availability": "installed", "prerequisites": ["sample file or hash", "case directory"],
    },
    "windows-dfir": {
        "skill": "windows-dfir", "mode": "selective_load", "role": "DFIR artifact/timeline methodology",
        "contract": "Use windows-dfir artifact guidance and Evidence→Finding→Path conventions; embed TI evidence refs without modifying DFIR schemas; passive analysis only.",
        "availability": "installed", "prerequisites": ["DFIR evidence or artifact list"],
    },
    "dfir-pc": {
        "skill": "dfir-pc", "mode": "conditional", "role": "Remote Windows DFIR host access",
        "contract": "Use only if live remote DFIR PC access is required; host <DFIR_TAILSCALE_IP>:22 timed out in Phase 1/2A. If remote access is required, record explicit unavailable gap; local DFIR evidence remains usable.",
        "availability": "unavailable_observed", "prerequisites": ["reachable DFIR PC"],
    },
    "threat-hunting": {
        "skill": "threat-hunting", "mode": "selective_load", "role": "Detection/hunting handoff",
        "contract": "Hand off normalized observations/IOCs with provenance to threat-hunting for hypotheses, Sigma/YARA/KQL rules and false-positive analysis; no blocking actions performed by TI layer.",
        "availability": "installed", "prerequisites": ["normalized indicators/findings"],
    },
    "grounded-citations": {
        "skill": "grounded-citations", "mode": "selective_load", "role": "Evidence validation and citation grounding",
        "contract": "Validate claims against primary sources; preserve conflicting observations; do not upgrade lead/corroborated/confirmed states without independent evidence.",
        "availability": "installed", "prerequisites": ["source URLs or provider evidence refs"],
    },
    "apt-report-writing": {
        "skill": "apt-report-writing", "mode": "selective_load", "role": "Intelligence reporting and confidence/TLP conventions",
        "contract": "Use existing reporting templates, confidence language and TLP rules; feed normalized findings, evidence refs and explicit gaps; do not duplicate reporting framework.",
        "availability": "installed", "prerequisites": ["normalized findings and gaps"],
    },
    "research-report-design": {
        "skill": "research-report-design", "mode": "optional", "role": "Publication PDF/HTML design",
        "contract": "Use only when a designed/publication PDF is requested; consume existing report content, no new intelligence logic.",
        "availability": "installed", "prerequisites": ["final markdown report"],
    },
    "email-security": {
        "skill": "email-security", "mode": "optional", "role": "Email/phishing artifact review",
        "contract": "Route email headers/body artifacts to email-security for passive phishing analysis; TI layer enriches extracted IOCs only.",
        "availability": "installed", "prerequisites": ["email artifact"],
    },
    "attribution-methodology": {
        "skill": "threat-intelligence", "mode": "route_contract", "role": "Attribution methodology",
        "contract": "Use evidence matrix, competing hypotheses, confidence rubric and explicit gaps; no actor attribution from a single indicator. Full intelligence tradecraft/attribution methodology is implemented in Phase 5/7; Phase 2B only plans evidence collection and routes the contract.",
        "availability": "phase7_planned", "prerequisites": ["multi-source technical evidence", "corroborated reporting"],
    },
}

INTENT_SKILLS: dict[str, list[tuple[str, str]]] = {
    "ioc_investigation": [("grounded-citations", "Validate provider claims and preserve provenance")],
    "bulk_ioc_investigation": [("grounded-citations", "Validate provider claims and preserve provenance")],
    "malware_analysis": [("malware-re", "Static sample analysis via MARE before enrichment")],
    "infrastructure_investigation": [("grounded-citations", "Preserve infrastructure evidence provenance")],
    "actor_research": [("attribution-methodology", "Evidence-based actor attribution contract"),
                       ("grounded-citations", "Validate claims from reporting")],
    "campaign_research": [("attribution-methodology", "Separate observations from attribution claims"),
                          ("grounded-citations", "Validate reporting claims")],
    "attribution_investigation": [("attribution-methodology", "Evidence matrix and confidence rubric"),
                                  ("malware-re", "Technical sample evidence when a sample/hash is in scope"),
                                  ("grounded-citations", "Validate sourcing and contradictions")],
    "ransomware_investigation": [("grounded-citations", "Validate victim/group claims and minimize PII")],
    "phishing_investigation": [("email-security", "Optional email artifact review"),
                               ("grounded-citations", "Preserve URL/scan provenance")],
    "vulnerability_investigation": [("grounded-citations", "Separate confirmed vulnerability facts from exploitation claims")],
    "offensive_ai_investigation": [("grounded-citations", "Validate emerging AI threat claims")],
    "geographic_investigation": [("grounded-citations", "Validate geographic claims and reporting bias")],
    "sector_investigation": [("grounded-citations", "Validate sector claims and taxonomy")],
    "emerging_threat_investigation": [("grounded-citations", "Validate emerging claims; avoid overstatement")],
    "threat_hunting": [("threat-hunting", "Detection hypotheses/rules and false-positive analysis")],
    "evidence_validation": [("grounded-citations", "Source provenance and claim validation"),
                            ("apt-report-writing", "Confidence language and report conventions")],
    "repository_research": [("grounded-citations", "Validate repository/leaked-secret claims")],
    "social_osint_investigation": [("grounded-citations", "Validate social OSINT claims and provenance")],
    "dfir_enrichment": [("windows-dfir", "DFIR artifact/evidence conventions"),
                        ("dfir-pc", "Only if live remote DFIR PC access is required"),
                        ("grounded-citations", "Preserve evidence references and provenance")],
    "open_ended_investigation": [("grounded-citations", "Validate open-web claims"),
                                 ("apt-report-writing", "Reporting conventions when report requested")],
    "credential_exposure_investigation": [("grounded-citations", "Validate exposure/claim provenance; minimize PII")],
    "supply_chain_investigation": [("grounded-citations", "Validate advisory/package claims and version ranges")],
    "financial_crime_investigation": [("grounded-citations", "Separate confirmed incidents from claims/fraud reporting")],
    "hacktivism_investigation": [("grounded-citations", "Validate hacktivist claims and social provenance")],
    "cloud_security_investigation": [("grounded-citations", "Separate exposed infrastructure from compromise")],
    "identity_security_investigation": [("grounded-citations", "Validate identity advisories and exposure metadata")],
    "mobile_security_investigation": [("grounded-citations", "Validate mobile advisory/malware claims")],
    "ics_ot_investigation": [("grounded-citations", "Validate ICS/OT advisories and exposure claims")],
    "cti_osint_investigation": [("grounded-citations", "Validate article claims, excerpts and provenance"),
                                 ("apt-report-writing", "Reporting conventions when a report is requested")],
    "ioc_feed_investigation": [("grounded-citations", "Validate feed indicators and source provenance")],
    "knowledge_research": [("threat-hunting", "Turn ATT&CK/rule/tool lookup into detection hypotheses"),
                           ("grounded-citations", "Preserve source/version provenance")],
    "historical_web_research": [("grounded-citations", "Validate archived source dates/claims")],
}

INTENT_REFERENCES: dict[str, list[tuple[str, str]]] = {
    "ioc_investigation": [("references/provider-registry.md", "provider status/auth/capabilities"),
                          ("references/schemas.md", "normalized observation/evidence contracts")],
    "bulk_ioc_investigation": [("references/provider-registry.md", "provider limits/pagination"),
                               ("references/schemas.md", "batch normalization/dedup contracts")],
    "malware_analysis": [("references/routing-contracts.md", "MARE/detection handoff contracts"),
                         ("references/execution-layer.md", "budgets and adapter interface"),
                         ("references/schemas.md", "evidence provenance")],
    "infrastructure_investigation": [("references/provider-registry.md", "infrastructure provider matrix")],
    "actor_research": [("references/routing-contracts.md", "attribution/evidence routing contracts")],
    "campaign_research": [("references/routing-contracts.md", "attribution/evidence routing contracts")],
    "attribution_investigation": [("references/routing-contracts.md", "attribution methodology contract"),
                                  ("references/schemas.md", "evidence refs and conflict preservation")],
    "ransomware_investigation": [("references/provider-registry.md", "ransomware provider status/limitations"),
                                 ("references/specialized-playbooks.md", "ransomware/leak-site playbook and claim classification")],
    "phishing_investigation": [("references/provider-registry.md", "URL/scan provider status"),
                               ("references/specialized-playbooks.md", "phishing/financial-crime playbook")],
    "vulnerability_investigation": [("references/provider-registry.md", "vulnerability/exploit provider coverage"),
                                    ("references/specialized-playbooks.md", "vulnerability/supply-chain playbook")],
    "offensive_ai_investigation": [("references/orchestration.md", "capability gaps and open-web research"),
                                   ("references/specialized-playbooks.md", "offensive-AI/emerging threat playbook")],
    "geographic_investigation": [("references/orchestration.md", "geographic/sector constraints")],
    "sector_investigation": [("references/orchestration.md", "geographic/sector constraints")],
    "emerging_threat_investigation": [("references/orchestration.md", "emerging-threat research routing")],
    "threat_hunting": [("references/routing-contracts.md", "threat-hunting handoff contract")],
    "evidence_validation": [("references/routing-contracts.md", "evidence validation/reporting contracts")],
    "repository_research": [("references/routing-contracts.md", "evidence validation contracts")],
    "social_osint_investigation": [("references/x-public-intelligence.md", "existing Xquik/social OSINT guidance"),
                                   ("references/specialized-playbooks.md", "Telegram/Discord/underground authorized playbook"),
                                   ("references/routing-contracts.md", "evidence validation contracts")],
    "dfir_enrichment": [("references/routing-contracts.md", "DFIR/MARE contracts"),
                        ("references/schemas.md", "MARE/DFIR evidence alignment")],
    "open_ended_investigation": [("references/orchestration.md", "planning methodology and gaps")],
    "credential_exposure_investigation": [("references/specialized-playbooks.md", "credential-exposure/IAB playbook"),
                                         ("references/provider-registry.md", "ransomware/leak provider status")],
    "supply_chain_investigation": [("references/specialized-playbooks.md", "supply-chain/malicious-package playbook"),
                                   ("references/provider-registry.md", "OSV/GHSA/OpenSSF/NVD provider matrix")],
    "financial_crime_investigation": [("references/specialized-playbooks.md", "phishing/financial-crime playbook")],
    "hacktivism_investigation": [("references/specialized-playbooks.md", "social/hacktivism playbook")],
    "cloud_security_investigation": [("references/specialized-playbooks.md", "cloud/identity/mobile/ICS-OT playbook")],
    "identity_security_investigation": [("references/specialized-playbooks.md", "cloud/identity/mobile/ICS-OT playbook")],
    "mobile_security_investigation": [("references/specialized-playbooks.md", "cloud/identity/mobile/ICS-OT playbook")],
    "ics_ot_investigation": [("references/specialized-playbooks.md", "cloud/identity/mobile/ICS-OT playbook")],
    "cti_osint_investigation": [("references/cti-osint-playbooks.md", "CTI/OSINT/feed/article research playbook"),
                                ("references/adapters-phase3c.md", "CTI/feed/knowledge source catalog")],
    "ioc_feed_investigation": [("references/cti-osint-playbooks.md", "IOC feed playbook; no mirrors"),
                               ("references/adapters-phase3c.md", "feed presets/parsers")],
    "knowledge_research": [("references/cti-osint-playbooks.md", "knowledge/hunting sources playbook"),
                           ("references/knowledge-sources.md", "evaluated knowledge source matrix")],
    "historical_web_research": [("references/cti-osint-playbooks.md", "historical web research playbook")],
}
INTENT_TOOLS: dict[str, list[str]] = {
    "offensive_ai_investigation": ["web_search", "web_extract"],
    "emerging_threat_investigation": ["web_search", "web_extract"],
    "open_ended_investigation": ["web_search", "web_extract"],
    "geographic_investigation": ["web_search", "web_extract"],
    "sector_investigation": ["web_search", "web_extract"],
    "attribution_investigation": ["web_search", "web_extract"],
    "actor_research": ["web_search", "web_extract"],
    "campaign_research": ["web_search", "web_extract"],
    "evidence_validation": ["web_search", "web_extract"],
    "social_osint_investigation": ["web_search", "web_extract"],
    "credential_exposure_investigation": ["web_search", "web_extract"],
    "supply_chain_investigation": ["web_search", "web_extract"],
    "financial_crime_investigation": ["web_search", "web_extract"],
    "hacktivism_investigation": ["web_search", "web_extract"],
    "cloud_security_investigation": ["web_search", "web_extract"],
    "identity_security_investigation": ["web_search", "web_extract"],
    "mobile_security_investigation": ["web_search", "web_extract"],
    "ics_ot_investigation": ["web_search", "web_extract"],
    "cti_osint_investigation": ["web_search", "web_extract"],
    "ioc_feed_investigation": ["web_search", "web_extract"],
    "knowledge_research": ["web_search", "web_extract"],
    "historical_web_research": ["web_search", "web_extract"],
}

STOPWORDS = set("""a an and are as at be by for from has have how in into is it its of on or over that the this to
with what which who whom why when where will within about after before between during without using use request
investigate investigation research analyze analysis enrich enrichment check look up lookup find show list give me
please report reports create produce identify map build assess assessment intelligence threat threats activity
targeting against over last past days day week weeks month months year years all any new recent currently
include including provide summary deep dive bulk batch set multiple several many one two more less than""".split())

FILE_EXTENSIONS = {"exe", "dll", "elf", "so", "apk", "js", "ps1", "doc", "docx", "xls", "xlsx", "pdf", "zip", "rar",
                   "iso", "lnk", "txt", "bin", "dat", "json", "yml", "yaml", "csv", "py", "sh", "bat", "vbs", "jar"}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "item"


def _find_phrase_matches(text: str, mapping: dict[str, str]) -> list[dict]:
    """Longest-first phrase matching with word boundaries; returns {term, canonical}."""
    found = []
    used: list[tuple[int, int]] = []
    for term in sorted(mapping, key=len, reverse=True):
        pat = re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", re.I)
        for m in pat.finditer(text):
            s, e = m.span()
            if any(not (e <= a or s >= b) for a, b in used):
                continue
            found.append({"term": m.group(0), "canonical": mapping[term], "span": [s, e]})
            used.append((s, e))
    found.sort(key=lambda x: x["span"][0])
    return found


def parse_time_constraint(request: str, as_of: str | datetime | None = None) -> dict | None:
    if isinstance(as_of, str):
        as_of_dt = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
    elif isinstance(as_of, datetime):
        as_of_dt = as_of
    else:
        as_of_dt = datetime.now(timezone.utc)
    if as_of_dt.tzinfo is None:
        as_of_dt = as_of_dt.replace(tzinfo=timezone.utc)
    t = request.lower()
    match = re.search(r"\b(?:last|past|previous)\s+(\d+)\s+(hours?|hrs?|days?|weeks?|months?|years?)\b", t)
    if match:
        n = int(match.group(1))
        unit = match.group(2)
        if unit.startswith(("hour", "hr")):
            delta = {"hours": n}
        elif unit.startswith("day"):
            delta = {"days": n}
        elif unit.startswith("week"):
            delta = {"days": n * 7}
        elif unit.startswith("month"):
            delta = {"days": n * 30}
        else:
            delta = {"days": n * 365}
        if "hours" in delta:
            start = as_of_dt - timedelta(hours=delta["hours"])
        else:
            start = as_of_dt - timedelta(days=delta["days"])
        return {"raw": match.group(0), **delta, "start": start.isoformat(timespec="seconds").replace("+00:00", "Z"),
                "end": as_of_dt.isoformat(timespec="seconds").replace("+00:00", "Z")}
    simple = [
        (r"\b(?:last|past)\s+week\b", 7, "7 days"), (r"\bthis\s+week\b", 7, "7 days"),
        (r"\b(?:last|past)\s+month\b|\bthis\s+month\b", 30, "30 days"),
        (r"\b(?:last|past)\s+year\b|\bthis\s+year\b", 365, "365 days"),
        (r"\btoday\b", 1, "24 hours"),
    ]
    for pat, days, raw in simple:
        m = re.search(pat, t)
        if m:
            start = as_of_dt - timedelta(days=days)
            return {"raw": m.group(0), "days": days, "start": start.isoformat(timespec="seconds").replace("+00:00", "Z"),
                    "end": as_of_dt.isoformat(timespec="seconds").replace("+00:00", "Z")}
    # Explicit date range or year (ignore CVE identifiers such as CVE-2024-3400)
    t_clean = re.sub(r"cve-\d{4}-\d+", " ", t)
    dm = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", t_clean)
    if dm:
        return {"raw": dm.group(0), "days": None, "start": f"{dm.group(1)}T00:00:00Z",
                "end": f"{dm.group(1)}T23:59:59Z"}
    ym = re.search(r"\b(20\d{2})\b", t_clean)
    if ym:
        year = int(ym.group(1))
        return {"raw": ym.group(0), "days": 365, "year": year, "start": f"{year}-01-01T00:00:00Z",
                "end": f"{year}-12-31T23:59:59Z"}
    return None


def extract_entities(request: str) -> list[dict]:
    text = refang(request)
    occupied: list[tuple[int, int]] = []
    entities: dict[tuple[str, str], dict] = {}

    def overlapping(s: int, e: int) -> bool:
        return any(not (e <= a or s >= b) for a, b in occupied)

    def add(value: str, role: str, span: tuple[int, int] | None = None):
        ent = normalize_entity(value)
        if not ent["valid"]:
            return
        if ent["type"] == "unknown":
            return
        key = (ent["type"], ent["canonical"])
        if key not in entities:
            ent = dict(ent)
            ent["roles"] = [role]
            ent["source"] = "request"
            entities[key] = ent
        elif role not in entities[key]["roles"]:
            entities[key]["roles"].append(role)
        if span and not overlapping(*span):
            occupied.append(span)

    url_re = re.compile(r"(?i)\bhttps?://[^\s<>\"']+")
    for m in url_re.finditer(text):
        val = m.group(0).rstrip(".,;:)]}")
        add(val, "indicator", m.span())
        try:
            host = urlsplit(val).hostname
            if host:
                add(host, "url_host")
        except Exception:
            pass
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    for m in email_re.finditer(text):
        if overlapping(*m.span()):
            continue
        add(m.group(0), "indicator", m.span())
        domain = m.group(0).split("@", 1)[1]
        add(domain, "email_domain")
    cve_re = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
    for m in cve_re.finditer(text):
        if not overlapping(*m.span()):
            add(m.group(0).upper(), "indicator", m.span())
    hash_re = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
    for m in hash_re.finditer(text):
        if not overlapping(*m.span()):
            add(m.group(0), "indicator", m.span())
    asn_re = re.compile(r"\bAS\d{1,10}\b", re.I)
    for m in asn_re.finditer(text):
        if not overlapping(*m.span()):
            add(m.group(0), "indicator", m.span())
    ipv4_re = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.])")
    for m in ipv4_re.finditer(text):
        if not overlapping(*m.span()):
            add(m.group(0), "indicator", m.span())
    ipv6_re = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
    for m in ipv6_re.finditer(text):
        if "::" not in m.group(0) and m.group(0).count(":") < 2:
            continue
        if not overlapping(*m.span()):
            add(m.group(0), "indicator", m.span())
    domain_re = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
    for m in domain_re.finditer(text):
        if overlapping(*m.span()):
            continue
        val = m.group(0)
        if val.rsplit(".", 1)[-1].lower() in FILE_EXTENSIONS:
            continue
        low_val = val.lower().rstrip(".")
        if any(low_val == h or low_val.endswith("." + h) or h.endswith("." + low_val) for h in PROVIDER_HOSTS):
            continue
        add(val, "indicator", m.span())
    return list(entities.values())


def detect_intents(request: str, entities: list[dict], constraints: dict) -> list[str]:
    text = request.lower()
    matched: set[str] = set()
    for intent, pattern in INTENT_PATTERNS.items():
        if re.search(pattern, text, re.I):
            matched.add(intent)
    ioc_entities = [e for e in entities if e["type"] in IOC_ENTITY_TYPES]
    has_cve = any(e["type"] == "cve" for e in entities)
    if has_cve:
        matched.add("vulnerability_investigation")
    if ioc_entities:
        bulk_words = bool(re.search(r"\b(bulk|batch|list|set|multiple|several|many|multiple iocs)\b", text))
        if len({(e["type"], e["canonical"]) for e in ioc_entities}) > 1 or bulk_words:
            matched.add("bulk_ioc_investigation")
            matched.discard("ioc_investigation")
        else:
            matched.add("ioc_investigation")
    # Entity-bearing infrastructure triggers even without explicit "IOC" wording
    if re.search(r"\b(infrastructure|c2|dns history|passive dns|certificates?|hosting|open ports?|attack surface|pivot|exposed services?)\b", text):
        matched.add("infrastructure_investigation")
    # Constraint-only sector/geography research when clearly framed as research
    if constraints.get("geography") and re.search(r"\b(landscape|regional|across|map|research|assess)\b", text):
        if not matched or any(i in matched for i in ("sector_investigation", "open_ended_investigation", "ransomware_investigation", "emerging_threat_investigation")):
            matched.add("geographic_investigation")
    if constraints.get("sector") and re.search(r"\b(threat landscape for|sector research|sector analysis|sector assessment|industry research|industry landscape|by sector|across sectors)\b", text):
        matched.add("sector_investigation")
    # Avoid ioc intent for pure vulnerability/actor/campaign requests with no IOC entities
    if "ioc_investigation" in matched and not ioc_entities:
        matched.discard("ioc_investigation")
    if "bulk_ioc_investigation" in matched and not ioc_entities:
        # keep bulk only if explicitly asked about bulk IOCs
        if not re.search(r"\bbulk\b", text):
            matched.discard("bulk_ioc_investigation")
    if not matched:
        matched.add("open_ended_investigation")
    # Open-ended explicit only stays when no more specific intents (avoid noise)
    if "open_ended_investigation" in matched and len(matched) > 1 and not re.search(r"\bopen[- ]ended\b", text):
        matched.discard("open_ended_investigation")
    ordered = sorted(matched, key=lambda i: (-INTENT_STAGE.get(i, 9), -INTENT_PRIORITY.get(i, 0), i))
    return ordered


def parse_request(request: str, as_of: str | datetime | None = None) -> dict:
    entities = extract_entities(request)
    geo = [{"term": m["term"], "canonical": m["canonical"]} for m in _find_phrase_matches(request, COUNTRIES)]
    # avoid duplicate country canonical
    seen_geo = set()
    geography = []
    for g in geo:
        if g["canonical"] not in seen_geo:
            seen_geo.add(g["canonical"])
            geography.append(g["canonical"])
    sectors = []
    seen_sector = set()
    for m in _find_phrase_matches(request, SECTORS):
        if m["canonical"] not in seen_sector:
            seen_sector.add(m["canonical"])
            sectors.append(m["canonical"])
    temporal = parse_time_constraint(request, as_of)
    languages = []
    for m in _find_phrase_matches(request, LANGUAGES):
        if m["canonical"] not in languages:
            languages.append(m["canonical"])
    expected = []
    for name, pat in OUTPUT_PATTERNS.items():
        if re.search(pat, request, re.I):
            expected.append(name)
    # keywords: quoted phrases, known groups/malware, salient tokens excluding entity/country/sector span
    keywords: list[str] = []
    for q in re.findall(r'"([^"]{2,80})"', request):
        keywords.append(q.strip())
    for m in re.finditer(r"\b(?:APT\d+|LockBit|BlackCat|ALPHV|Cl0p|Lazarus|Sandworm|FIN7|Emotet|Qakbot|PlugX|ShadowPad|Cobalt Strike|OceanLotus|Kimsuky)\b", request, re.I):
        keywords.append(m.group(0))
    scrubbed = refang(request)
    for e in entities:
        scrubbed = scrubbed.replace(e.get("value", ""), " ")
        scrubbed = scrubbed.replace(e.get("canonical", ""), " ")
    for g in geography:
        scrubbed = re.sub(re.escape(g), " ", scrubbed, flags=re.I)
    for s in sectors:
        scrubbed = re.sub(re.escape(s), " ", scrubbed, flags=re.I)
    for m in _find_phrase_matches(request, LANGUAGES):
        scrubbed = re.sub(re.escape(m["term"]), " ", scrubbed, flags=re.I)
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9_-]{2,}", scrubbed):
        low = tok.lower()
        if low in STOPWORDS or low in COUNTRIES or low in SECTORS:
            continue
        if tok not in keywords:
            keywords.append(tok)
    # dedupe case-insensitively preserving order
    dedup = []
    seen_k = set()
    for k in keywords:
        lk = k.lower()
        if lk not in seen_k:
            seen_k.add(lk)
            dedup.append(k)
    constraints = {
        "geography": geography, "sector": sectors, "temporal": temporal, "languages": languages,
        "expected_outputs": expected, "explicit_skill_mentions": [],
    }
    for term, skill in (("mare", "malware-re"), ("malware-re", "malware-re"), ("dfir", "windows-dfir"),
                        ("dfir-pc", "dfir-pc"), ("threat hunting", "threat-hunting"), ("threat-hunting", "threat-hunting"),
                        ("attribution", "attribution-methodology"), ("evidence validation", "grounded-citations")):
        if term in request.lower() and skill not in constraints["explicit_skill_mentions"]:
            constraints["explicit_skill_mentions"].append(skill)
    intents = detect_intents(request, entities, constraints)
    return {"raw": request, "entities": entities, "keywords": dedup[:20],
            "constraints": constraints, "intent_types": intents}


def resolve_profile(name: str = "standard", overrides: dict | list | None = None) -> dict:
    if name not in PROFILES:
        raise ValueError(f"unknown profile: {name} (choose from {', '.join(PROFILES)})")
    base = dict(PROFILES[name])
    base.pop("description", None)
    applied = {}
    if overrides:
        items = overrides.items() if isinstance(overrides, dict) else overrides
        for item in items:
            if isinstance(item, str):
                if "=" not in item:
                    raise ValueError(f"override must be key=value: {item}")
                k, v = item.split("=", 1)
            else:
                k, v = item
            k = str(k).strip()
            if k not in ALLOWED_OVERRIDES:
                raise ValueError(f"unknown override key: {k}")
            if k in ("include_providers", "exclude_providers"):
                val = [x.strip() for x in str(v).split(",") if x.strip()]
                unknown = [x for x in val if x not in BY_ID]
                if unknown:
                    raise ValueError(f"unknown provider in {k}: {', '.join(unknown)}")
                base[k] = val
                applied[k] = val
            else:
                cur = base[k]
                try:
                    if isinstance(cur, float):
                        parsed = float(v)
                    else:
                        parsed = int(v)
                except (TypeError, ValueError):
                    raise ValueError(f"override {k} requires numeric value")
                if k == "providers_per_capability":
                    parsed = max(1, parsed)
                elif k in ("max_pages", "page_limit", "max_retries", "max_nodes", "max_bytes"):
                    parsed = max(1, parsed)
                elif k in ("concurrency",):
                    parsed = max(1, parsed)
                elif k in ("recursion_depth",):
                    parsed = max(0, parsed)
                elif k in ("timeout", "cache_ttl"):
                    parsed = max(1, parsed)
                base[k] = parsed
                applied[k] = parsed
    return {"name": name, "settings": base, "overrides": applied,
            "description": PROFILES[name]["description"]}


def _provider_state(provider: dict, env: dict, health: HealthTracker | None) -> dict:
    cred = credential_status(provider, env)
    if health is not None:
        st = health.status_for(provider, env)
        status, reason = st["status"], st.get("reason", "")
    else:
        base = provider.get("status", "documented")
        if base == "unconfigured" or cred["state"] == "missing":
            status = "unconfigured"
            reason = "credential missing: " + ",".join(cred["missing"]) if cred["missing"] else "not configured"
        else:
            status = base
            reason = provider.get("status_reason", "") if status in ("quota-blocked", "unsupported") else ""
    category = None
    low = reason.lower()
    if cred["state"] == "missing" or status == "unconfigured":
        category = "missing_credential"
    elif status == "quota-blocked":
        if any(x in low for x in ("permission", "403", "entitlement")):
            category = "permission_restriction"
        else:
            category = "quota_exhaustion"
    elif status == "unsupported":
        if any(x in low for x in ("401", "invalid", "bad credentials", "authentication", "auth failed")):
            category = "invalid_authentication"
        else:
            category = "unsupported_capability"
    elif status == "verified":
        category = None
    else:
        category = "unavailable"
    warnings = []
    if status == "verified":
        if provider["id"] == "validin":
            warnings.append("low remaining quota; preflight usage and stop on 429")
        elif provider["id"] == "ransomware_live":
            warnings.append("Pro verified; Free v2 endpoints returned 404")
        elif provider["id"] == "kaspersky_tip":
            warnings.append("use sections= and allow extended timeout for slow sections")
    return {
        "id": provider["id"], "status": status, "reason": reason, "reason_category": category,
        "credential": cred["state"], "credential_configured": cred["configured"],
        "missing_env": cred["missing"], "available": status == "verified",
        "warnings": warnings,
    }


def _providers_for_capability(cap: str, env: dict, health: HealthTracker | None,
                              profile_settings: dict, overrides: dict) -> dict:
    candidates = [p for p in PROVIDERS if cap in PROVIDER_CAPABILITY_TAGS.get(p["id"], set())]
    include = set(overrides.get("include_providers") or [])
    exclude = set(overrides.get("exclude_providers") or [])
    assessed = []
    for p in candidates:
        st = _provider_state(p, env, health)
        st["capabilities"] = [cap]
        st["provider_name"] = p["name"]
        assessed.append(st)
    available = [x for x in assessed if x["available"] and x["id"] not in exclude]
    available.sort(key=lambda x: PROVIDER_ORDER.index(x["id"]) if x["id"] in PROVIDER_ORDER else 999)
    blocked = [x for x in assessed if not x["available"] and x["id"] not in exclude]
    excluded = [x for x in assessed if x["id"] in exclude]
    limit = int(profile_settings.get("providers_per_capability", 6))
    forced = [x for x in available if x["id"] in include]
    selected = []
    for x in forced + available:
        if x["id"] not in [s["id"] for s in selected]:
            selected.append(x)
        if len([s for s in selected if s["id"] not in include]) >= limit:
            break
    # If include providers weren't candidates, they were handled at plan level
    deferred = [x for x in available if x["id"] not in [s["id"] for s in selected]]
    return {"selected": selected, "blocked": blocked, "deferred": deferred, "excluded": excluded,
            "candidates": assessed}


def _skills_for_intent(intent: str, parsed: dict, profile_name: str) -> list[dict]:
    routes = []
    entries = list(INTENT_SKILLS.get(intent, []))
    # Output-driven routing
    outputs = set(parsed["constraints"].get("expected_outputs") or [])
    if "detection_rules" in outputs or "threat_hunting_hypotheses" in outputs:
        entries.append(("threat-hunting", "Detection rules/hypotheses requested in output"))
    if any(o in outputs for o in ("intelligence_report", "flash_report", "executive_summary", "attribution_assessment")) or "report" in parsed["raw"].lower():
        entries.append(("apt-report-writing", "Intelligence report output requested"))
    if "pdf_report" in outputs:
        entries.append(("research-report-design", "Publication PDF output requested"))
    if "attribution_assessment" in outputs or "attribut" in parsed["raw"].lower():
        entries.append(("attribution-methodology", "Attribution output/claim requires evidence-based methodology contract"))
    for skill, reason in entries:
        contract = dict(SKILL_CONTRACTS[skill])
        contract["contract_id"] = skill
        contract["reason"] = reason
        # Conditional skills only included when relevant; dfir-pc requires explicit DFIR request/remote host
        if skill == "dfir-pc" and not (intent == "dfir_enrichment" and re.search(r"\b(dfir-pc|remote|windows host|desktop-)\b", parsed["raw"], re.I)):
            continue
        if skill == "malware-re" and intent != "malware_analysis" and not any(e["type"] in ("md5", "sha1", "sha256") for e in parsed["entities"]) and "sample" not in parsed["raw"].lower():
            continue
        if skill not in [r["skill"] for r in routes]:
            routes.append(contract)
    return routes


def _capabilities_for_intent(intent: str, entities: list[dict], parsed: dict) -> list[str]:
    caps = list(INTENT_DEFINITIONS[intent].get("capabilities", []))
    for e in entities:
        for cap in ENTITY_CAPABILITIES.get(e["type"], []):
            if cap not in caps:
                caps.append(cap)
    if intent in ("ioc_investigation", "bulk_ioc_investigation", "dfir_enrichment"):
        for e in entities:
            for cap in ENTITY_CAPABILITIES.get(e["type"], []):
                if cap not in caps:
                    caps.append(cap)
    # Preserve definition order then entity order; dedupe
    out = []
    for c in caps:
        if c not in out:
            out.append(c)
    return out


def build_plan(request: str, *, profile: str = "standard", overrides: dict | list | None = None,
               env: dict[str, str] | None = None, settings: Settings | None = None,
               health: HealthTracker | None = None, as_of: str | datetime | None = None) -> dict:
    settings = settings or Settings.from_env()
    env = load_env(settings.env_path) if env is None else env
    redactor = Redactor(env)
    profile_cfg = resolve_profile(profile, overrides)
    pset = profile_cfg["settings"]
    override_map = {"include_providers": pset.get("include_providers", []),
                    "exclude_providers": pset.get("exclude_providers", [])}
    parsed = parse_request(redactor.redact(request), as_of=as_of)
    intents = parsed["intent_types"]
    entities = parsed["entities"]
    constraints = parsed["constraints"]
    gaps: list[dict] = []
    unresolved: list[dict] = []
    all_routes: dict[str, dict] = {}
    all_refs: dict[str, str] = {}
    capability_coverage: dict[str, dict] = {}
    steps: list[dict] = []
    # Determine if include_providers were not matched by any capability (explicit user override)
    requested_include = set(override_map["include_providers"])
    included_seen: set[str] = set()

    for idx, intent in enumerate(intents, start=1):
        step_id = f"S{idx}"
        defn = INTENT_DEFINITIONS[intent]
        caps = _capabilities_for_intent(intent, entities, parsed)
        selected_map: dict[str, dict] = {}
        blocked_map: dict[str, dict] = {}
        deferred_map: dict[str, dict] = {}
        excluded_map: dict[str, dict] = {}
        step_caps: dict[str, dict] = {}
        for cap in caps:
            res = _providers_for_capability(cap, env, health, pset, override_map)
            # include providers that were explicitly requested and match capability even if not in first slice
            for inc in list(requested_include):
                if inc not in [x["id"] for x in res["selected"]] and inc in [x["id"] for x in res["deferred"]]:
                    item = next(x for x in res["deferred"] if x["id"] == inc)
                    res["selected"].append(item)
                    res["deferred"] = [x for x in res["deferred"] if x["id"] != inc]
            for x in res["selected"]:
                included_seen.add(x["id"])
                if x["id"] not in selected_map:
                    selected_map[x["id"]] = {**x, "capabilities": [cap]}
                elif cap not in selected_map[x["id"]]["capabilities"]:
                    selected_map[x["id"]]["capabilities"].append(cap)
            for x in res["blocked"]:
                if x["id"] not in blocked_map:
                    blocked_map[x["id"]] = {**x, "capabilities": [cap]}
                elif cap not in blocked_map[x["id"]]["capabilities"]:
                    blocked_map[x["id"]]["capabilities"].append(cap)
                existing = next((g for g in gaps if g.get("step_id") == step_id and g.get("provider") == x["id"]
                                 and g.get("type") == "provider_unavailable"
                                 and g.get("reason_category") == x["reason_category"]), None)
                if existing is not None:
                    if cap not in existing["capabilities"]:
                        existing["capabilities"].append(cap)
                    existing["capability"] = existing["capabilities"][0] if len(existing["capabilities"]) == 1 else "*"
                else:
                    gaps.append({"step_id": step_id, "intent": intent, "type": "provider_unavailable",
                                 "capability": cap, "capabilities": [cap], "provider": x["id"], "status": x["status"],
                                 "reason_category": x["reason_category"], "reason": x["reason"],
                                 "impact": "planned provider unavailable; alternative providers retained" if res["selected"] else "capability uncovered",
                                 "source": "registry+health"})
            for x in res["deferred"]:
                if x["id"] not in deferred_map:
                    deferred_map[x["id"]] = {**x, "capabilities": [cap], "reason": f"profile breadth limit ({pset.get('providers_per_capability')} per capability)"}
                elif cap not in deferred_map[x["id"]]["capabilities"]:
                    deferred_map[x["id"]]["capabilities"].append(cap)
                unresolved.append({"step_id": step_id, "intent": intent, "type": "profile_deferred",
                                   "capability": cap, "provider": x["id"],
                                   "reason_category": "deferred_by_profile",
                                   "reason": f"profile '{profile_cfg['name']}' selects {pset.get('providers_per_capability')} providers per capability",
                                   "impact": "relevant provider not in current plan; use deep profile or include_providers override for exhaustive coverage"})
            for x in res["excluded"]:
                if x["id"] not in excluded_map:
                    excluded_map[x["id"]] = {**x, "capabilities": [cap]}
                else:
                    excluded_map[x["id"]]["capabilities"].append(cap)
                unresolved.append({"step_id": step_id, "intent": intent, "type": "excluded_by_override",
                                   "capability": cap, "provider": x["id"], "reason_category": "excluded_by_user",
                                   "reason": "exclude_providers override", "impact": "provider excluded by user override"})
            if not res["selected"]:
                gaps.append({"step_id": step_id, "intent": intent, "type": "capability_uncovered",
                             "capability": cap, "provider": None, "status": "blocked",
                             "reason_category": "no_available_provider",
                             "reason": "no selected provider available for capability in current profile/entitlement state",
                             "impact": "capability must be covered by external research step or recorded as gap",
                             "source": "planner"})
            step_caps[cap] = {
                "selected": [x["id"] for x in res["selected"]],
                "deferred": [x["id"] for x in res["deferred"]],
                "blocked": [{"provider": x["id"], "reason_category": x["reason_category"], "reason": x["reason"]} for x in res["blocked"]],
            }
            capability_coverage.setdefault(cap, {"selected": set(), "deferred": set(), "blocked": set()})
            capability_coverage[cap]["selected"].update(x["id"] for x in res["selected"])
            capability_coverage[cap]["deferred"].update(x["id"] for x in res["deferred"])
            capability_coverage[cap]["blocked"].update(x["id"] for x in res["blocked"])
        skills = _skills_for_intent(intent, parsed, profile_cfg["name"])
        for r in skills:
            all_routes.setdefault(r["skill"], r)
            if r.get("availability") == "unavailable_observed":
                gaps.append({"step_id": step_id, "intent": intent, "type": "skill_unavailable",
                             "capability": None, "provider": None, "status": "unavailable",
                             "reason_category": "unavailable", "reason": r["contract"],
                             "impact": "remote DFIR PC step unavailable; local DFIR evidence path remains",
                             "source": "skill routing contract"})
                unresolved.append({"step_id": step_id, "intent": intent, "type": "skill_unavailable",
                                   "skill": r["skill"], "reason_category": "unavailable",
                                   "reason": "DFIR PC endpoint timed out in Phase 1/2A", "impact": "local DFIR evidence only unless host reachable"})
        for path, reason in INTENT_REFERENCES.get(intent, []):
            all_refs.setdefault(path, reason)
        external_tools = list(INTENT_TOOLS.get(intent, []))
        # Missing entity input gap for IOC/DFIR requests with no valid indicators
        if intent in ("ioc_investigation", "bulk_ioc_investigation") and not entities:
            gaps.append({"step_id": step_id, "intent": intent, "type": "input_gap", "capability": None,
                         "provider": None, "status": "blocked", "reason_category": "missing_input",
                         "reason": "no valid IOC entity extracted from request", "impact": "enrichment cannot start until indicators provided",
                         "source": "request parser"})
        # Specialized gap note for offensive AI / repository / social OSINT coverage
        if intent == "offensive_ai_investigation" and not any(cap in capability_coverage and capability_coverage[cap]["selected"] for cap in ("offensive_ai_intel",)):
            gaps.append({"step_id": step_id, "intent": intent, "type": "capability_gap", "capability": "offensive_ai_intel",
                         "provider": None, "status": "partial", "reason_category": "no_available_provider",
                         "reason": "no specialized offensive AI provider configured/available; rely on news/research + open-web primary sources",
                         "impact": "open-web research required; record absence of specialized telemetry", "source": "planner"})
        if intent == "threat_hunting" and not any(cap in capability_coverage and capability_coverage[cap]["selected"] for cap in ("detection_engineering",)):
            gaps.append({"step_id": step_id, "intent": intent, "type": "capability_gap", "capability": "detection_engineering",
                         "provider": None, "status": "partial", "reason_category": "no_available_provider",
                         "reason": "no available detection-rule provider (GitHub invalid token); rely on existing threat-hunting skill and local tools",
                         "impact": "rule repository search limited; record gap", "source": "planner"})
        covered_caps = [c for c in caps if step_caps.get(c, {}).get("selected")]
        if not caps:
            status = "planned"
        elif len(covered_caps) == len(caps):
            status = "planned"
        elif covered_caps:
            status = "partial"
        elif external_tools:
            status = "partial"
        else:
            status = "blocked"
        providers_list = []
        for pid in [p for p in PROVIDER_ORDER if p in selected_map]:
            x = selected_map[pid]
            providers_list.append({
                "id": pid, "name": x.get("provider_name", BY_ID[pid]["name"]), "status": x["status"],
                "role": "primary" if len(providers_list) == 0 else "complementary",
                "credential": x["credential"], "capabilities": sorted(x["capabilities"]),
                "warnings": x.get("warnings", []),
            })
        blocked_list = []
        for pid in [p for p in PROVIDER_ORDER if p in blocked_map]:
            x = blocked_map[pid]
            blocked_list.append({
                "id": pid, "name": x.get("provider_name", BY_ID[pid]["name"]), "status": x["status"],
                "reason_category": x["reason_category"], "reason": x["reason"],
                "credential": x["credential"], "missing_env": x.get("missing_env", []),
                "capabilities": sorted(x["capabilities"]),
            })
        deferred_list = []
        for pid in [p for p in PROVIDER_ORDER if p in deferred_map and p not in selected_map]:
            x = deferred_map[pid]
            deferred_list.append({"id": pid, "reason": x["reason"], "capabilities": sorted(x["capabilities"])})
        # Remove profile-deferred unresolved entries for providers selected elsewhere in this step.
        unresolved = [u for u in unresolved if not (u.get("step_id") == step_id and u.get("provider") in selected_map)]
        excluded_list = [{"id": pid, "capabilities": sorted(x["capabilities"])}
                         for pid, x in excluded_map.items() if pid not in selected_map]
        step = {
            "step_id": step_id, "intent": intent, "title": defn["label"],
            "objective": f"{defn['label']} for: {parsed['raw'][:240]}",
            "capabilities": caps, "providers": providers_list,
            "blocked_providers": blocked_list, "deferred_providers": deferred_list,
            "excluded_providers": excluded_list,
            "external_tools": external_tools,
            "methods": defn["methods"],
            "skills": [r["skill"] for r in skills],
            "expected_outputs": list(dict.fromkeys(defn.get("outputs", []) + (constraints.get("expected_outputs") or []))),
            "completion_criteria": [
                "Every capability has at least one selected available provider or an explicit uncovered-capability gap.",
                "Provider responses normalized/deduplicated with provenance and conflicts preserved; no fabricated results.",
                "Blocked/deferred providers and partial failures remain explicit in gaps/unresolved steps.",
                "Required skill routing contracts applied; no existing skill modified.",
            ],
            "status": status,
            "budget": {k: pset.get(k) for k in ("providers_per_capability", "max_pages", "page_limit", "timeout",
                                                "max_retries", "concurrency", "recursion_depth", "max_nodes",
                                                "cache_ttl", "max_bytes")},
            "capability_coverage": step_caps,
        }
        steps.append(step)
    # Explicit include_providers not matched to any capability: record as unresolved (no fabricated routing)
    for inc in sorted(requested_include - included_seen):
        unresolved.append({"step_id": "plan", "type": "include_override_unmatched", "provider": inc,
                           "capability": None, "reason_category": "capability_mismatch",
                           "reason": "include_providers override did not match any planned capability",
                           "impact": "provider not scheduled"})
    # Compile capability coverage sets to lists
    cap_cov_out = {}
    for cap, v in capability_coverage.items():
        cap_cov_out[cap] = {
            "selected": [p for p in PROVIDER_ORDER if p in v["selected"]],
            "deferred": [p for p in PROVIDER_ORDER if p in v["deferred"]],
            "blocked": [p for p in PROVIDER_ORDER if p in v["blocked"]],
        }
    # Top-level gaps dedupe by (step,intent,capability,provider,reason_category)
    seen_gap = set()
    uniq_gaps = []
    for g in gaps:
        key = (g.get("step_id"), g.get("intent"), g.get("capability"), g.get("provider"), g.get("reason_category"), g.get("type"))
        if key not in seen_gap:
            seen_gap.add(key)
            uniq_gaps.append(g)
    # unresolved includes gaps plus explicit profile/excluded entries
    for g in uniq_gaps:
        unresolved.append({k: g.get(k) for k in ("step_id", "intent", "type", "capability", "capabilities", "provider",
                                                 "status", "reason_category", "reason", "impact") if k in g})
    # Dedupe unresolved
    seen_unres = set()
    uniq_unres = []
    for u in unresolved:
        key = json.dumps(u, sort_keys=True, default=str)
        if key not in seen_unres:
            seen_unres.add(key)
            uniq_unres.append(u)
    # Ensure expected outputs are explicit at top level (explicit phrases + intent defaults).
    combined_outputs = list(constraints.get("expected_outputs") or [])
    for st in steps:
        for o in st.get("expected_outputs", []):
            if o not in combined_outputs:
                combined_outputs.append(o)
    constraints["expected_outputs"] = combined_outputs
    constraints["expected_outputs_explicit"] = [o for o in (parsed["constraints"].get("expected_outputs") or [])]
    primary = sorted(intents, key=lambda i: (-INTENT_PRIORITY.get(i, 0), i))[0] if intents else "open_ended_investigation"
    plan_seed = json.dumps({
        "request": parsed["raw"], "profile": profile_cfg["name"], "settings": pset,
        "intents": intents, "entities": [(e["type"], e["canonical"]) for e in entities],
    }, sort_keys=True, default=str)
    plan_id = "plan_" + hashlib.sha256(plan_seed.encode()).hexdigest()[:20]
    scope_warnings: list[dict] = []
    time_sensitive = {"emerging_threat_investigation", "geographic_investigation", "sector_investigation",
                      "campaign_research", "ransomware_investigation", "open_ended_investigation",
                      "actor_research", "attribution_investigation"}
    if any(i in time_sensitive for i in intents) and not constraints.get("temporal"):
        scope_warnings.append({"type": "missing_temporal_window", "severity": "medium",
                               "detail": "request has no explicit timeframe; recency and claim dates may be ambiguous"})
    if "geographic_investigation" in intents and not constraints.get("geography"):
        scope_warnings.append({"type": "missing_geography", "severity": "medium",
                               "detail": "geographic research requested without an explicit country/region constraint"})
    if "sector_investigation" in intents and not constraints.get("sector"):
        scope_warnings.append({"type": "missing_sector", "severity": "medium",
                               "detail": "sector research requested without an explicit sector/vertical constraint"})
    if not entities and any(i in ("ioc_investigation", "bulk_ioc_investigation", "dfir_enrichment", "malware_analysis") for i in intents):
        scope_warnings.append({"type": "missing_indicators", "severity": "high",
                               "detail": "no valid IOC/sample indicator extracted from request; enrichment steps need input"})
    if re.search(r"\b(no indicators|unknown threat|incomplete|unclear|no timeframe)\b", parsed["raw"], re.I):
        scope_warnings.append({"type": "incomplete_request", "severity": "high",
                               "detail": "request explicitly describes missing scope/indicators; preserve as unresolved input gap"})
    plan = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "schema_ref": SCHEMA_VERSION,
        "plan_id": plan_id,
        "created_at": utc_now(),
        "request": parsed["raw"],
        "profile": {"name": profile_cfg["name"], "settings": pset, "overrides": profile_cfg["overrides"],
                    "description": profile_cfg["description"]},
        "intent": {"types": intents, "primary": primary, "compound": len(intents) > 1,
                   "detection": "deterministic_rules"},
        "entities": entities,
        "keywords": parsed["keywords"],
        "constraints": constraints,
        "steps": steps,
        "skills": [all_routes[k] for k in sorted(all_routes)],
        "references": [{"path": p, "reason": r} for p, r in sorted(all_refs.items())],
        "capability_coverage": cap_cov_out,
        "gaps": uniq_gaps,
        "unresolved_steps": uniq_unres,
        "scope_warnings": scope_warnings,
        "completion_criteria": [
            "All planned capabilities are covered by selected available providers or explicit external-research steps; uncovered capabilities are recorded as gaps.",
            "Unavailable, blocked and profile-deferred providers are preserved in gaps/unresolved_steps; no silent termination.",
            "No provider results are fabricated by the planner; execution uses Phase 3 adapters and Phase 4 traversal budgets.",
            "All provider observations are normalized/deduplicated with source provenance, timestamps, unique provider fields and preserved conflicts.",
            "Required skill routing contracts are honored; MARE, DFIR, reporting and detection skills remain unmodified.",
            "Requested outputs are routed to evidence validation/reporting skills with TLP/confidence conventions.",
        ],
        "budgets": {k: pset.get(k) for k in ("providers_per_capability", "max_pages", "page_limit", "timeout",
                                             "max_retries", "concurrency", "recursion_depth", "max_nodes",
                                             "cache_ttl", "max_bytes")},
        "recursion_policy": {"mode": "planning_only", "traversal_engine": "deferred_to_phase4",
                             "depth": pset.get("recursion_depth"), "max_nodes": pset.get("max_nodes")},
        "execution_mode": "plan_only_phase2b",
        "context_optimization": {
            "references_loaded": [p for p in sorted(all_refs)],
            "skills_selected": [k for k in sorted(all_routes)],
            "deterministic_preprocessing": ["entity normalization", "constraint extraction", "intent classification",
                                            "provider status/entitlement filtering", "capability routing"],
            "token_strategy": "Only selected references/skills should be loaded; plan output is compact JSON.",
        },
    }
    return plan




def route_providers_for_capabilities(capabilities, *, env: dict[str, str], health: HealthTracker | None = None,
                                     profile: str = "standard", overrides: dict | list | None = None) -> dict:
    """Reusable capability routing for structured/LLM-supplied investigation plans."""
    pcfg = resolve_profile(profile, overrides)
    pset = pcfg["settings"]
    override_map = {"include_providers": pset.get("include_providers", []),
                    "exclude_providers": pset.get("exclude_providers", [])}
    selected: dict[str, dict] = {}
    blocked: dict[str, dict] = {}
    deferred: dict[str, dict] = {}
    gaps: list[dict] = []
    coverage: dict[str, dict] = {}
    for cap in capabilities:
        res = _providers_for_capability(cap, env, health, pset, override_map)
        for x in res["selected"]:
            s = selected.setdefault(x["id"], {**x, "capabilities": []})
            if cap not in s["capabilities"]:
                s["capabilities"].append(cap)
        for x in res["blocked"]:
            b = blocked.setdefault(x["id"], {**x, "capabilities": []})
            if cap not in b["capabilities"]:
                b["capabilities"].append(cap)
            gaps.append({"type": "provider_unavailable", "capability": cap, "capabilities": [cap],
                         "provider": x["id"], "status": x["status"], "reason_category": x["reason_category"],
                         "reason": x["reason"],
                         "impact": "planned provider unavailable; alternative providers retained" if res["selected"] else "capability uncovered",
                         "source": "registry+health"})
        for x in res["deferred"]:
            d = deferred.setdefault(x["id"], {**x, "capabilities": []})
            if cap not in d["capabilities"]:
                d["capabilities"].append(cap)
        if not res["selected"]:
            gaps.append({"type": "capability_uncovered", "capability": cap, "capabilities": [cap],
                         "provider": None, "status": "blocked", "reason_category": "no_available_provider",
                         "reason": "no selected provider available for capability in current profile/entitlement state",
                         "impact": "capability uncovered", "source": "planner"})
        coverage[cap] = {"selected": [x["id"] for x in res["selected"]],
                         "deferred": [x["id"] for x in res["deferred"]],
                         "blocked": [{"provider": x["id"], "reason_category": x["reason_category"],
                                      "reason": x["reason"]} for x in res["blocked"]]}
    return {
        "profile": pcfg,
        "selected": [selected[p] for p in PROVIDER_ORDER if p in selected],
        "blocked": [blocked[p] for p in PROVIDER_ORDER if p in blocked],
        "deferred": [deferred[p] for p in PROVIDER_ORDER if p in deferred],
        "gaps": gaps,
        "capability_coverage": coverage,
    }


def plan_to_text(plan: dict) -> str:
    """Compact human-readable plan summary (no provider results, no secrets)."""
    lines = []
    lines.append(f"Plan {plan['plan_id']} | profile={plan['profile']['name']} | intent={plan['intent']['primary']} "
                 f"| compound={plan['intent']['compound']}")
    lines.append("Intents: " + ", ".join(plan["intent"]["types"]))
    if plan["entities"]:
        lines.append("Entities: " + ", ".join(f"{e['type']}:{e['canonical']}" for e in plan["entities"]))
    c = plan["constraints"]
    lines.append(f"Constraints: geography={c.get('geography')} sector={c.get('sector')} "
                 f"temporal={c.get('temporal') } outputs={c.get('expected_outputs')}")
    for step in plan["steps"]:
        lines.append(f"\n[{step['step_id']}] {step['title']} ({step['intent']}) status={step['status']}")
        lines.append("  capabilities: " + ", ".join(step["capabilities"]))
        lines.append("  providers: " + (", ".join(f"{p['id']}({p['role']})" for p in step["providers"]) or "(none)"))
        if step["blocked_providers"]:
            lines.append("  blocked: " + ", ".join(f"{p['id']}[{p['reason_category']}]" for p in step["blocked_providers"]))
        if step["deferred_providers"]:
            lines.append("  deferred: " + ", ".join(p["id"] for p in step["deferred_providers"]))
        if step["external_tools"]:
            lines.append("  external tools: " + ", ".join(step["external_tools"]))
        if step["skills"]:
            lines.append("  skills: " + ", ".join(step["skills"]))
    if plan["gaps"]:
        lines.append("\nGaps/unresolved:")
        for g in plan["gaps"]:
            lines.append(f"  - {g.get('step_id')} {g.get('provider') or g.get('capability')}: "
                         f"{g.get('reason_category')} — {g.get('reason')}")
    if plan.get("scope_warnings"):
        lines.append("\nScope warnings:")
        for w in plan["scope_warnings"]:
            lines.append(f"  - {w['type']} ({w['severity']}): {w['detail']}")
    lines.append(f"\nCompletion criteria: {len(plan['completion_criteria'])}; unresolved steps: {len(plan['unresolved_steps'])}")
    return "\n".join(lines)
