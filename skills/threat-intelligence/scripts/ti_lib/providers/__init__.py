"""Phase 3A provider adapter registry."""
from __future__ import annotations

from .base import AdapterError, ProviderAdapter
from .enterprise import EtugenAdapter, KasperskyFFAdapter, KasperskyTipAdapter, VirusTotalAdapter
from .malware import (AbuseIPDBAdapter, CIRCLHashlookupAdapter, HybridAnalysisAdapter,
                      MalShareAdapter, MalwareBazaarAdapter, OTXAdapter, PulsediveAdapter,
                      ThreatBookAdapter, ThreatFoxAdapter, TriageAdapter, URLhausAdapter,
                      YARAifyAdapter)
from .infrastructure import (CensysAdapter, DNSDumpsterAdapter, DriftnetAdapter, FOFAAdapter,
                             LeakIXAdapter, NetlasAdapter, ShodanAdapter, SilentPushAdapter,
                             URLScanAdapter, ValidinAdapter, ZoomEyeAdapter)
from .helpers import (CertSpotterAdapter, CrtShAdapter, CveServicesAdapter, DNSAdapter,
                      FirstEpssAdapter, RDAPAdapter, WhoisAdapter)
from .ransomware import RansomLookAdapter, RansomwareLiveAdapter
from .vulnerabilities import (CisaKevAdapter, GhsaAdapter, MsrcAdapter, NvdAdapter, OpenPhishAdapter,
                              OpenssfMaliciousAdapter, OsvAdapter, PhishTankAdapter)
from .specialized import DiscordAuthorizedAdapter, OffensiveAiIntelAdapter, TelegramPublicAdapter
from .cti import (CyberBriefingAdapter, GitHubAdapter, InternetArchiveAdapter, MalwareNewsAdapter, ORKLAdapter,
                  TwitterApiIoAdapter)
from .content import GenericArticleAdapter, GenericFeedAdapter, IocFeedAdapter
from .knowledge import KnowledgeAdapter

ADAPTERS: dict[str, type[ProviderAdapter]] = {
    "virustotal": VirusTotalAdapter,
    "etugen": EtugenAdapter,
    "kaspersky_tip": KasperskyTipAdapter,
    "kaspersky_ff": KasperskyFFAdapter,
    "otx": OTXAdapter,
    "abuseipdb": AbuseIPDBAdapter,
    "pulsedive": PulsediveAdapter,
    "threatbook": ThreatBookAdapter,
    "malwarebazaar": MalwareBazaarAdapter,
    "threatfox": ThreatFoxAdapter,
    "urlhaus": URLhausAdapter,
    "yaraify": YARAifyAdapter,
    "triage": TriageAdapter,
    "hybrid_analysis": HybridAnalysisAdapter,
    "malshare": MalShareAdapter,
    "circl_hashlookup": CIRCLHashlookupAdapter,
    "shodan": ShodanAdapter,
    "censys": CensysAdapter,
    "fofa": FOFAAdapter,
    "zoomeye": ZoomEyeAdapter,
    "netlas": NetlasAdapter,
    "leakix": LeakIXAdapter,
    "validin": ValidinAdapter,
    "urlscan": URLScanAdapter,
    "silentpush": SilentPushAdapter,
    "driftnet": DriftnetAdapter,
    "dnsdumpster": DNSDumpsterAdapter,
    "rdap": RDAPAdapter,
    "whois": WhoisAdapter,
    "dns": DNSAdapter,
    "certspotter": CertSpotterAdapter,
    "crt_sh": CrtShAdapter,
    "cve_services": CveServicesAdapter,
    "first_epss": FirstEpssAdapter,
    "ransomware_live": RansomwareLiveAdapter,
    "ransomlook": RansomLookAdapter,
    "cisa_kev": CisaKevAdapter,
    "nvd": NvdAdapter,
    "osv": OsvAdapter,
    "ghsa": GhsaAdapter,
    "openssf_malicious": OpenssfMaliciousAdapter,
    "msrc": MsrcAdapter,
    "openphish": OpenPhishAdapter,
    "phishtank": PhishTankAdapter,
    "offensive_ai_intel": OffensiveAiIntelAdapter,
    "telegram_public": TelegramPublicAdapter,
    "discord_authorized": DiscordAuthorizedAdapter,
    "orkl": ORKLAdapter,
    "malware_news": MalwareNewsAdapter,
    "github": GitHubAdapter,
    "internet_archive": InternetArchiveAdapter,
    "cyberbriefing": CyberBriefingAdapter,
    "twitterapi_io": TwitterApiIoAdapter,
    "feed": GenericFeedAdapter,
    "article": GenericArticleAdapter,
    "ioc_feed": IocFeedAdapter,
    "knowledge": KnowledgeAdapter,
}

# Phase 3C promoted all previously deferred adapters.
# No provider adapters remain deferred; future-phase work is the recursive traversal
# engine/tradecraft/attribution, not an adapter.
DEFERRED_TO_3B_3C: set[str] = set()


def register_adapters(registry) -> None:
    for pid, cls in ADAPTERS.items():
        registry.register(pid, cls)


def adapter_class(provider_id: str):
    return ADAPTERS.get(provider_id)


def adapter_operations(provider_id: str) -> list[dict]:
    cls = ADAPTERS.get(provider_id)
    if not cls:
        return []
    out = []
    for name, meta in cls.OPERATIONS.items():
        out.append({"provider": provider_id, "operation": name, "method": meta.get("method", "GET"),
                    "entity_types": meta.get("entity_types", []), "capabilities": meta.get("capabilities", []),
                    "query": bool(meta.get("query")), "auto": bool(meta.get("auto", True)),
                    "priority": meta.get("priority", 50), "description": meta.get("description", "")})
    return sorted(out, key=lambda x: (x["priority"], x["operation"]))
