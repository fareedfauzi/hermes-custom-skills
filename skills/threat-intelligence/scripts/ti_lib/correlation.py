"""Phase 4 deterministic entity resolution, extraction-to-leads and correlation helpers.

Pure deterministic functions (no network) used by the Phase 4 investigation workspace
and recursive engine. External observations/text remain untrusted data; these helpers
preserve provenance and never equate shared infrastructure, malware, tools or aliases
with a common actor identity.
"""
from __future__ import annotations

import hashlib
import json
import re

from .extraction import extract_document
from .planner import ENTITY_CAPABILITIES
from .registry import PROVIDERS
from .schemas import SCHEMA_VERSION, normalize_entity, refang

WORKSPACE_ENTITY_TYPES = {
    "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve", "asn",
    "actor", "campaign", "malware_family", "tool", "ttp", "article", "incident", "victimology", "keyword",
}
TECHNICAL_ENTITY_TYPES = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve", "asn"}
TEXT_ENTITY_TYPE = {"domain": "domain", "ipv4": "ipv4", "ipv6": "ipv6", "url": "url", "md5": "md5",
                    "sha1": "sha1", "sha256": "sha256", "email": "email", "cve": "cve", "asn": "asn"}
STOP_ENTITY_VALUES = {
    "unknown", "none", "n/a", "null", "malware", "actor", "campaign", "tool", "threat", "attack",
    "operation", "report", "analysis", "intelligence", "news", "research", "advisory", "incident",
    "malicious", "benign", "suspicious", "high", "medium", "low", "critical", "info", "informational",
    "true", "false", "yes", "no", "example", "test", "sample", "ref", "comment", "contact", "abuse",
    "legal", "email", "phone", "address", "team", "support", "org", "organization", "registration",
    "rdap", "arin", "handle", "name", "other", "misc", "general",
}
STOP_LEAD_VALUES = {
    "unknown", "none", "n/a", "null", "malware", "actor", "campaign", "tool", "threat", "attack", "operation",
    "report", "analysis", "intelligence", "news", "research", "advisory", "incident", "malicious", "benign",
    "suspicious", "high", "medium", "low", "critical", "info", "informational", "true", "false", "yes", "no",
    "example", "test", "sample", "ref", "comment", "contact", "abuse", "legal", "email", "phone", "address",
    "team", "support", "org", "organization", "registration", "rdap", "arin", "handle", "name", "other",
    "misc", "general",
}
_PROVIDER_HOSTS = set()
for _p in PROVIDERS:
    base = str(_p.get("base_url") or "")
    try:
        from urllib.parse import urlsplit
        h = (urlsplit(base).hostname or "").lower()
        if h:
            _PROVIDER_HOSTS.add(h)
    except Exception:
        pass

_RELATION_STOPWORDS = {"mentions", "related_to", "alias", "aka", "has_alias", "produces", "uses",
                       "targets", "communicates_with", "resolves_to", "belongs_to_asn", "claims_victim"}


def entity_id_for(etype: str, canonical: str) -> str:
    return "ent_" + hashlib.sha256(f"{etype}|{canonical}".encode("utf-8", "replace")).hexdigest()[:16]


def normalize_workspace_entity(value: str, type_hint: str | None = None) -> dict:
    """Normalize technical IOCs and extended investigation entity types without cross-type merging."""
    raw = str(value or "").strip().strip("\"'")
    hint = (type_hint or "").strip().lower().replace("-", "_").replace(" ", "_")
    alias_map = {"malware": "malware_family", "family": "malware_family", "threat_actor": "actor",
                 "group": "actor", "technique": "ttp", "mitre_technique": "ttp", "cve_id": "cve",
                 "hash": "sha256" if re.fullmatch(r"[0-9a-fA-F]{64}", refang(raw)) else "sha1" if re.fullmatch(r"[0-9a-fA-F]{40}", refang(raw)) else "md5" if re.fullmatch(r"[0-9a-fA-F]{32}", refang(raw)) else "",}
    if hint in alias_map:
        hint = alias_map[hint]
    if not raw or len(raw) > 500:
        return {"schema_version": SCHEMA_VERSION, "type": hint or "unknown", "value": raw[:120],
                "canonical": raw[:120], "valid": False, "reason": "invalid_length"}
    if hint in TECHNICAL_ENTITY_TYPES or hint == "":
        ent = normalize_entity(raw, hint if hint in TECHNICAL_ENTITY_TYPES else None)
        if ent.get("valid"):
            canonical = ent["canonical"]
            if ent["type"] == "domain" and canonical in _PROVIDER_HOSTS:
                return {**ent, "valid": False, "reason": "provider_infrastructure_host"}
            return {"schema_version": SCHEMA_VERSION, "type": ent["type"], "value": refang(raw),
                    "canonical": canonical, "valid": True, "reason": ""}
        if hint in TECHNICAL_ENTITY_TYPES:
            return {"schema_version": SCHEMA_VERSION, "type": hint, "value": raw, "canonical": raw,
                    "valid": False, "reason": ent.get("reason") or "invalid_indicator"}
        if hint == "":
            # A non-technical value without an explicit extended hint is not admitted as an entity.
            return {"schema_version": SCHEMA_VERSION, "type": "unknown", "value": raw, "canonical": raw,
                    "valid": False, "reason": "unrecognized_or_invalid_indicator"}
    if hint not in WORKSPACE_ENTITY_TYPES:
        return {"schema_version": SCHEMA_VERSION, "type": hint or "unknown", "value": raw, "canonical": raw,
                "valid": False, "reason": "unsupported_entity_type"}
    cleaned = re.sub(r"\s+", " ", refang(raw)).strip()
    if hint == "ttp":
        m = re.fullmatch(r"(?i)(T\d{4}(?:\.\d{3})?|TA\d{4})", cleaned)
        if not m:
            return {"schema_version": SCHEMA_VERSION, "type": "ttp", "value": raw, "canonical": raw,
                    "valid": False, "reason": "invalid_ttp"}
        canonical = m.group(1).upper()
    elif hint == "cve":
        m = re.fullmatch(r"(?i)(CVE-\d{4}-\d{4,})", cleaned)
        if not m:
            return {"schema_version": SCHEMA_VERSION, "type": "cve", "value": raw, "canonical": raw,
                    "valid": False, "reason": "invalid_cve"}
        canonical = m.group(1).upper()
    else:
        canonical = cleaned.casefold()
        if len(canonical) < 2 or canonical in STOP_ENTITY_VALUES:
            return {"schema_version": SCHEMA_VERSION, "type": hint, "value": raw, "canonical": cleaned,
                    "valid": False, "reason": "generic_or_too_short"}
        if len(canonical) > 160:
            return {"schema_version": SCHEMA_VERSION, "type": hint, "value": raw[:160], "canonical": canonical[:160],
                    "valid": False, "reason": "too_long"}
    return {"schema_version": SCHEMA_VERSION, "type": hint, "value": raw, "canonical": canonical,
            "valid": True, "reason": ""}


def coerce_workspace_entity(obj) -> dict | None:
    """Normalize an existing entity object or raw value into a workspace entity."""
    if isinstance(obj, dict):
        etype = str(obj.get("type") or "").lower()
        raw = obj.get("canonical") or obj.get("value")
        if raw and etype in WORKSPACE_ENTITY_TYPES:
            ent = normalize_workspace_entity(str(raw), etype)
            if ent.get("valid"):
                return ent
        if obj.get("value"):
            return normalize_workspace_entity(str(obj["value"]), etype or None)
    elif isinstance(obj, str):
        return normalize_workspace_entity(obj)
    return None


def _excerpt(text, needle: str, width: int = 240) -> str:
    s = str(text or "")
    n = str(needle or "")
    idx = s.lower().find(n.lower()) if n else -1
    if idx < 0:
        return s[:width]
    a = max(0, idx - width // 3)
    b = min(len(s), idx + len(n) + width // 3)
    return s[a:b].strip()


_KEY_HINTS = {
    "indicator": None, "ioc": None, "observable": None, "ip": "ipv4", "ip_address": "ipv4",
    "ipaddress": "ipv4", "ipv6": "ipv6", "domain": "domain", "hostname": "domain", "host": "domain",
    "url": "url", "link": "url", "href": "url", "sha256": "sha256", "sha1": "sha1", "md5": "md5",
    "file_hash": "sha256", "cve": "cve", "cve_id": "cve", "email": "email", "asn": "asn",
    "actor": "actor", "threat_actor": "actor", "actor_name": "actor", "main_name": "actor",
    "campaign": "campaign", "campaign_name": "campaign", "malware": "malware_family",
    "malware_family": "malware_family", "family": "malware_family", "malware_name": "malware_family",
    "tool": "tool", "tool_name": "tool", "ttp": "ttp", "ttps": "ttp", "technique": "ttp",
    "technique_id": "ttp", "mitre_id": "ttp", "article": "article", "article_id": "article",
    "incident": "incident", "incident_id": "incident", "victim": "victimology",
    "victim_name": "victimology", "victimology": "victimology", "keyword": "keyword",
}


def _hint_from_key(key: str) -> tuple[bool, str | None]:
    k = str(key or "").lower().strip()
    if k in _KEY_HINTS:
        return True, _KEY_HINTS[k]
    for token, hint in (("actor", "actor"), ("campaign", "campaign"), ("malware", "malware_family"),
                        ("family", "malware_family"), ("tool", "tool"), ("ttp", "ttp"),
                        ("technique", "ttp"), ("cve", "cve"), ("domain", "domain"), ("hostname", "domain"),
                        ("ipaddress", "ipv4"), ("ip_address", "ipv4"), ("sha256", "sha256"),
                        ("sha1", "sha1"), ("md5", "md5"), ("url", "url"), ("victim", "victimology"),
                        ("article", "article"), ("incident", "incident"), ("keyword", "keyword")):
        if token in k:
            return True, hint
    return False, None


TEXT_FIELDS = {"summary", "description", "excerpt", "plain_text", "page_excerpt", "content_excerpt",
               "content", "text", "body_excerpt", "message_excerpt", "title", "headline", "llm_title",
               "comment", "notes"}


def extract_text_leads(text: str, *, source_url: str | None = None, max_items: int = 20,
                       technical_only: bool = False) -> list[dict]:
    """Extract deterministic entity candidates from untrusted text using existing extraction utilities.

    technical_only restricts extraction to IOCs/technical entities (used for raw enrichment records
    such as whois/banner text to avoid narrative false positives like generic actor labels).
    """
    if not isinstance(text, str) or len(text.strip()) < 8:
        return []
    doc = extract_document(text[:20000])
    out = []
    seen = set()

    def add(typ, val, excerpt=None):
        if len(out) >= max_items:
            return
        ent = normalize_workspace_entity(str(val), typ)
        if not ent.get("valid"):
            return
        if not _shape_ok(ent["type"], ent["canonical"]):
            return
        key = (ent["type"], ent["canonical"])
        if key in seen:
            return
        seen.add(key)
        out.append({"type": ent["type"], "value": ent["value"], "canonical": ent["canonical"],
                    "excerpt": (excerpt or _excerpt(text, str(val)))[:280],
                    "source_url": source_url, "extraction_method": "deterministic_regex"})

    for rec in doc.get("iocs") or []:
        add(rec.get("type") or "unknown", rec.get("raw") or rec.get("value"), rec.get("excerpt"))
    if not technical_only:
        for rec in doc.get("actors") or []:
            add("actor", rec.get("value"), rec.get("excerpt"))
        for rec in doc.get("campaigns") or []:
            add("campaign", rec.get("value"), rec.get("excerpt"))
        for rec in doc.get("malware_families") or []:
            add("malware_family", rec.get("value"), rec.get("excerpt"))
        for rec in doc.get("tools") or []:
            add("tool", rec.get("value"), rec.get("excerpt"))
        for rec in doc.get("ttps") or []:
            add("ttp", rec.get("value"), rec.get("excerpt"))
    return out


_FILE_EXT_TLDS = {"html", "htm", "php", "asp", "aspx", "js", "json", "xml", "txt", "pdf", "doc", "docx",
                  "xls", "xlsx", "ppt", "pptx", "zip", "rar", "7z", "png", "jpg", "jpeg", "gif", "svg", "exe",
                  "dll", "py", "sh", "css", "md", "csv"}
_NARRATIVE_VERB_STOP = {"targets", "targeting", "targeted", "target", "attacks", "attacking", "attacked",
                        "hacked", "hacks", "hacking", "claims", "claimed", "claiming", "published", "publishes",
                        "reports", "reported", "reporting", "says", "said", "according", "including", "includes",
                        "used", "using", "uses", "hosted", "hosting", "linked", "associated", "known", "called",
                        "named", "new", "latest", "recent", "malware", "ransomware", "trojan", "loader", "stealer",
                        "backdoor", "botnet", "rat", "infected", "victims", "victim", "figures", "shown",
                        "enabling", "allowing", "requiring", "resulting", "leading", "impacting", "affecting",
                        "exploited", "exploiting", "exploitation", "vulnerability", "vulnerabilities", "critical",
                        "unauthenticated", "attackers", "threat", "threats", "based", "affected", "affects"}
_NARRATIVE_FILE_RE = re.compile(r"(?i)\.(?:pdf|html?|php|aspx?|js|json|xml|txt|docx?|xlsx?|pptx?|zip|rar|png|jpe?g|gif|exe|dll)\b")


def _shape_ok(typ: str, val) -> bool:
    raw = str(val or "").strip()
    typ = str(typ or "").lower()
    if not raw:
        return False
    low = raw.casefold()
    if typ == "domain":
        if "." not in low:
            return False
        tld = low.rsplit(".", 1)[-1]
        if tld in _FILE_EXT_TLDS or not re.fullmatch(r"[a-z0-9-]{2,63}", tld):
            return False
        if ".." in low or low.startswith(".") or low.endswith("."):
            return False
    if typ in ("actor", "campaign", "malware_family", "tool", "incident"):
        if len(raw) > 80 or any(ch in raw for ch in ("/", "\\", "@", "\n", "\t")):
            return False
        if _NARRATIVE_FILE_RE.search(raw) or raw.lower().startswith(("http", "www.")):
            return False
        words = raw.split()
        if len(words) > 5:
            return False
        if low in STOP_LEAD_VALUES:
            return False
        first = re.sub(r"[^a-z0-9-]", "", words[0].casefold()) if words else ""
        if first in _NARRATIVE_VERB_STOP:
            return False
        if typ == "malware_family" and low in _NARRATIVE_VERB_STOP:
            return False
    return True


def _sensitive_key(kl: str) -> bool:
    return any(tok in kl for tok in ("secret", "token", "password", "passwd", "authorization", "cookie",
                                     "session", "credential", "api_key", "apikey", "private_key"))


def _sanitize_nested(value, depth: int = 0):
    if depth > 4:
        return None
    if isinstance(value, dict):
        return {k: _sanitize_nested(v, depth + 1) for k, v in value.items()
                if not _sensitive_key(str(k).lower())}
    if isinstance(value, list):
        return [_sanitize_nested(v, depth + 1) for v in value[:20]]
    if isinstance(value, str):
        return value[:280]
    return value


RAW_RECORD_ATTR_TOKENS = ("whois", "rdap", "banner", "raw", "header", "certificate", "cert", "bgp",
                          "registry", "contact", "address", "asn")
EDITORIAL_OBS_TYPES = {"cti_article", "article", "cti_report", "cti_report_matching", "cti_article_intel",
                       "article_extraction", "research_report", "vendor_advisory", "cert_advisory", "advisory",
                       "rss_item", "feed_item", "news", "blog", "report", "incident_report"}
EDITORIAL_TEXT_KEYS = {"summary", "description", "excerpt", "plain_text", "page_excerpt", "content_excerpt",
                       "content", "text", "body_excerpt", "message_excerpt", "title", "headline", "llm_title"}


def _extract_from_value(value, attr: str, source_url: str | None, out: list, seen: set, depth: int = 0,
                        allow_narrative: bool = True, raw_record: bool = False):
    if len(out) >= 30 or depth > 3:
        return
    if isinstance(value, dict):
        # Extraction observations carry {"value": "...", "type": "actor"} etc.
        vtype = str(value.get("type") or "").lower()
        if isinstance(value.get("value"), str) and vtype in WORKSPACE_ENTITY_TYPES:
            _append_candidate(out, seen, vtype, value.get("value"), value.get("excerpt") or str(value.get("value"))[:240], source_url)
        for k, v in list(value.items())[:40]:
            kl = str(k).lower()
            if kl in ("raw_ref", "evidence_refs") or _sensitive_key(kl):
                continue
            if isinstance(v, str) and kl in TEXT_FIELDS:
                tech_only = (not allow_narrative) and kl not in EDITORIAL_TEXT_KEYS
                for rec in extract_text_leads(v, source_url=source_url, max_items=max(0, 30 - len(out)),
                                              technical_only=tech_only):
                    _append_candidate(out, seen, rec["type"], rec["canonical"], rec.get("excerpt"), source_url)
                continue
            known, hint = _hint_from_key(kl)
            if isinstance(v, (str, int, float)) and known and hint:
                _append_candidate(out, seen, hint, str(v), _excerpt(str(value.get("excerpt") or v), str(v)), source_url)
            elif isinstance(v, list) and known:
                for item in v[:10]:
                    if isinstance(item, (str, int, float)):
                        _append_candidate(out, seen, hint or "keyword", str(item), _excerpt(str(item), str(item)), source_url)
            elif isinstance(v, (dict, list)):
                _extract_from_value(v, kl, source_url, out, seen, depth + 1, allow_narrative=allow_narrative,
                                    raw_record=raw_record or kl in RAW_RECORD_ATTR_TOKENS)
    elif isinstance(value, list):
        for item in value[:20]:
            _extract_from_value(item, attr, source_url, out, seen, depth + 1, allow_narrative=allow_narrative,
                                raw_record=raw_record)
    elif isinstance(value, str):
        if raw_record and len(value) > 160:
            return
        if len(value) > 160:
            for rec in extract_text_leads(value, source_url=source_url, max_items=max(0, 30 - len(out)),
                                          technical_only=not allow_narrative):
                _append_candidate(out, seen, rec["type"], rec["canonical"], rec.get("excerpt"), source_url)
        else:
            _, hint = _hint_from_key(attr)
            if hint:
                if hint not in TECHNICAL_ENTITY_TYPES and not allow_narrative:
                    return
                _append_candidate(out, seen, hint, value, _excerpt(value, value), source_url)
            else:
                ent = normalize_workspace_entity(value)
                if ent.get("valid"):
                    _append_candidate(out, seen, ent["type"], ent["canonical"], _excerpt(value, value), source_url)


def _append_candidate(out, seen, typ, val, excerpt, source_url):
    if len(out) >= 30:
        return
    if str(typ or "").lower() in ("actor", "campaign", "malware_family", "tool", "ttp", "incident", "victimology") and \
            str(val or "").strip().casefold() in STOP_LEAD_VALUES:
        return
    ent = normalize_workspace_entity(str(val), typ)
    if not ent.get("valid"):
        return
    if not _shape_ok(ent["type"], ent["canonical"]):
        return
    key = (ent["type"], ent["canonical"])
    if key in seen:
        return
    seen.add(key)
    out.append({"type": ent["type"], "value": ent["value"], "canonical": ent["canonical"],
                "excerpt": str(excerpt or "")[:280], "source_url": source_url,
                "extraction_method": "structured_field"})


def extract_entity_candidates_from_observation(obs: dict) -> list[dict]:
    """Extract follow-up entity candidates from one provider observation with provenance."""
    out, seen = [], set()
    if not isinstance(obs, dict):
        return out
    source_url = None
    pf = obs.get("provider_fields") if isinstance(obs.get("provider_fields"), dict) else {}
    for k in ("url", "source_url", "html_url", "link", "reference"):
        if isinstance(pf.get(k), str) and pf.get(k).startswith(("http://", "https://")):
            source_url = pf[k][:500]
            break
    ent = coerce_workspace_entity(obs.get("entity"))
    if ent:
        safe_val = _sanitize_nested(obs.get("value"))
        _append_candidate(out, seen, ent["type"], ent["canonical"],
                          _excerpt(str(safe_val or ""), ent["canonical"]), source_url)
    attr = str(obs.get("attribute") or "")
    attr_low = attr.lower()
    obs_type = str(obs.get("observation_type") or "").lower()
    editorial = obs_type in EDITORIAL_OBS_TYPES or attr_low in EDITORIAL_TEXT_KEYS
    raw_record = any(tok in attr_low for tok in RAW_RECORD_ATTR_TOKENS) and not editorial
    value = obs.get("value")
    _extract_from_value(value, attr, source_url, out, seen, allow_narrative=editorial,
                        raw_record=raw_record)
    # Also use bounded excerpts / text fields attached to provider_fields if value was structured.
    for txtkey in ("excerpt", "summary", "description", "title", "content_excerpt"):
        if isinstance(pf.get(txtkey), str) and len(pf[txtkey].strip()) >= 12 and len(out) < 30:
            for rec in extract_text_leads(pf[txtkey], source_url=source_url, max_items=max(0, 30 - len(out)),
                                          technical_only=raw_record):
                _append_candidate(out, seen, rec["type"], rec["canonical"], rec.get("excerpt"), source_url)
    return out


def capabilities_for_type(etype: str) -> list[str]:
    """Capabilities used to plan follow-up acquisition for an entity/lead type."""
    if etype in ENTITY_CAPABILITIES:
        return list(ENTITY_CAPABILITIES[etype])
    mapping = {
        "actor": ["threat_actor_intel", "campaign_research", "threat_news", "research_archive", "cti_article_intel"],
        "campaign": ["campaign_research", "threat_actor_intel", "threat_news", "research_archive", "cti_article_intel"],
        "malware_family": ["malware_research", "cti_article_intel", "threat_news", "research_archive", "repository_search"],
        "tool": ["cti_article_intel", "threat_news", "research_archive", "repository_search"],
        "ttp": ["attack_knowledge", "knowledge_lookup", "detection_engineering", "cti_article_intel"],
        "article": ["cti_article_intel", "threat_news", "research_archive", "cti_report_matching"],
        "incident": ["threat_news", "cti_article_intel", "research_archive", "cti_report_matching"],
        "victimology": ["threat_news", "cti_article_intel", "sector_intel"],
        "keyword": ["cti_article_intel", "threat_news", "research_archive", "cti_report_matching"],
    }
    return list(mapping.get(etype, ["threat_news", "cti_article_intel", "research_archive"]))


# ---------------------------------------------------------------------------
# Correlation / conflict / temporal helpers
# ---------------------------------------------------------------------------

CONFLICT_KEY_PATTERNS = (
    ("verdict", ("verdict", "disposition", "maliciousness")),
    ("country", ("country", "country_code")),
    ("status", ("status", "state")),
    ("classification", ("classification", "category", "type_description")),
    ("malware_family", ("malware", "family", "threat_family")),
    ("actor_claim", ("actor", "threat_actor")),
    ("campaign", ("campaign",)),
    ("role", ("role",)),
)
CONFLICT_IGNORE_VALUES = {"", "unknown", "none", "n/a", "null", "unspecified", "not available"}


def _scalar(value):
    if isinstance(value, (str, int, float, bool)):
        s = str(value).strip()
        return s if s else None
    if isinstance(value, dict):
        for k in ("value", "verdict", "status", "classification", "country", "malware_family", "family",
                  "actor", "threat_actor", "campaign", "name", "category"):
            if k in value and isinstance(value[k], (str, int, float, bool)):
                s = str(value[k]).strip()
                if s:
                    return s
    return None


def conflict_semantic_key(obs: dict) -> tuple[str | None, str | None]:
    """Return (semantic_attribute, scalar_value) when observation participates in conflict checks."""
    attr = str(obs.get("attribute") or "").lower()
    val = _scalar(obs.get("value"))
    if val is None:
        return None, None
    for canonical, patterns in CONFLICT_KEY_PATTERNS:
        if any(p in attr for p in patterns):
            if val.lower() in CONFLICT_IGNORE_VALUES or len(val) > 240:
                return None, None
            return canonical, val
    return None, None


def canonical_value_key(value) -> str:
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:
        return str(value)


def observation_event_key(obs: dict) -> str:
    ent = obs.get("entity") if isinstance(obs.get("entity"), dict) else {}
    seed = {
        "entity_type": ent.get("type"), "entity": ent.get("canonical"), "attribute": obs.get("attribute"),
        "observation_type": obs.get("observation_type"), "verdict": obs.get("verdict"),
        "value": canonical_value_key(obs.get("value")),
    }
    return hashlib.sha256(json.dumps(seed, sort_keys=True, default=str).encode()).hexdigest()[:20]


def parse_timestamp(value) -> float | None:
    """Best-effort ISO timestamp to epoch seconds; returns None if not parseable."""
    if not value:
        return None
    s = str(value).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def derive_clusters(observations: list[dict], relationships: list[dict], *, window_days: float = 30.0,
                    max_clusters: int = 100) -> tuple[list[dict], list[dict]]:
    """Derive tentative activity clusters and temporal groups; never produce actor-identity edges."""
    clusters = []
    obs_by_entity: dict[str, list[dict]] = {}
    for o in observations:
        if not isinstance(o, dict):
            continue
        ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
        eid = ent.get("workspace_entity_id") or entity_id_for(ent.get("type", "unknown"), ent.get("canonical", ""))
        obs_by_entity.setdefault(eid, []).append(o)
    # Temporal event clusters per entity within window based on timestamps.
    for eid, items in sorted(obs_by_entity.items())[:max_clusters]:
        timed = []
        for o in items:
            ts = parse_timestamp(o.get("first_seen") or o.get("retrieved_at") or o.get("published"))
            if ts is not None:
                timed.append((ts, o))
        if len(timed) >= 2:
            timed.sort(key=lambda x: x[0])
            window = window_days * 86400.0
            current = [timed[0]]
            groups = []
            for ts, o in timed[1:]:
                if ts - current[-1][0] <= window:
                    current.append((ts, o))
                else:
                    groups.append(current)
                    current = [(ts, o)]
            groups.append(current)
            for grp in groups:
                if len(grp) >= 2:
                    obs_ids = sorted({str(o.get("observation_id")) for _, o in grp})
                    providers = sorted({str(o.get("provider")) for _, o in grp if o.get("provider")})
                    clusters.append({
                        "cluster_id": "clu_" + hashlib.sha256(f"{eid}|temporal|{','.join(obs_ids)}".encode()).hexdigest()[:16],
                        "cluster_type": "temporal_activity",
                        "basis": f"same entity observations within {window_days:g} days",
                        "entity_ids": [eid],
                        "observation_ids": obs_ids,
                        "providers": providers,
                        "window_days": window_days,
                        "start": grp[0][1].get("first_seen") or grp[0][1].get("retrieved_at"),
                        "end": grp[-1][1].get("first_seen") or grp[-1][1].get("retrieved_at"),
                        "tentative": True,
                        "identity_inference": False,
                    })
    # Co-occurrence clusters from shared evidence query (e.g., same article/acquisition query).
    by_evidence_scope: dict[str, list[dict]] = {}
    for o in observations:
        if not isinstance(o, dict):
            continue
        ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
        if ent.get("type") == "article":
            continue
        qid = o.get("query_id")
        prov = o.get("provider")
        if not qid:
            continue
        by_evidence_scope.setdefault(f"{prov}|{qid}", []).append(o)
    for scope, items in sorted(by_evidence_scope.items())[:max_clusters]:
        eids = sorted({(o.get("entity") or {}).get("workspace_entity_id") or
                       entity_id_for((o.get("entity") or {}).get("type", "unknown"),
                                     (o.get("entity") or {}).get("canonical", ""))
                       for o in items if isinstance(o.get("entity"), dict)})
        if len(eids) < 2:
            continue
        obs_ids = sorted({str(o.get("observation_id")) for o in items})
        providers = sorted({str(o.get("provider")) for o in items if o.get("provider")})
        clusters.append({
            "cluster_id": "clu_" + hashlib.sha256(f"{scope}|{'|'.join(eids)}".encode()).hexdigest()[:16],
            "cluster_type": "evidence_cooccurrence",
            "basis": "entities observed under the same provider query/evidence",
            "entity_ids": eids[:20],
            "observation_ids": obs_ids[:50],
            "providers": providers,
            "tentative": True,
            "identity_inference": False,
        })
    # Derived tentative relationships only: co-occurrence (never actor identity / same_as / alias merge).
    derived = []
    for scope, items in sorted(by_evidence_scope.items())[:max_clusters]:
        ents = []
        for o in items:
            ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
            if not ent.get("canonical") or ent.get("type") in ("article", "keyword"):
                continue
            key = (ent.get("type", "unknown"), ent.get("canonical"))
            if key not in [(e.get("type"), e.get("canonical")) for e in ents]:
                ents.append({"type": ent.get("type", "unknown"), "canonical": ent.get("canonical")})
        if len(ents) > 4:
            ents = ents[:4]
        for i in range(len(ents)):
            for j in range(i + 1, len(ents)):
                a, b = ents[i], ents[j]
                if a["canonical"] == b["canonical"] and a["type"] == b["type"]:
                    continue
                derived.append({
                    "source": {"type": a["type"], "canonical": a["canonical"]},
                    "target": {"type": b["type"], "canonical": b["canonical"]},
                    "relation": "tentative_co_occurrence",
                    "origin": "derived",
                    "tentative": True,
                    "confidence": "low",
                    "basis": "same provider query/evidence; not identity or attribution",
                    "evidence_scope": scope,
                })
    return clusters[:max_clusters * 2], derived[:max_clusters * 2]
