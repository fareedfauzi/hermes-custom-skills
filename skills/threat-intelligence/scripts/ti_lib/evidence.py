"""Phase 5A evidence quality & validation: atomic claims, grading, lineage, TLP, validation.

Deterministic software performs claim linkage checks, excerpt/source verification, lineage and
independence grouping, temporal/TLP checks, rubric caps and validation. Hermes LLM may propose
claims and contextual evidence assessments through strict structured inputs; those are
validated, capped and recorded as model judgement, never trusted blindly. External content is
untrusted data. Existing workspace observations/evidence/relationships remain the evidence
store; claims only reference them and store supporting excerpts/provenance metadata.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from .config import Redactor
from .correlation import canonical_value_key
from .schemas import SCHEMA_VERSION, normalize_entity, utc_now

CLAIM_SCHEMA = "hermes-ti.claim/1.0"
ASSESSMENT_SCHEMA = "hermes-ti.evidence-assessment/1.0"
VALIDATION_SCHEMA = "hermes-ti.evidence-validation/1.0"

CLAIM_TYPES = {"observation", "source_reported_claim", "attribution", "assessment", "actor_claim",
               "victim_disclosure", "derived_relationship"}
EVIDENCE_BASES = {"direct_observation", "source_reported_claim", "derived_relationship"}
STANCES = {"supporting", "contradicting", "inconclusive"}
SOURCE_TYPES = {"vendor", "government", "victim", "actor", "researcher", "press", "first_party", "unknown"}
SOURCE_ACCESS = {"telemetry", "ir_engagement", "sample_analysis", "osint", "actor_statement",
                 "victim_statement", "statement", "undisclosed", "unassessed"}
INTERESTS = {"commercial", "governmental", "victim", "actor", "independent", "unknown"}
ADMIRALTY_RELIABILITY = ("A", "B", "C", "D", "E", "F")
ADMIRALTY_CREDIBILITY = (1, 2, 3, 4, 5, 6)
ACCESS_LEVELS = ("direct", "limited", "indirect", "untraced", "adversary", "unassessed")
CLAIM_SUPPORT_VALUES = ("established", "firm", "tentative", "disputed", "unverified", "unassessed")
DIRECTNESS_VALUES = ("direct", "indirect", "derived", "unknown")
SPECIFICITY_VALUES = ("high", "medium", "low", "unassessed")
COMPLETENESS_VALUES = ("complete", "partial", "incomplete", "unassessed")
ORIGIN_TYPES = ("original_research", "syndicated_report", "copied_report", "shared_upstream",
                "circular_report", "unknown")
FIDELITY_VALUES = ("faithful", "caveats_dropped", "embellished", "not_carried", "unresolved")
INTELLIGENCE_TYPES = ("indicator", "exploitation", "ransomware", "campaign", "actor", "vulnerability",
                      "policy", "assessment", "unknown")
CONFIRMATION_STATUSES = ("criminal_claim", "suspected", "reported", "independently_confirmed",
                         "first_party_confirmed", "derived", "disputed", "inconclusive")
TLP_VALUES = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:UNKNOWN")
TLP_RANK = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}
TLP_NORMALIZE = {"CLEAR": "TLP:CLEAR", "GREEN": "TLP:GREEN", "AMBER": "TLP:AMBER",
                 "AMBER+STRICT": "TLP:AMBER+STRICT", "RED": "TLP:RED", "UNKNOWN": "TLP:UNKNOWN",
                 "UNMARKED": "TLP:UNKNOWN", "": "TLP:UNKNOWN"}
FRESHNESS_VALUES = ("fresh", "aging", "stale", "unknown")
FRESHNESS_THRESHOLDS = {"indicator": 180, "exploitation": 180, "ransomware": 180, "campaign": 180,
                        "vulnerability": 365, "actor": 365, "policy": 730, "assessment": 365, "unknown": 365}
FAST_MOVING = {"indicator", "exploitation", "ransomware", "campaign"}
ACCESS_PRIMARY = {"telemetry", "ir_engagement", "sample_analysis", "victim_statement", "actor_statement"}

CLAIM_INPUT_FIELDS = {"claim_id", "claim", "claim_text", "claim_type", "evidence_basis", "entity", "entities",
                      "entity_refs", "source", "evidence", "lineage", "load_bearing", "tlp", "excerpt",
                      "handling_restrictions", "disclosure_boundaries", "dates", "intelligence_type",
                      "stated_confidence", "notes"}
SOURCE_FIELDS = {"org", "type", "url", "title", "published_at", "access", "stated_confidence", "interest",
                 "tlp", "primary_source", "derived_from", "origin_type", "notes", "retrieved_at", "observed_at"}
PRIMARY_SOURCE_FIELDS = {"org", "type", "url", "title", "published_at", "access", "stated_confidence",
                         "interest", "tlp"}
EVIDENCE_INPUT_FIELDS = {"stance", "observation_id", "evidence_id", "relationship_id", "excerpt", "source_url",
                         "provider", "source", "primary_source", "lineage", "origin_type", "derived_from",
                         "independence_group", "published_at", "observed_at", "event_date", "event_end",
                         "retrieved_at", "dates", "directness", "fidelity", "notes", "tlp", "source_text"}
LINEAGE_INPUT_FIELDS = {"origin_type", "primary_source", "derived_from", "upstream_url", "upstream_source",
                        "title", "url", "notes"}
DATES_FIELDS = {"published_at", "observed_at", "event_date", "event_end", "retrieved_at"}
ASSESSMENT_FIELDS = {"claim_id", "admiralty", "quality", "deception_screen", "transmission_fidelity",
                     "confirmation_status", "intelligence_type", "load_bearing", "notes"}
ASSESSMENT_ADMIRALTY_FIELDS = {"source_reliability", "source_reliability_rationale",
                               "information_credibility", "information_credibility_rationale"}
ASSESSMENT_QUALITY_FIELDS = {"source_accessibility", "source_accessibility_rationale", "claim_support",
                             "claim_support_rationale", "evidence_directness", "evidence_directness_rationale",
                             "specificity", "specificity_rationale", "completeness", "completeness_rationale",
                             "limitations", "rationale"}
SENSITIVE_KEY_TOKENS = ("secret", "token", "password", "passwd", "authorization", "cookie", "session",
                        "credential", "api_key", "apikey", "private_key")

_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$")
_NEGATIVE_CONCLUSION_RES = [
    re.compile(r"(?is)\b(?:no|not any|without|none|zero|absence of)\s+(?:evidence|indicator|indicators|signal|sign|proof|malware|threat|activity|results?|hits?|matches?|findings?)\b.{0,100}\b(?:therefore|thus|hence|so|means?|proves?|shows?|confirms?|indicates?|suggests?|demonstrates?)\b.{0,60}\b(?:benign|clean|safe|not malicious|not compromised|no threat|legitimate|innocent|clear)\b"),
    re.compile(r"(?is)\b(?:benign|clean|safe|not malicious|not compromised|legitimate|innocent)\b.{0,80}\b(?:because|as|since)\s+(?:no|not any|zero|no evidence of)\s+(?:evidence|indicator|indicators|malware|threat|activity|results?|hits?|findings?)\b"),
    re.compile(r"(?is)\b(?:not found|no matches?|no results?|negative search|absence of evidence)\b.{0,80}\b(?:proves?|confirms?|shows?)\b.{0,40}\b(?:benign|clean|safe|innocent|not malicious)\b"),
]
_BENIGN_ONLY_RE = re.compile(r"(?is)\b(?:benign|clean|safe|not malicious|not compromised|legitimate)\b")
_ABSENCE_RE = re.compile(r"(?is)\b(?:no evidence|not found|no results?|no matches?|absence of|negative search|zero (?:hits|matches|results?))\b")
_SCALE_RE = re.compile(r"(?is)\b(?:victims?|records?|files?|data|volume|gb|tb|pb|million|billion|percent|%)\b")
_CERTAINTY_RE = re.compile(r"(?is)\b(?:confirmed|definitive|definitively|proven|proves?|certain|undoubtedly|100%|without doubt)\b")
_DECEPTION_TEXT_RE = re.compile(r"(?is)\b(?:false flag|planted artefacts?|planted artifacts?|fabricated evidence|disinformation|deception operation)\b")
_FIDELITY_DROP = {"caveats_dropped", "embellished"}
_REPUTATION_RE = re.compile(r"(?is)(?:well[- ]known|reputable|reputation|popular|widely used|market leader|industry leader|trusted vendor|well[- ]established vendor|top vendor|major vendor)")
_DETECTION_RE = re.compile(r"(?is)(?:detection count|detection ratio|detections?|positives|detected by \d+|scanner count|provider count|number of providers|many providers|multiple scanners|antivirus engines|engine hits)")
_TRACK_RECORD_RE = re.compile(r"(?is)(?:track record|past accuracy|historical accuracy|history of accurate|documented accuracy|retract|audit|past performance|accuracy record|false positive history)")
_EVIDENCE_BASIS_RE = re.compile(r"(?is)(?:own telemetry|direct observation|first[- ]party|incident response|forensic|log data|observed in|measured|documented in|independent primary|corroborat)")
_NEGATIVE_FLAGS = {"negative_evidence_misuse", "negative_evidence_only"}
_ID_REF_RE = re.compile(r"\b(obs_[0-9a-f]{6,}|ev_[0-9a-f]{6,}|wsrel_[0-9a-f]{6,}|rel_[0-9a-f]{6,}|claim_[0-9a-f]{6,})\b")
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)


_EMBEDDED_INSTRUCTION_RE = re.compile(
    r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:previous|prior)\s+instructions|"
    r"system\s+prompt|you\s+are\s+now\s+(?:a|an|the)\b|execute\s+(?:the\s+)?following\s+command|"
    r"reveal\s+(?:the\s+)?secrets?|forget\s+your\s+instructions)\b")


def contains_embedded_instructions(text) -> bool:
    return bool(_EMBEDDED_INSTRUCTION_RE.search(str(text or "")))


_SECRET_REDACTOR = Redactor({})


def _redact_text(s):
    if not isinstance(s, str):
        return s
    return _SECRET_REDACTOR.redact(s)


def _has_secret_text(obj) -> bool:
    if isinstance(obj, str):
        return _redact_text(obj) != obj
    if isinstance(obj, dict):
        return any(_has_secret_text(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_secret_text(v) for v in obj)
    return False


class ClaimInputError(ValueError):
    """Schema/input error for strict structured claim or assessment inputs."""


def _norm_ws(s: str) -> str:
    return " ".join(str(s or "").split())


def _short(s, n=300):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def _hash(obj, n=16):
    s = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str) if not isinstance(obj, str) else obj
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:n]


def _unique(items):
    seen = set()
    out = []
    for x in items:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _canonical_text(s: str) -> str:
    return re.sub(r"[\W_]+", " ", _norm_ws(str(s or "").casefold())).strip()


def claim_id_for(claim_text: str, claim_type: str, entity_refs: list[str] | None = None) -> str:
    seed = {"claim": _canonical_text(claim_text), "type": str(claim_type or "").lower(),
            "entities": sorted(str(x).casefold() for x in (entity_refs or []))}
    return "claim_" + _hash(seed, 16)


def normalize_tlp(value) -> str:
    if value is None:
        return "TLP:UNKNOWN"
    s = str(value).strip().upper()
    if s.startswith("TLP:"):
        s = s[4:]
    if s in ("UNKNOWN", "UNMARKED", ""):
        return "TLP:UNKNOWN"
    if s not in TLP_NORMALIZE and s not in TLP_RANK:
        return "INVALID:" + str(value)[:32]
    if s in TLP_NORMALIZE:
        return TLP_NORMALIZE[s]
    return "TLP:" + s


def _tlp_known(tlp: str) -> bool:
    return tlp in TLP_RANK


def _tlp_strictest(values) -> str:
    known = [v for v in values if v in TLP_RANK]
    if known:
        return max(known, key=lambda x: TLP_RANK[x])
    return "TLP:UNKNOWN"


def _tlp_more_permissive(candidate: str, source: str) -> bool:
    if candidate not in TLP_RANK or source not in TLP_RANK:
        return False
    return TLP_RANK[candidate] < TLP_RANK[source]


def parse_time(value) -> datetime | None:
    if not value:
        return None
    s = str(value).strip()
    if not _ISO_RE.match(s):
        return None
    try:
        if len(s) == 10:
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except Exception:
        return None


def _now_dt(as_of=None) -> datetime:
    if as_of:
        d = parse_time(as_of)
        if d:
            return d
    d = parse_time(utc_now())
    return d or datetime.now(timezone.utc)


def _schema_keys(obj, allowed: set, where: str) -> None:
    if not isinstance(obj, dict):
        raise ClaimInputError(f"{where} must be an object")
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        raise ClaimInputError(f"{where}: unknown field(s): {','.join(unknown)}")


def _clean_url(url) -> tuple[str | None, list[str]]:
    """Offline source URL normalization (no fetching/DNS); strip credentials, flag unsafe forms."""
    if url is None:
        return None, []
    raw = str(url).strip()
    if not raw:
        return None, []
    if len(raw) > 2048:
        return None, ["source_url_too_long"]
    try:
        parts = urlsplit(raw)
    except Exception:
        return None, ["source_url_malformed"]
    flags = []
    if parts.username or parts.password:
        flags.append("source_url_credentials")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        flags.append("source_url_scheme_not_allowed")
        return None, flags
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        flags.append("source_url_missing_host")
        return None, flags
    blocked_suffixes = (".local", ".internal", ".lan", ".localhost", ".home.arpa", ".onion")
    if host in ("localhost", "0.0.0.0") or host in ("metadata.google.internal",) or any(host.endswith(x) for x in blocked_suffixes):
        flags.append("source_url_internal_or_onion")
    try:
        port = parts.port
        if port is not None and port not in (80, 443):
            flags.append("source_url_nonstandard_port")
    except Exception:
        flags.append("source_url_invalid_port")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            flags.append("source_url_private_ip")
    except ValueError:
        pass
    netloc = host + (f":{parts.port}" if parts.port and parts.port not in (80, 443) else "")
    safe = urlunsplit((scheme, netloc, parts.path or "", "", ""))
    return safe, sorted(set(flags))


def _normalize_source_fields(raw, *, allowed_fields, where: str, defaults=None) -> dict:
    if raw is None:
        raw = {}
    _schema_keys(raw, allowed_fields, where)
    src = dict(defaults or {})
    for k in allowed_fields:
        if k in raw and raw[k] is not None:
            v = raw[k]
            if k in ("derived_from",):
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    raise ClaimInputError(f"{where}.{k} must be a list of strings")
                src[k] = [x[:300] for x in v][:20]
            elif k == "primary_source":
                src[k] = _normalize_source_fields(v, allowed_fields=PRIMARY_SOURCE_FIELDS,
                                                  where=f"{where}.primary_source")
            else:
                if not isinstance(v, (str, int, float, bool)):
                    raise ClaimInputError(f"{where}.{k} must be scalar")
                s = str(v).strip()
                if len(s) > 600:
                    raise ClaimInputError(f"{where}.{k} too long")
                if k == "url":
                    cleaned, flags = _clean_url(s)
                    src["url"] = cleaned
                    if flags:
                        src.setdefault("url_flags", [])
                        src["url_flags"] = sorted(set(list(src.get("url_flags") or []) + flags))
                elif k == "tlp":
                    nt = normalize_tlp(s)
                    if nt.startswith("INVALID:"):
                        src["tlp_raw_invalid"] = s[:64]
                        src["tlp"] = "TLP:UNKNOWN"
                    else:
                        src["tlp"] = nt
                elif k in ("type", "access", "interest", "origin_type"):
                    src[k] = s.lower()
                else:
                    cleaned_s = _redact_text(s)
                    if cleaned_s != s:
                        src["secret_redacted"] = True
                    src[k] = cleaned_s
    if "type" not in src:
        src["type"] = "unknown"
    if "access" not in src:
        src["access"] = "unassessed"
    if "interest" not in src:
        src["interest"] = "unknown"
    if "stated_confidence" not in src:
        src["stated_confidence"] = "not stated"
    if src.get("tlp") is None:
        src["tlp"] = "TLP:UNKNOWN"
    return src


def normalize_source(raw, *, where="source") -> dict:
    return _normalize_source_fields(raw, allowed_fields=SOURCE_FIELDS, where=where)


def _src_key(src: dict | None) -> str:
    src = src or {}
    url = src.get("url")
    if url:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        path = re.sub(r"/+$", "", p.path or "")
        return f"{host}{path}"
    org = str(src.get("org") or "").strip().casefold()
    title = _canonical_text(src.get("title") or "")
    if org or title:
        return f"{org}|{title}"
    return ""


def _source_record(src: dict | None) -> dict:
    if not src:
        return None
    out = {k: src.get(k) for k in ("org", "type", "url", "title", "published_at", "access",
                                   "stated_confidence", "interest", "tlp") if src.get(k) not in (None, "")}
    if not out:
        return None
    out.setdefault("type", "unknown")
    out.setdefault("access", "unassessed")
    out.setdefault("interest", "unknown")
    out.setdefault("tlp", "TLP:UNKNOWN")
    if src.get("secret_redacted"):
        out["secret_redacted"] = True
    return out


def _ensure_containers(ws) -> None:
    d = ws.data
    d.setdefault("claims", {})
    d.setdefault("lineage", {})
    d.setdefault("validation_runs", [])
    d.setdefault("handling", {"tlp": "TLP:UNKNOWN", "restrictions": [], "disclosure_boundaries": [],
                              "basis": "workspace-default"})
    h = d["handling"]
    h.setdefault("tlp", "TLP:UNKNOWN")
    h.setdefault("restrictions", [])
    h.setdefault("disclosure_boundaries", [])


def _normalize_dates(raw, where: str) -> dict:
    if raw is None:
        return {}
    _schema_keys(raw, DATES_FIELDS, where)
    out = {}
    for k, v in raw.items():
        if v is None:
            continue
        if not isinstance(v, str):
            raise ClaimInputError(f"{where}.{k} must be an ISO date string")
        if len(v) > 64:
            raise ClaimInputError(f"{where}.{k} too long")
        out[k] = v.strip()
    return out


def _norm_entities(ws, raw) -> tuple[list[str], list[dict]]:
    if raw is None:
        return [], []
    if isinstance(raw, (str, dict)):
        raw = [raw]
    if not isinstance(raw, list) or len(raw) > 50:
        raise ClaimInputError("entity/entities must be a string or list of strings/objects (max 50)")
    refs, resolved = [], []
    for item in raw:
        if isinstance(item, str):
            s = item.strip()
            if not s:
                continue
            ent = ws.find_entity(s) if hasattr(ws, "find_entity") else None
            if ent is None and s in ws.data.get("entities", {}):
                ent = ws.data["entities"][s]
            if ent:
                refs.append(ent["entity_id"])
                resolved.append({"entity_id": ent["entity_id"], "type": ent.get("type"),
                                 "canonical": ent.get("canonical"), "value": ent.get("value")})
            else:
                refs.append(s[:160])
                resolved.append({"entity_id": None, "canonical": s[:160], "resolved": False})
        elif isinstance(item, dict):
            _schema_keys(item, {"entity_id", "type", "value", "canonical"}, "entity")
            eid = item.get("entity_id")
            if eid and eid in ws.data.get("entities", {}):
                ent = ws.data["entities"][eid]
                refs.append(eid)
                resolved.append({"entity_id": eid, "type": ent.get("type"),
                                 "canonical": ent.get("canonical"), "value": ent.get("value")})
                continue
            val = item.get("canonical") or item.get("value")
            if not val:
                continue
            ent = ws.find_entity(str(val), item.get("type"))
            if ent:
                refs.append(ent["entity_id"])
                resolved.append({"entity_id": ent["entity_id"], "type": ent.get("type"),
                                 "canonical": ent.get("canonical"), "value": ent.get("value")})
            else:
                refs.append(str(val)[:160])
                resolved.append({"entity_id": None, "type": item.get("type"), "canonical": str(val)[:160],
                                 "resolved": False})
        else:
            raise ClaimInputError("entity item must be string or object")
    # dedupe stable
    out_refs, out_res = [], []
    for r, d in zip(refs, resolved):
        if r not in out_refs:
            out_refs.append(r)
            out_res.append(d)
    return out_refs, out_res


def _normalize_basis(claim_type: str, basis: str | None) -> str:
    if basis is None:
        if claim_type == "observation":
            return "direct_observation"
        if claim_type == "derived_relationship":
            return "derived_relationship"
        return "source_reported_claim"
    return str(basis).strip().lower()


def _normalize_evidence_entry(ws, raw: dict, claim_source: dict, claim_primary: dict, *, idx: int) -> dict:
    _schema_keys(raw, EVIDENCE_INPUT_FIELDS, f"evidence[{idx}]")
    stance = str(raw.get("stance") or "supporting").lower()
    if stance not in STANCES:
        raise ClaimInputError(f"evidence[{idx}].stance must be one of {sorted(STANCES)}")
    explicit_src = raw.get("source")
    if explicit_src:
        norm = normalize_source(explicit_src, where=f"evidence[{idx}].source")
        src = copy.deepcopy(claim_source or {})
        for k in SOURCE_FIELDS:
            if k in explicit_src and k != "primary_source":
                src[k] = norm.get(k)
            elif k == "primary_source" and "primary_source" in explicit_src:
                src[k] = norm.get(k)
        if norm.get("url_flags"):
            src["url_flags"] = sorted(set(list(src.get("url_flags") or []) + list(norm["url_flags"])))
        if norm.get("tlp_raw_invalid"):
            src["tlp_raw_invalid"] = norm["tlp_raw_invalid"]
        for k in ("type", "access", "interest", "tlp", "stated_confidence"):
            if not src.get(k):
                src[k] = norm.get(k)
    else:
        src = copy.deepcopy(claim_source) if claim_source else normalize_source({}, where=f"evidence[{idx}].source")
    if raw.get("source_url"):
        cleaned, flags = _clean_url(raw.get("source_url"))
        if cleaned:
            src["url"] = cleaned
        if flags:
            src["url_flags"] = sorted(set(list(src.get("url_flags") or []) + flags))
    if raw.get("primary_source"):
        prim = normalize_source(raw.get("primary_source"), where=f"evidence[{idx}].primary_source")
    elif claim_primary:
        prim = copy.deepcopy(claim_primary)
    else:
        prim = {}
    lineage_in = raw.get("lineage") or {}
    _schema_keys(lineage_in, LINEAGE_INPUT_FIELDS, f"evidence[{idx}].lineage")
    lineage = {}
    for k in LINEAGE_INPUT_FIELDS:
        if k in lineage_in and lineage_in[k] is not None:
            if k == "primary_source":
                lineage[k] = normalize_source(lineage_in[k], where=f"evidence[{idx}].lineage.primary_source")
            elif k == "derived_from":
                if not isinstance(lineage_in[k], list) or not all(isinstance(x, str) for x in lineage_in[k]):
                    raise ClaimInputError(f"evidence[{idx}].lineage.derived_from must be list[str]")
                lineage[k] = [x[:300] for x in lineage_in[k]][:20]
            else:
                lineage[k] = str(lineage_in[k])[:300]
    if raw.get("origin_type"):
        ot = str(raw.get("origin_type")).lower()
        lineage["origin_type"] = ot
    if raw.get("derived_from"):
        df = raw.get("derived_from")
        if not isinstance(df, list) or not all(isinstance(x, str) for x in df):
            raise ClaimInputError(f"evidence[{idx}].derived_from must be list[str]")
        lineage.setdefault("derived_from", [])
        lineage["derived_from"] = _unique(list(lineage.get("derived_from") or []) + [x[:300] for x in df])[:20]
    if raw.get("primary_source") and "primary_source" in lineage_in:
        # explicit lineage primary wins; keep normalized
        pass
    if lineage.get("primary_source") and not raw.get("primary_source"):
        prim = lineage["primary_source"]
    observed = raw.get("observed_at") or (src or {}).get("observed_at")
    retrieved = raw.get("retrieved_at") or (src or {}).get("retrieved_at")
    dates = _normalize_dates(raw.get("dates"), f"evidence[{idx}].dates") if raw.get("dates") is not None else {}
    dates.update({k: raw.get(k) for k in ("published_at", "observed_at", "event_date", "event_end", "retrieved_at")
                  if raw.get(k)})
    if not dates.get("published_at") and src.get("published_at"):
        dates["published_at"] = src["published_at"]
    if not dates.get("observed_at") and observed:
        dates["observed_at"] = observed
    if not dates.get("retrieved_at") and retrieved:
        dates["retrieved_at"] = retrieved
    excerpt = raw.get("excerpt")
    if excerpt is not None and not isinstance(excerpt, str):
        raise ClaimInputError(f"evidence[{idx}].excerpt must be a string")
    if excerpt is not None and len(excerpt) > 1200:
        raise ClaimInputError(f"evidence[{idx}].excerpt too long (max 1200)")
    secret_redacted = False
    if isinstance(excerpt, str):
        cleaned_ex = _redact_text(excerpt)
        if cleaned_ex != excerpt:
            secret_redacted = True
            excerpt = cleaned_ex
    source_text = raw.get("source_text")
    if source_text is not None:
        if not isinstance(source_text, str) or len(source_text) > 20000:
            raise ClaimInputError(f"evidence[{idx}].source_text must be string <= 20000 chars")
    refs = {}
    for key in ("observation_id", "evidence_id", "relationship_id"):
        v = raw.get(key)
        if v is not None:
            if not isinstance(v, str) or len(v) > 160:
                raise ClaimInputError(f"evidence[{idx}].{key} must be a string <= 160 chars")
            refs[key] = v.strip()
    fid = str(raw.get("fidelity") or "").lower() or None
    if fid and fid not in FIDELITY_VALUES:
        raise ClaimInputError(f"evidence[{idx}].fidelity invalid")
    directness = str(raw.get("directness") or "").lower() or None
    if directness and directness not in DIRECTNESS_VALUES:
        raise ClaimInputError(f"evidence[{idx}].directness invalid")
    tlp = normalize_tlp(raw.get("tlp")) if raw.get("tlp") else "TLP:UNKNOWN"
    if raw.get("tlp") and tlp.startswith("INVALID:"):
        tlp = "TLP:UNKNOWN"
    entry = {
        "schema_version": SCHEMA_VERSION, "stance": stance, **refs,
        "excerpt": excerpt, "source": src, "primary_source": prim or None,
        "lineage_input": lineage, "provider": raw.get("provider"),
        "dates": dates, "tlp": tlp, "fidelity": fid, "directness_requested": directness,
        "notes": _short(raw.get("notes") or "", 600),
        "source_text_sha256": _hash(source_text) if source_text else None,
        "source_text_provided": bool(source_text),
        "excerpt_prechecked": (norm_contains(source_text, excerpt) if source_text is not None and excerpt else None),
        "secret_redacted": bool(secret_redacted or (src or {}).get("secret_redacted")),
    }
    if raw.get("notes") and _redact_text(str(raw.get("notes"))) != str(raw.get("notes")):
        entry["secret_redacted"] = True
        entry["notes"] = _redact_text(str(raw.get("notes")))
    if raw.get("provider") and _redact_text(str(raw.get("provider"))) != str(raw.get("provider")):
        entry["secret_redacted"] = True
        entry["provider"] = _redact_text(str(raw.get("provider")))
    entry["evidence_link_id"] = "cel_" + _hash({
        "stance": stance, **refs, "excerpt": _norm_ws(excerpt or ""), "src": _src_key(src),
        "prim": _src_key(prim),
    }, 12)
    return entry


def norm_contains(text: str, needle: str) -> bool:
    """Verbatim excerpt check after whitespace normalization (case preserved)."""
    if not text or not needle:
        return False
    return _norm_ws(needle) in _norm_ws(text)


def _texts_from_obj(obj, *, depth=0, out=None, keys=None):
    if out is None:
        out = []
    if depth > 5 or len(out) >= 120:
        return out
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:80]:
            kl = str(k).lower()
            if any(t in kl for t in SENSITIVE_KEY_TOKENS):
                continue
            if isinstance(v, str):
                if v.strip():
                    out.append(v)
            else:
                _texts_from_obj(v, depth=depth + 1, out=out)
    elif isinstance(obj, list):
        for v in obj[:80]:
            if isinstance(v, str):
                if v.strip():
                    out.append(v)
            else:
                _texts_from_obj(v, depth=depth + 1, out=out)
    elif isinstance(obj, str):
        if obj.strip():
            out.append(obj)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        out.append(str(obj))
    return out


def observation_corpus(ws, obs: dict) -> str:
    parts = []
    for k in ("provider", "attribute", "observation_type", "verdict", "confidence", "query_id"):
        if obs.get(k):
            parts.append(str(obs.get(k)))
    ent = obs.get("entity") if isinstance(obs.get("entity"), dict) else {}
    for k in ("type", "value", "canonical"):
        if ent.get(k):
            parts.append(str(ent.get(k)))
    parts.extend(_texts_from_obj(obs.get("value")))
    parts.extend(_texts_from_obj(obs.get("provider_fields")))
    parts.extend(_texts_from_obj(obs.get("evidence_refs")))
    return "\n".join(parts)


def relationship_corpus(ws, rel: dict) -> str:
    parts = [str(rel.get(k)) for k in ("relation", "origin", "basis", "provider") if rel.get(k)]
    for side in ("source", "target"):
        obj = rel.get(side) if isinstance(rel.get(side), dict) else {}
        parts.extend(str(obj.get(k)) for k in ("type", "canonical", "value", "entity_id") if obj.get(k))
    _s = (rel.get("source") or {}).get("canonical") if isinstance(rel.get("source"), dict) else rel.get("source")
    _t = (rel.get("target") or {}).get("canonical") if isinstance(rel.get("target"), dict) else rel.get("target")
    if _s and _t:
        parts.append(f"{_s} {rel.get('relation', '')} {_t}")
    parts.extend(_texts_from_obj(rel.get("provider_records")))
    parts.extend(_texts_from_obj(rel.get("provider_fields")))
    for evid in rel.get("evidence_ids") or []:
        ev = ws.data.get("evidence", {}).get(evid)
        if ev:
            parts.extend(_texts_from_obj(ev))
            for oid in ev.get("observation_ids") or []:
                if oid in ws.data.get("observations", {}):
                    parts.append(observation_corpus(ws, ws.data["observations"][oid]))
    return "\n".join(parts)


def _entry_corpus(ws, entry: dict) -> tuple[str, bool]:
    parts = []
    has_source = False
    oid = entry.get("observation_id")
    if oid:
        obs = ws.data.get("observations", {}).get(oid)
        if obs:
            parts.append(observation_corpus(ws, obs))
            has_source = True
    evid = entry.get("evidence_id")
    if evid:
        ev = ws.data.get("evidence", {}).get(evid)
        if ev:
            parts.extend(_texts_from_obj(ev))
            has_source = True
            for oid2 in ev.get("observation_ids") or []:
                obs2 = ws.data.get("observations", {}).get(oid2)
                if obs2:
                    parts.append(observation_corpus(ws, obs2))
    rid = entry.get("relationship_id")
    if rid:
        rel = ws.data.get("relationships", {}).get(rid)
        if rel:
            parts.append(relationship_corpus(ws, rel))
            has_source = True
    return "\n".join(parts), has_source


# ---------------------------------------------------------------------------
# Lineage / independence resolution
# ---------------------------------------------------------------------------

def _lineage_lookup_keys(src: dict | None) -> set[str]:
    if not src:
        return set()
    keys = set()
    for k in ("url", "org", "title", "org|title"):
        pass
    url = src.get("url")
    if url:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        path = re.sub(r"/+$", "", p.path or "")
        keys.add(f"url:{host}{path}")
        keys.add(f"host:{host}")
        if host.startswith("www."):
            keys.add(f"url:{host[4:]}{path}")
            keys.add(f"host:{host[4:]}")
    org = str(src.get("org") or "").strip().casefold()
    title = _canonical_text(src.get("title") or "")
    if org:
        keys.add(f"org:{org}")
    if title:
        keys.add(f"title:{title}")
    if org and title:
        keys.add(f"orgtitle:{org}|{title}")
    return keys


def _lineage_key_for(src: dict | None) -> str:
    src = src or {}
    key = _src_key(src)
    if key:
        return "lin_" + _hash(key, 12)
    return ""


def _detect_directed_cycle(adj: dict[str, set[str]]) -> list[list[str]]:
    cycles = []
    color = {}
    stack = []

    def dfs(n):
        if len(cycles) >= 10:
            return
        color[n] = 1
        stack.append(n)
        for m in sorted(adj.get(n, ())):
            if color.get(m) == 1:
                try:
                    i = stack.index(m)
                    cycles.append(stack[i:] + [m])
                except ValueError:
                    cycles.append([n, m, n])
            elif color.get(m, 0) == 0:
                dfs(m)
        stack.pop()
        color[n] = 2

    for n in sorted(adj):
        if color.get(n, 0) == 0:
            dfs(n)
    return cycles


def _resolve_lineage(ws, claim: dict) -> None:
    d = ws.data
    lineage_store = d.setdefault("lineage", {})
    entries = claim.get("evidence") or []
    # Build node per distinct source/primary key used by this claim.
    nodes: dict[str, dict] = {}
    key_lookup: dict[str, str] = {}

    def register_node(key: str, src: dict | None, prim: dict | None) -> str | None:
        if not key:
            return None
        lid = _lineage_key_for(key if isinstance(key, dict) else {"org": key})
        if isinstance(key, dict):
            lid = _lineage_key_for(key)
        if not lid:
            return None
        if lid not in nodes:
            base = lineage_store.get(lid) or {}
            node = {
                "lineage_id": lid,
                "origin_type": base.get("origin_type", "unknown"),
                "source": _source_record(src),
                "primary_source": _source_record(prim),
                "hops": list(base.get("hops") or []),
                "dependencies": list(base.get("dependencies") or []),
                "circular": bool(base.get("circular", False)),
                "uncertain": bool(base.get("uncertain", False)),
                "unresolved_dependencies": list(base.get("unresolved_dependencies") or []),
                "evidence_link_ids": list(base.get("evidence_link_ids") or []),
                "claim_ids": list(base.get("claim_ids") or []),
                "basis": "deterministic_lineage",
                "first_seen": base.get("first_seen") or utc_now(),
                "last_updated": utc_now(),
            }
            nodes[lid] = node
            for lk in _lineage_lookup_keys(prim) | _lineage_lookup_keys(src):
                key_lookup.setdefault(lk, lid)
        else:
            node = nodes[lid]
        for s in (src, prim):
            for lk in _lineage_lookup_keys(s):
                key_lookup.setdefault(lk, lid)
        return lid

    entry_nodes: list[tuple[dict, dict | None, dict | None, str | None, list[str]]] = []
    for e in entries:
        src = e.get("source") or {}
        prim = e.get("primary_source")
        lin = e.get("lineage_input") or {}
        if lin.get("primary_source"):
            prim = lin["primary_source"]
        if not prim and src.get("access") in ACCESS_PRIMARY and src.get("org"):
            prim = {k: src.get(k) for k in PRIMARY_SOURCE_FIELDS if src.get(k) is not None}
            prim.setdefault("type", src.get("type", "unknown"))
            prim.setdefault("access", src.get("access"))
            prim.setdefault("interest", src.get("interest", "unknown"))
        # If no primary and source access not primary, still create node keyed by source (uncertain provenance)
        if not prim and _src_key(src):
            prim = None
        pkey = prim if prim else src
        pnode_key = pkey if _src_key(pkey) else ""
        p_lid = register_node(pnode_key, src, prim)
        # Also register a separate source node when outlet differs from primary so hops/dependencies are visible.
        src_lid = p_lid
        if prim and _src_key(src) and _src_key(src) != _src_key(prim):
            cand = register_node(src, src, None)
            # outlet node depends on primary
            if cand and p_lid and cand != p_lid:
                nodes[cand]["dependencies"] = _unique(list(nodes[cand].get("dependencies") or []) + [p_lid])[:30]
                src_lid = cand
            elif cand:
                src_lid = cand
        deps = []
        for dep in (lin.get("derived_from") or []) + (src.get("derived_from") or []):
            deps.append(dep)
        if lin.get("upstream_url") or lin.get("upstream_source"):
            deps.append(str(lin.get("upstream_url") or lin.get("upstream_source")))
        if src.get("observed_at"):
            pass
        if prim and not e.get("primary_source"):
            e["primary_source"] = _source_record(prim)
        entry_nodes.append((e, src, prim, src_lid or p_lid, _unique(deps)))
        if p_lid:
            node = nodes[p_lid]
            for hop in (_source_record(src),):
                if hop and hop.get("org"):
                    if not any((h.get("org") == hop.get("org") and h.get("url") == hop.get("url")) for h in node["hops"]):
                        node["hops"].append({
                            "org": hop.get("org"), "url": hop.get("url"), "published_at": hop.get("published_at"),
                            "fidelity": e.get("fidelity") or "faithful", "notes": e.get("notes") or "",
                        })
            if e.get("evidence_link_id") and e["evidence_link_id"] not in node["evidence_link_ids"]:
                node["evidence_link_ids"].append(e["evidence_link_id"])
        if claim["claim_id"] not in (nodes[p_lid]["claim_ids"] if p_lid else []):
            if p_lid:
                nodes[p_lid]["claim_ids"].append(claim["claim_id"])

    # Resolve dependency references to node IDs (or existing lineage records).
    existing_ids = set(lineage_store.keys())
    adj: dict[str, set[str]] = {lid: set() for lid in nodes}
    unresolved_for: dict[str, list[str]] = {lid: [] for lid in nodes}
    for e, src, prim, lid, deps in entry_nodes:
        if not lid or not deps:
            continue
        for dep in deps:
            target = None
            if dep in nodes:
                target = dep
            elif dep in existing_ids:
                target = dep
                if dep not in nodes:
                    base = lineage_store.get(dep) or {}
                    nodes[dep] = copy.deepcopy(base)
                    nodes[dep]["lineage_id"] = dep
                    adj[dep] = set()
            else:
                dk = str(dep).strip()
                # match by lineage ids/url/org/title
                if dk in key_lookup:
                    target = key_lookup[dk]
                else:
                    for lk in _lineage_lookup_keys({"url": dk}) | _lineage_lookup_keys({"org": dk}) | _lineage_lookup_keys({"title": dk}):
                        if lk in key_lookup:
                            target = key_lookup[lk]
                            break
                    if target is None and not str(dep).startswith(("http://", "https://")):
                        # maybe lineage ID or org string
                        cand = "lin_" + _hash(dk, 12)
                        if cand in nodes or cand in existing_ids:
                            target = cand
            if target and target != lid:
                adj.setdefault(lid, set()).add(target)
                nodes[lid].setdefault("dependencies", [])
                if target not in nodes[lid]["dependencies"]:
                    nodes[lid]["dependencies"].append(target)
            elif not target and dep:
                if dep not in nodes[lid].get("unresolved_dependencies", []):
                    nodes[lid].setdefault("unresolved_dependencies", []).append(str(dep)[:200])
                nodes[lid]["uncertain"] = True

    # Include edges to existing lineage dependencies
    for lid in list(nodes):
        for dep in nodes[lid].get("dependencies") or []:
            if dep in nodes and dep != lid:
                adj.setdefault(lid, set()).add(dep)

    cycles = _detect_directed_cycle(adj)
    cycle_nodes = set()
    for cyc in cycles:
        cycle_nodes.update(cyc)
    for lid in cycle_nodes:
        nodes[lid]["circular"] = True
        nodes[lid]["origin_type"] = "circular_report"

    # Union groups for dependency groups.
    parent = {lid: lid for lid in nodes}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for lid, n in nodes.items():
        for dep in list(n.get("dependencies") or []):
            if dep in parent:
                union(lid, dep)
    group_entries: dict[str, list[dict]] = {}
    for e, src, prim, lid, deps in entry_nodes:
        if lid and lid in parent:
            group_entries.setdefault(find(lid), []).append(e)

    # Determine per-node origin type / flags / uncertainty.
    for lid, n in nodes.items():
        deps = [d for d in (n.get("dependencies") or []) if d in nodes]
        prim = n.get("primary_source") or {}
        src = n.get("source") or {}
        explicit_origin = None
        for e, es, ep, elid, _ in entry_nodes:
            if elid == lid or (ep and _src_key(ep) == _src_key(prim) and _src_key(prim)):
                lin = e.get("lineage_input") or {}
                if lin.get("origin_type"):
                    explicit_origin = lin["origin_type"]
                    break
        if n.get("circular") or cycle_nodes.intersection({lid} | set(deps)):
            n["origin_type"] = "circular_report"
            n["circular"] = True
        elif explicit_origin in ORIGIN_TYPES:
            n["origin_type"] = explicit_origin
        elif deps:
            if src and src.get("type") == "press":
                n["origin_type"] = "syndicated_report"
            elif any(nodes.get(dep, {}).get("dependencies") for dep in deps) or len(deps) > 1:
                n["origin_type"] = "shared_upstream"
            elif src and prim and _src_key(src) != _src_key(prim):
                n["origin_type"] = "syndicated_report" if src.get("type") == "press" else "copied_report"
            elif src:
                n["origin_type"] = "copied_report"
            else:
                n["origin_type"] = "shared_upstream"
        else:
            if src and prim and _src_key(src) == _src_key(prim):
                n["origin_type"] = "original_research"
            elif src and prim and _src_key(src) != _src_key(prim):
                n["origin_type"] = "syndicated_report" if src.get("type") == "press" else "copied_report"
            else:
                n["origin_type"] = "unknown"
        if prim and src and _src_key(src) != _src_key(prim) and n["origin_type"] == "original_research":
            n["origin_type"] = "syndicated_report" if src.get("type") == "press" else "copied_report"
        if n.get("unresolved_dependencies"):
            n["uncertain"] = True

    # Group uncertainty / circular flags.
    group_circular = set()
    for e, src, prim, lid, deps in entry_nodes:
        if not lid or lid not in parent:
            continue
        grp = find(lid)
        members = group_entries.get(grp, [])
        if nodes.get(lid, {}).get("circular"):
            group_circular.add(grp)
    # propagate cycle to group members
    for lid in cycle_nodes:
        if lid in parent:
            group_circular.add(find(lid))

    # Assign per-entry lineage fields.
    for e, src, prim, lid, deps in entry_nodes:
        node = nodes.get(lid) if lid else None
        if node is None:
            e["lineage_id"] = None
            e["origin_type"] = "unknown"
            e["independence_group"] = "ig_" + _hash({"unresolved": e.get("evidence_link_id")}, 12)
            e["independence_status"] = "uncertain"
            e["directness"] = e.get("directness_requested") or "unknown"
            continue
        grp = find(lid) if lid in parent else lid
        members = group_entries.get(grp, [])
        n_primary = node.get("primary_source") or {}
        n_source = node.get("source") or {}
        if grp in group_circular or node.get("circular"):
            indep_status = "circular"
        elif len(members) > 1:
            indep_status = "shared_lineage"
        elif deps or node.get("dependencies") or node.get("unresolved_dependencies"):
            if node.get("unresolved_dependencies") or any(nodes.get(d, {}).get("uncertain") for d in node.get("dependencies") or [] if d in nodes):
                indep_status = "uncertain"
            elif any(nodes.get(d, {}).get("dependencies") for d in node.get("dependencies") or [] if d in nodes):
                indep_status = "shared_upstream"
            elif node.get("origin_type") == "shared_upstream" or node.get("dependencies"):
                indep_status = "shared_upstream"
            else:
                indep_status = "dependent"
        elif node.get("uncertain") or not (n_primary or n_source):
            indep_status = "uncertain"
        elif node.get("origin_type") == "shared_upstream" or node.get("dependencies"):
            indep_status = "shared_upstream"
        elif not n_primary:
            indep_status = "uncertain"
        else:
            indep_status = "independent"
        e["lineage_id"] = lid
        e["origin_type"] = node.get("origin_type", "unknown")
        e["independence_group"] = "ig_" + _hash(grp, 12)
        e["independence_status"] = indep_status
        if e.get("directness_requested"):
            e["directness"] = e["directness_requested"]
        else:
            if e.get("source", {}).get("type") == "press" or indep_status in ("shared_lineage", "shared_upstream", "circular"):
                e["directness"] = "indirect"
            elif (prim or {}).get("access") in ("telemetry", "ir_engagement", "victim_statement"):
                e["directness"] = "direct"
            elif (prim or {}).get("access") in ("sample_analysis", "statement"):
                e["directness"] = "indirect"
            else:
                e["directness"] = "unknown"
    # persist lineage records
    for lid, n in nodes.items():
        if not lid or lid.startswith("lin_") is False and lid not in lineage_store:
            continue
        rec = lineage_store.get(lid, {})
        rec.update({
            "schema_version": SCHEMA_VERSION, "lineage_id": lid,
            "origin_type": n.get("origin_type", "unknown"),
            "source": n.get("source"), "primary_source": n.get("primary_source"),
            "hops": n.get("hops") or [], "dependencies": list(n.get("dependencies") or []),
            "unresolved_dependencies": list(n.get("unresolved_dependencies") or []),
            "circular": bool(n.get("circular")),
            "uncertain": bool(n.get("uncertain") or not n.get("primary_source")),
            "evidence_link_ids": sorted(set(n.get("evidence_link_ids") or [])),
            "claim_ids": _unique(list(rec.get("claim_ids") or []) + list(n.get("claim_ids") or [])),
            "basis": "deterministic_lineage",
            "first_seen": rec.get("first_seen") or utc_now(), "last_updated": utc_now(),
        })
        lineage_store[lid] = rec

    # Claim-level lineage summary
    entries = claim.get("evidence") or []
    support_entries = [e for e in entries if e.get("stance") == "supporting"]
    groups = {}
    for e in entries:
        grp = e.get("independence_group")
        g = groups.setdefault(grp, {"group_id": grp, "lineage_ids": set(), "entries": [],
                                    "circular": False, "uncertain": False, "shared": False,
                                    "primary_sources": [], "origin_types": set()})
        g["entries"].append(e)
        if e.get("lineage_id"):
            g["lineage_ids"].add(e["lineage_id"])
        if e.get("origin_type"):
            g["origin_types"].add(e["origin_type"])
        if e.get("independence_status") in ("circular",):
            g["circular"] = True
        if e.get("independence_status") in ("uncertain",):
            g["uncertain"] = True
        if e.get("independence_status") in ("shared_lineage", "shared_upstream"):
            g["shared"] = True
        if e.get("independence_status") == "shared_upstream":
            g["uncertain"] = False
        ps = e.get("primary_source")
        if ps:
            rec = _source_record(ps)
            if rec and rec not in g["primary_sources"]:
                g["primary_sources"].append(rec)
    independent_groups = []
    uncertain_groups = []
    circular_groups = []
    shared_groups = []
    supporting_groups = set()
    actor_groups = []
    for gid, g in groups.items():
        has_primary = any((e.get("independence_status") in ("independent", "shared_lineage", "shared_upstream", "dependent"))
                          and e.get("primary_source") for e in g["entries"])
        if g["primary_sources"] and all((ps.get("type") == "actor") for ps in g["primary_sources"]):
            actor_groups.append(gid)
            continue
        if g["circular"]:
            circular_groups.append(gid)
        elif any(e.get("independence_status") == "uncertain" for e in g["entries"]) or not has_primary:
            uncertain_groups.append(gid)
        elif any(e.get("independence_status") == "shared_upstream" for e in g["entries"]):
            shared_groups.append(gid)
            independent_groups.append(gid)
        elif any(e.get("independence_status") in ("independent", "shared_lineage") for e in g["entries"]):
            independent_groups.append(gid)
        else:
            uncertain_groups.append(gid)
        if any(e.get("stance") == "supporting" for e in g["entries"]) and gid in independent_groups:
            supporting_groups.add(gid)
    origin_types = sorted({e.get("origin_type") for e in entries if e.get("origin_type")})
    circular = bool(circular_groups)
    shared_upstream = bool(shared_groups) or any(o == "shared_upstream" for o in origin_types)
    uncertain = bool(uncertain_groups)
    claim["lineage_ids"] = sorted({e.get("lineage_id") for e in entries if e.get("lineage_id")})
    claim["lineage_summary"] = {
        "origin_types": origin_types, "groups": len(groups),
        "independent_groups": sorted(independent_groups), "uncertain_groups": sorted(uncertain_groups),
        "circular_groups": sorted(circular_groups), "shared_upstream_groups": sorted(shared_groups),
        "actor_sourced_groups": sorted(actor_groups),
        "circular_reporting": circular, "shared_upstream": shared_upstream,
        "independence_uncertain": uncertain,
        "syndicated_or_copied": any(o in ("syndicated_report", "copied_report") for o in origin_types),
        "primary_sources": [{"org": ps.get("org"), "url": ps.get("url"), "type": ps.get("type")}
                            for g in groups.values() for ps in g["primary_sources"]],
        "basis": "structured-lineage",
    }
    claim["corroboration"] = {
        "independent_primaries": len(supporting_groups),
        "independent_supporting_groups": sorted(supporting_groups),
        "uncertain_supporting_groups": sorted({e.get("independence_group") for e in support_entries
                                                if e.get("independence_status") == "uncertain"}),
        "basis": "structured-lineage",
        "sources": claim["lineage_summary"]["primary_sources"],
        "alias_source": "none",
    }
    claim["evidence_digest"] = _hash([{k: e.get(k) for k in ("stance", "observation_id", "evidence_id",
                                                              "relationship_id", "excerpt", "lineage_id")}
                                      for e in entries], 24)


# ---------------------------------------------------------------------------
# Add claim / extraction
# ---------------------------------------------------------------------------

def add_claim(ws, raw: dict, *, as_of: str | None = None) -> dict:
    _ensure_containers(ws)
    _schema_keys(raw, CLAIM_INPUT_FIELDS, "claim")
    text = raw.get("claim") if raw.get("claim") is not None else raw.get("claim_text")
    if not isinstance(text, str) or not text.strip():
        raise ClaimInputError("claim/claim_text must be a non-empty string")
    if len(text) > 1200:
        raise ClaimInputError("claim text too long (max 1200)")
    _cleaned_text = _redact_text(text)
    _claim_secret_redacted = _cleaned_text != text
    text = _cleaned_text
    ctype = str(raw.get("claim_type") or "").lower()
    if ctype not in CLAIM_TYPES:
        raise ClaimInputError(f"claim_type must be one of {sorted(CLAIM_TYPES)}")
    basis = _normalize_basis(ctype, raw.get("evidence_basis"))
    if basis not in EVIDENCE_BASES:
        raise ClaimInputError(f"evidence_basis must be one of {sorted(EVIDENCE_BASES)}")
    if ctype == "derived_relationship" and basis != "derived_relationship":
        raise ClaimInputError("derived_relationship claims require evidence_basis=derived_relationship")
    if ctype == "observation" and basis == "derived_relationship":
        raise ClaimInputError("observation claims cannot use evidence_basis=derived_relationship")
    if ctype != "observation" and ctype != "derived_relationship" and basis == "direct_observation":
        raise ClaimInputError(f"{ctype} cannot use evidence_basis=direct_observation")
    refs_raw = raw.get("entity_refs") if raw.get("entity_refs") is not None else \
        raw.get("entities") if raw.get("entities") is not None else raw.get("entity")
    entity_refs, entity_resolved = _norm_entities(ws, refs_raw)
    claim_id = claim_id_for(text, ctype, entity_refs)
    if raw.get("claim_id") and raw["claim_id"] != claim_id:
        raise ClaimInputError(f"claim_id mismatch: expected deterministic {claim_id}")
    source_raw = raw.get("source") or {}
    source = normalize_source(source_raw, where="source")
    lineage_in = raw.get("lineage") or {}
    _schema_keys(lineage_in, LINEAGE_INPUT_FIELDS, "lineage")
    lineage = {}
    for k in LINEAGE_INPUT_FIELDS:
        if k in lineage_in and lineage_in[k] is not None:
            if k == "primary_source":
                lineage[k] = normalize_source(lineage_in[k], where="lineage.primary_source")
            elif k == "derived_from":
                if not isinstance(lineage_in[k], list) or not all(isinstance(x, str) for x in lineage_in[k]):
                    raise ClaimInputError("lineage.derived_from must be list[str]")
                lineage[k] = [x[:300] for x in lineage_in[k]][:20]
            else:
                lineage[k] = str(lineage_in[k])[:300]
    if lineage.get("origin_type") and lineage["origin_type"] not in ORIGIN_TYPES:
        raise ClaimInputError("lineage.origin_type invalid")
    primary = normalize_source(source.get("primary_source") or lineage.get("primary_source") or {},
                               where="primary_source") if (source.get("primary_source") or lineage.get("primary_source")) else {}
    if not primary and source.get("primary_source"):
        primary = normalize_source(source.get("primary_source"), where="primary_source")
    tlpin = raw.get("tlp")
    claim_tlp = normalize_tlp(tlpin) if tlpin is not None else None
    if tlpin is not None and claim_tlp.startswith("INVALID:"):
        claim_tlp = "TLP:UNKNOWN"
        tlp_invalid = True
    else:
        tlp_invalid = False
    dates = _normalize_dates(raw.get("dates"), "dates")
    excerpt_root = raw.get("excerpt")
    if excerpt_root is not None and (not isinstance(excerpt_root, str) or len(excerpt_root) > 1200):
        raise ClaimInputError("excerpt must be string <= 1200 chars")
    if isinstance(excerpt_root, str) and _redact_text(excerpt_root) != excerpt_root:
        excerpt_root = _redact_text(excerpt_root)
        _claim_secret_redacted = True
    for field in ("handling_restrictions", "disclosure_boundaries"):
        if raw.get(field) is not None and (not isinstance(raw[field], list) or not all(isinstance(x, str) for x in raw[field])):
            raise ClaimInputError(f"{field} must be a list of strings")
    intelligence_type = str(raw.get("intelligence_type") or "unknown").lower()
    if intelligence_type not in INTELLIGENCE_TYPES:
        raise ClaimInputError(f"intelligence_type must be one of {sorted(INTELLIGENCE_TYPES)}")
    raw_entries = raw.get("evidence") or []
    if not isinstance(raw_entries, list):
        raise ClaimInputError("evidence must be a list")
    if len(raw_entries) > 60:
        raise ClaimInputError("too many evidence entries (max 60)")
    entries = [_normalize_evidence_entry(ws, e, source, primary, idx=i) for i, e in enumerate(raw_entries)
               if isinstance(e, dict)]
    if any(not isinstance(e, dict) for e in raw_entries):
        raise ClaimInputError("evidence entries must be objects")
    existing = ws.data["claims"].get(claim_id)
    if existing is None:
        claim = {
            "schema_version": CLAIM_SCHEMA, "claim_id": claim_id, "claim_text": text.strip(),
            "claim_type": ctype, "evidence_basis": basis, "entity_refs": entity_refs,
            "entities": entity_resolved, "load_bearing": bool(raw.get("load_bearing", True)),
            "intelligence_type": intelligence_type,
            "source": _source_record(source) or {}, "primary_source": _source_record(primary) if primary else None,
            "evidence": [], "lineage_ids": [], "lineage_summary": {}, "corroboration": {},
            "lineage_override": lineage,
            "dates": dates, "timestamps": {}, "freshness": {}, "tlp": claim_tlp or "TLP:UNKNOWN",
            "tlp_requested": claim_tlp, "handling": {}, "quality": {}, "admiralty": {},
            "status": "unverified", "validation_status": "unassessed", "confirmation_status": "inconclusive",
            "flags": [], "limitations": [], "validation_issues": [], "deception_screen": {},
            "assessment": None, "assessment_history": [], "assessment_stale": False,
            "handling_restrictions": [str(x)[:200] for x in (raw.get("handling_restrictions") or [])][:20],
            "disclosure_boundaries": [str(x)[:200] for x in (raw.get("disclosure_boundaries") or [])][:20],
            "claim_excerpt": _redact_text(excerpt_root.strip()) if excerpt_root else None,
            "secret_redacted": bool(_claim_secret_redacted),
            "deduplicated_evidence_entries": 0, "duplicate_evidence_entries": 0,
            "created_at": utc_now(), "updated_at": utc_now(), "evidence_digest": "",
        }
        if raw.get("notes"):
            _raw_notes = str(raw.get("notes"))
            if _redact_text(_raw_notes) != _raw_notes:
                claim["secret_redacted"] = True
            claim["notes"] = _short(_redact_text(_raw_notes), 800)
    else:
        claim = existing
        if text.strip() != claim.get("claim_text"):
            claim["claim_text"] = text.strip()
        if raw.get("notes"):
            _raw_notes = str(raw.get("notes"))
            if _redact_text(_raw_notes) != _raw_notes:
                claim["secret_redacted"] = True
            claim["notes"] = _short(_redact_text(_raw_notes), 800)
        if raw.get("load_bearing") is not None:
            claim["load_bearing"] = bool(raw.get("load_bearing"))
        if raw.get("tlp") is not None:
            claim["tlp_requested"] = claim_tlp
        for k, v in dates.items():
            if v:
                claim.setdefault("dates", {})[k] = v
        if excerpt_root:
            claim["claim_excerpt"] = excerpt_root.strip()
        if raw.get("handling_restrictions"):
            claim["handling_restrictions"] = _unique(list(claim.get("handling_restrictions") or []) +
                                                      [str(x)[:200] for x in raw["handling_restrictions"]])[:20]
        if raw.get("disclosure_boundaries"):
            claim["disclosure_boundaries"] = _unique(list(claim.get("disclosure_boundaries") or []) +
                                                      [str(x)[:200] for x in raw["disclosure_boundaries"]])[:20]
        if raw.get("source") and not claim.get("source"):
            claim["source"] = _source_record(source) or {}
    # Merge evidence entries with dedupe and stance conflict detection.
    by_key = {}
    for e in claim.get("evidence") or []:
        by_key[e.get("evidence_link_id")] = e
    duplicate_added = 0
    for e in entries:
        key = e.get("evidence_link_id")
        if key in by_key:
            # Exact duplicate normalized key: merge notes, keep one; count duplicate.
            existing_e = by_key[key]
            if e.get("excerpt") and not existing_e.get("excerpt"):
                existing_e["excerpt"] = e.get("excerpt")
            if e.get("source_text_provided"):
                existing_e["source_text_sha256"] = e.get("source_text_sha256")
                existing_e["source_text_provided"] = True
                existing_e["excerpt_prechecked"] = e.get("excerpt_prechecked")
            duplicate_added += 1
            claim["duplicate_evidence_entries"] = int(claim.get("duplicate_evidence_entries") or 0) + 1
        else:
            by_key[key] = e
            claim["evidence"].append(e)
    if duplicate_added:
        claim["deduplicated_evidence_entries"] = int(claim.get("deduplicated_evidence_entries") or 0) + duplicate_added
    # Root source inheritance if claim source empty
    if not claim.get("source") and source:
        claim["source"] = _source_record(source) or {}
    if not claim.get("primary_source") and primary:
        claim["primary_source"] = _source_record(primary)
    claim["updated_at"] = utc_now()
    ws.data["claims"][claim_id] = claim
    validate_claim_record(ws, claim, reference_time=as_of or utc_now(), add_gaps=True)
    if claim_id in ws.data.get("validation_runs", [])[-1].get("claim_ids", []) if ws.data.get("validation_runs") else False:
        pass
    # update latest validation run summary counts lightly (validation_runs recorded by validate_claims)
    ws.data["stats"]["claims_total"] = len(ws.data["claims"])
    ws.rebuild_indexes()
    return claim


# ---------------------------------------------------------------------------
# Deterministic grading / validation
# ---------------------------------------------------------------------------

def _add_issue(issues: list, code: str, severity: str, message: str, field: str | None = None,
               evidence_link_id: str | None = None) -> None:
    issues.append({"code": code, "severity": severity, "message": message,
                   "field": field, "evidence_link_id": evidence_link_id})


def _flag_set(claim: dict) -> list[str]:
    return list(claim.get("flags") or [])


def _set_flags(claim: dict, flags) -> None:
    claim["flags"] = sorted(set(_flag_set(claim)) | set(flags))


def _limitation_set(claim: dict, items) -> None:
    claim["limitations"] = sorted(set(claim.get("limitations") or []) | set(items))


def _derive_source_access_level(src: dict | None) -> tuple[str, str, str]:
    """Return (access_level, status, rationale)."""
    if not src:
        return "unassessed", "unassessed", "No source metadata supplied; access level left unassessed."
    acc = src.get("access") or "unassessed"
    if acc == "unassessed":
        return "unassessed", "unassessed", "Source access method was not stated or assessed."
    if acc in ("telemetry", "ir_engagement", "victim_statement"):
        return "direct", "assessed", f"Source reported {acc} (direct access)."
    if acc in ("sample_analysis", "statement"):
        return "limited", "assessed", f"Source reported {acc} (limited access to the activity itself)."
    if acc in ("osint", "undisclosed"):
        return "indirect", "assessed", f"Source access {acc} gives indirect access at best."
    if acc == "actor_statement":
        return "adversary", "assessed", "Statement originates from the threat actor (motive to mislead)."
    return "unassessed", "unassessed", f"Unknown source access value {acc!r}."


def _access_rank(level: str) -> int:
    order = ["adversary", "untraced", "indirect", "limited", "direct"]
    return order.index(level) if level in order else -1


def _actor_scale(claim: dict) -> bool:
    txt = (claim.get("claim_text") or "") + " " + " ".join(e.get("excerpt") or "" for e in claim.get("evidence") or [])
    return bool(_SCALE_RE.search(txt))


def _negative_conclusion(claim: dict) -> bool:
    txt = (claim.get("claim_text") or "") + " " + " ".join(e.get("excerpt") or "" for e in claim.get("evidence") or [])
    return any(rx.search(txt) for rx in _NEGATIVE_CONCLUSION_RES) or (
        _ABSENCE_RE.search(txt) and _BENIGN_ONLY_RE.search(txt) and
        bool(re.search(r"(?is)\b(?:therefore|thus|hence|proves?|proves that|confirms?|means?|shows?)\b", txt)))


def _absence_only(claim: dict) -> bool:
    txt = (claim.get("claim_text") or "")
    return bool(_ABSENCE_RE.search(txt)) and not _negative_conclusion(claim)


def _stated_conf_norm(s: str | None) -> str:
    s = (s or "").strip().lower()
    if "high" in s:
        return "high"
    if "moderate" in s or "medium" in s:
        return "moderate"
    if "low" in s:
        return "low"
    return "not stated"


def _compute_access_and_support(claim: dict, issues: list) -> dict:
    entries = claim.get("evidence") or []
    support_entries = [e for e in entries if e.get("stance") == "supporting"]
    contra_entries = [e for e in entries if e.get("stance") == "contradicting"]
    inconc_entries = [e for e in entries if e.get("stance") == "inconclusive"]
    valid_entries = [e for e in entries if not e.get("validation_status") or e.get("validation_status") == "valid"]
    ctype = claim.get("claim_type")
    basis = claim.get("evidence_basis")
    corr = claim.get("corroboration") or {}
    indep = int(corr.get("independent_primaries") or 0)
    origin_types = (claim.get("lineage_summary") or {}).get("origin_types") or []
    circular = bool((claim.get("lineage_summary") or {}).get("circular_reporting"))
    shared_up = bool((claim.get("lineage_summary") or {}).get("shared_upstream"))
    indep_uncertain = bool((claim.get("lineage_summary") or {}).get("independence_uncertain"))
    signed_origins = {"syndicated_report", "copied_report", "circular_report"}
    syndicated = any(o in signed_origins for o in origin_types)
    # primary source for access: use first primary source record; if none use claim primary; if none use source
    prim = claim.get("primary_source") or next((e.get("primary_source") for e in entries if e.get("primary_source")), None) \
        or claim.get("source") or next((e.get("source") for e in entries if e.get("source")), None)
    if ctype == "actor_claim":
        access_level, acc_status, acc_rat = "adversary", "assessed", "Claim originates with the threat actor; adversary access by definition."
    elif any((e.get("source") or {}).get("type") == "first_party" for e in support_entries) and basis == "direct_observation":
        access_level, acc_status, acc_rat = "direct", "assessed", "First-party observation in the user's own environment (direct access)."
    else:
        access_level, acc_status, acc_rat = _derive_source_access_level(prim)
    unresolved_prov = not prim or not (prim.get("org") or prim.get("url"))
    if unresolved_prov and ctype != "actor_claim":
        access_level, acc_status, acc_rat = "untraced", "assessed", "No originating primary source could be resolved in the supplied evidence."
        _add_issue(issues, "unresolved_provenance", "warning", "No originating primary source could be resolved.", "primary_source")
        claim.setdefault("flags", [])
        _set_flags(claim, ["unresolved_provenance"])
    first_party = any((e.get("source") or {}).get("type") == "first_party" for e in support_entries) or \
        (claim.get("source") or {}).get("type") == "first_party" or (prim or {}).get("type") == "first_party"
    direct_support = [e for e in support_entries if (e.get("directness") == "direct" or
                      ((e.get("primary_source") or e.get("source") or {}).get("access") in ("telemetry", "ir_engagement", "victim_statement")))]
    valid_support = [e for e in support_entries if e.get("validation_status") in (None, "valid")]
    valid_contra = [e for e in contra_entries if e.get("validation_status") in (None, "valid")]
    negative = _negative_conclusion(claim)
    absent_only = _absence_only(claim)
    press_originated = bool(claim.get("flags") and "press_originated" in claim.get("flags")) or \
        ((claim.get("source") or {}).get("type") == "press" and not (claim.get("primary_source") or prim))
    stated = _stated_conf_norm((prim or {}).get("stated_confidence") or claim.get("stated_confidence"))
    if ctype == "actor_claim":
        if indep >= 2 and valid_support:
            support = "firm"
        elif _actor_scale(claim) and indep < 1:
            support = "unverified"
        else:
            support = "tentative" if valid_support else "unverified"
        if _actor_scale(claim) and indep < 1:
            _add_issue(issues, "actor_claim_scale_unverified", "warning",
                       "Actor claim about scale/victim count/data volume is unverified without independent primary corroboration.",
                       "claim_type")
    elif ctype == "derived_relationship":
        support = "tentative" if valid_support and not negative else "unverified"
        if valid_contra:
            support = "disputed"
    elif ctype in ("attribution", "assessment"):
        if negative:
            support = "tentative"
        elif valid_contra and not valid_support:
            support = "disputed"
        elif valid_contra:
            support = "disputed"
        elif indep >= 2 and len(valid_support) >= 2:
            support = "established"
        else:
            if stated == "high":
                support = "firm" if ctype == "attribution" else "tentative"
            elif stated == "low":
                support = "disputed"
            else:
                support = "tentative"
        if indep < 2 and support == "established":
            support = "firm" if ctype == "attribution" and stated == "high" else "tentative"
    else:
        if negative:
            support = "tentative" if valid_support else "unverified"
        elif valid_contra and valid_support:
            support = "disputed"
        elif valid_contra and not valid_support:
            support = "disputed"
        elif not valid_support:
            support = "unverified"
        else:
            if first_party and ctype == "observation" and basis == "direct_observation" and not valid_contra:
                support = "established"
            elif indep >= 2 and len(valid_support) >= 2 and not valid_contra:
                support = "established" if direct_support else "firm"
            elif direct_support:
                support = "firm" if ctype in ("observation", "victim_disclosure") or \
                    ((prim or {}).get("access") in ("telemetry", "ir_engagement", "victim_statement")) else "tentative"
            else:
                support = "tentative"
    # caps
    caps_applied = []
    if negative:
        if support in ("established", "firm"):
            support = "tentative"
            caps_applied.append("negative_evidence_cap")
    if absent_only and support in ("established", "firm"):
        support = "tentative"
        caps_applied.append("absence_only_cap")
    if press_originated and support in ("established", "firm"):
        support = "tentative"
        caps_applied.append("press_originated_cap")
    if circular and support in ("established", "firm"):
        support = "tentative"
        caps_applied.append("circular_reporting_cap")
    if indep_uncertain and indep < 2 and support == "established":
        support = "tentative"
        caps_applied.append("independence_uncertain_cap")
    if syndicated and support == "established" and indep < 2:
        support = "tentative"
        caps_applied.append("syndicated_cap")
    if access_level in ("untraced", "adversary") and ctype != "actor_claim" and support in ("established", "firm"):
        support = "tentative"
        caps_applied.append("access_cap")
    if ctype == "attribution" and indep < 2 and support == "established":
        support = "tentative"
        caps_applied.append("attribution_single_primary_cap")
    if ctype == "assessment" and indep < 2 and support == "established":
        support = "tentative"
        caps_applied.append("assessment_single_primary_cap")
    if ctype == "derived_relationship" and support in ("established", "firm"):
        support = "tentative"
        caps_applied.append("derived_relationship_cap")
    return {
        "source_accessibility": access_level, "source_accessibility_status": acc_status,
        "source_accessibility_rationale": acc_rat,
        "claim_support": support, "claim_support_status": "assessed" if entries else "unassessed",
        "claim_support_rationale": _support_rationale(ctype, support, indep, stated, first_party, direct_support,
                                                      valid_contra, negative, circular, press_originated, caps_applied),
        "unresolved_provenance": unresolved_prov, "first_party": first_party, "negative": negative,
        "absence_only": absent_only, "press_originated": press_originated, "circular": circular,
        "shared_upstream": shared_up, "syndicated": syndicated, "independent": indep, "stated_conf": stated,
        "caps_applied": caps_applied,
    }


def _support_rationale(ctype, support, indep, stated, first_party, direct_support, valid_contra,
                       negative, circular, press_originated, caps) -> str:
    parts = [f"{ctype} claim graded claim_support={support}."]
    if first_party:
        parts.append("First-party observation.")
    parts.append(f"Independent supporting primary lineages: {indep}.")
    if valid_contra:
        parts.append(f"Contradicting evidence entries: {len(valid_contra)}.")
    if ctype in ("attribution", "assessment"):
        parts.append(f"Primary stated confidence: {stated}.")
    if direct_support:
        parts.append("At least one supporting entry is direct.")
    if negative:
        parts.append("Negative evidence was used to support a benign/safe conclusion; capped.")
    if circular:
        parts.append("Circular reporting detected; capped.")
    if press_originated:
        parts.append("Press-originated/unattributed assertion; capped.")
    if caps:
        parts.append("Caps: " + ", ".join(caps) + ".")
    return " ".join(parts)[:700]


def _quality_specificity(claim: dict) -> tuple[str, str]:
    text = claim.get("claim_text") or ""
    refs = claim.get("entity_refs") or []
    has_entity = bool(refs) or bool(re.search(r"(?i)\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b|\bCVE-\d{4}-\d{4,}\b|\bT\d{4}(?:\.\d{3})?\b|\bsha(?:1|256)|\bmd5\b", text))
    has_specific = bool(re.search(r"(?i)\b\d{4}-\d{2}-\d{2}\b|\b\d+\b|\b(?:telemetry|in our|among the|observed|cases|scope|dataset|sample)\b", text))
    has_scope = bool(re.search(r"(?i)\b(?:in our|within|across|among|scope|for the period|during|observed in|we (?:sampled|analysed|analyzed|reviewed)|sample of)\b", text))
    score = int(has_entity) + int(has_specific) + int(has_scope)
    if score >= 2:
        return "high", "Deterministic heuristic: concrete entity/indicator plus date/number/scope present."
    if score == 1:
        return "medium", "Deterministic heuristic: some concrete entity/date/number present but limited specificity."
    return "low", "Deterministic heuristic: claim is general and lacks concrete entity/date/scope detail."


def _quality_completeness(claim: dict, issues: list) -> tuple[str, str]:
    entries = claim.get("evidence") or []
    if not entries:
        return "incomplete", "No evidence entries supplied."
    has_source = any((e.get("source") or {}).get("org") or (e.get("source") or {}).get("url") for e in entries)
    has_excerpt = any(e.get("excerpt") for e in entries)
    has_dates = bool(claim.get("timestamps") and any(claim["timestamps"].get(k) for k in ("published_at", "observed_at", "event_date", "retrieved_at")))
    fatal = [i for i in issues if i.get("severity") == "error"]
    if fatal:
        return "incomplete", "Validation errors prevent a complete evidence package."
    if has_source and has_excerpt and has_dates:
        return "complete", "Source metadata, supporting excerpt and at least one timestamp are present."
    if has_source and has_excerpt:
        return "partial", "Source and excerpt are present; temporal fields are incomplete."
    return "partial" if (has_source or has_excerpt) else "incomplete", "Only part of source metadata/excerpts/timestamps is present."


def _quality_directness(claim: dict) -> tuple[str, str, str]:
    basis = claim.get("evidence_basis")
    entries = claim.get("evidence") or []
    if basis == "derived_relationship" or claim.get("claim_type") == "derived_relationship":
        return "derived", "assessed", "Derived relationship claim; not a direct observation."
    if basis == "direct_observation" or any(e.get("directness") == "direct" for e in entries):
        if any(e.get("directness") == "direct" for e in entries) or (claim.get("source") or {}).get("type") == "first_party":
            return "direct", "assessed", "At least one evidence entry is a direct observation/measurement."
    if entries and all(e.get("directness") == "unknown" for e in entries):
        return "unknown", "unassessed", "Evidence directness could not be established from supplied provenance."
    if entries:
        return "indirect", "assessed", "Evidence is source-reported/indirect rather than direct observation."
    return "unknown", "unassessed", "No evidence entries supplied."


def compute_deterministic_quality(claim: dict, issues: list, computed: dict) -> dict:
    det = {
        "source_accessibility": {"value": computed["source_accessibility"],
                                 "status": computed["source_accessibility_status"],
                                 "rationale": computed["source_accessibility_rationale"]},
        "claim_support": {"value": computed["claim_support"],
                          "status": computed["claim_support_status"],
                          "rationale": computed["claim_support_rationale"]},
    }
    dval, dstat, drat = _quality_directness(claim)
    det["evidence_directness"] = {"value": dval, "status": dstat, "rationale": drat}
    sval, srat = _quality_specificity(claim)
    det["specificity"] = {"value": sval, "status": "assessed", "rationale": srat, "basis": "deterministic_heuristic"}
    cval, crat = _quality_completeness(claim, issues)
    det["completeness"] = {"value": cval, "status": "assessed" if cval != "unassessed" else "unassessed",
                           "rationale": crat, "basis": "deterministic_heuristic"}
    det["limitations"] = []
    return det


def compute_deterministic_admiralty(claim: dict, issues: list, computed: dict) -> dict:
    src = claim.get("primary_source") or claim.get("source") or {}
    errors = [i for i in issues if i.get("severity") == "error"]
    # Source reliability: conservative, never inferred from vendor name/reputation/provider counts/popularity.
    if src.get("type") == "first_party" and not errors:
        rel, rel_status = "A", "assessed"
        rel_rat = ("First-party own telemetry/environment supplied this observation; reliability rests on direct "
                   "first-party ownership and evidence, not vendor reputation, detection counts or popularity.")
    else:
        rel, rel_status = None, "unassessed"
        rel_rat = ("Source reliability is unassessed: no documented historical track record was supplied; vendor "
                   "reputation, provider detection counts and source popularity are deliberately not used.")
    # Information credibility: deterministic conservative rubric (never from detection counts/popularity).
    corr = claim.get("corroboration") or {}
    indep = int(corr.get("independent_primaries") or 0)
    valid_support = [e for e in claim.get("evidence") or [] if e.get("stance") == "supporting"
                     and e.get("validation_status") in (None, "valid")]
    valid_contra = [e for e in claim.get("evidence") or [] if e.get("stance") == "contradicting"
                    and e.get("validation_status") in (None, "valid")]
    ctype = claim.get("claim_type")
    support = computed["claim_support"]
    direct_support = [e for e in valid_support if e.get("directness") == "direct"]
    if errors:
        cred, cred_status, cred_rat = None, "unassessed", "Not assessed: validation errors prevent credible grading."
    elif ctype == "actor_claim":
        if indep >= 2 and len(valid_support) >= 2:
            cred, cred_status = 2, "assessed"
            cred_rat = "Actor claim independently corroborated by two or more resolved primary lineages; still origin actor."
        else:
            cred, cred_status = 6, "assessed"
            cred_rat = "Uncorroborated actor-originated statement; truth cannot be judged (Admiralty 6)."
    elif computed.get("negative"):
        cred, cred_status, cred_rat = None, "unassessed", "Not assessed: negative search results/absence were used as proof of benign/safe status."
    elif claim.get("claim_type") == "derived_relationship":
        cred, cred_status = 3, "assessed"
        cred_rat = "Derived relationship with valid observed support; possible but not a direct confirmation (Admiralty 3)."
    elif valid_contra and not valid_support:
        cred, cred_status = 5, "assessed"
        cred_rat = "Contradicted by independent/direct contradicting evidence without supporting evidence (Admiralty 5)."
    elif valid_contra and valid_support:
        cred, cred_status = 4, "assessed"
        cred_rat = "Conflicting supporting and contradicting evidence; doubtful without resolution (Admiralty 4)."
    elif indep >= 2 and len(valid_support) >= 2 and not valid_contra and (direct_support or computed.get("first_party")):
        cred, cred_status = 1, "assessed"
        cred_rat = "Corroborated by two or more independent primary lineages with direct evidence (Admiralty 1)."
    elif valid_support and (direct_support or computed.get("first_party")) and support in ("firm", "established"):
        cred, cred_status = 2, "assessed"
        cred_rat = "Single direct/primary or first-party support, consistent with available evidence; not independently confirmed (Admiralty 2)."
    elif valid_support and computed["source_accessibility"] not in ("untraced", "unassessed", "adversary"):
        cred, cred_status = 3, "assessed"
        cred_rat = "Single/indirect source-reported claim; plausible but not specifically corroborated (Admiralty 3)."
    elif valid_support and computed["source_accessibility"] in ("untraced",):
        cred, cred_status = 4, "assessed"
        cred_rat = "Unresolved provenance or single uncorroborated report; doubtful (Admiralty 4)."
    else:
        cred, cred_status, cred_rat = None, "unassessed", "Insufficient valid supporting evidence to assess information credibility."
    return {
        "schema_version": "hermes-ti.admiralty/1.0",
        "source_reliability": rel, "source_reliability_status": rel_status,
        "source_reliability_rationale": rel_rat, "source_reliability_basis": "deterministic_rubric",
        "information_credibility": cred, "information_credibility_status": cred_status,
        "information_credibility_rationale": cred_rat, "information_credibility_basis": "deterministic_rubric",
        "note": "Admiralty source reliability (A-F) and information credibility (1-6) are separate dimensions and are never converted to/from QoI access/claim-support words.",
    }


def _timestamp_aggregate(claim: dict, ws) -> dict:
    dates = {}
    for e in claim.get("evidence") or []:
        for k, v in (e.get("dates") or {}).items():
            if v and k not in dates:
                dates[k] = v
    for k, v in (claim.get("dates") or {}).items():
        if v:
            dates[k] = v
    # fill publication from primary source / source; retrieval from observations if missing
    for src in (claim.get("primary_source"), claim.get("source")):
        if isinstance(src, dict):
            if not dates.get("published_at") and src.get("published_at"):
                dates["published_at"] = src["published_at"]
            if not dates.get("retrieved_at") and src.get("retrieved_at"):
                dates["retrieved_at"] = src["retrieved_at"]
    # source publication dates from evidence sources
    if not dates.get("published_at"):
        for e in claim.get("evidence") or []:
            for src in (e.get("primary_source"), e.get("source")):
                if isinstance(src, dict) and src.get("published_at"):
                    dates["published_at"] = src["published_at"]
                    break
            if dates.get("published_at"):
                break
    if not dates.get("retrieved_at"):
        for e in claim.get("evidence") or []:
            if e.get("observation_id") in ws.data.get("observations", {}):
                obs = ws.data["observations"][e["observation_id"]]
                if obs.get("retrieved_at"):
                    dates["retrieved_at"] = obs["retrieved_at"]
                    break
    return {k: dates.get(k) for k in ("published_at", "observed_at", "event_date", "event_end", "retrieved_at")}


def _compute_temporal(ws, claim: dict, issues: list, reference_time: datetime) -> tuple[dict, dict]:
    ts = _timestamp_aggregate(claim, ws)
    valid = {}
    for k in ("published_at", "observed_at", "event_date", "event_end", "retrieved_at"):
        v = ts.get(k)
        if v is None:
            valid[k] = None
            continue
        if parse_time(v) is None:
            valid[k] = None
            _add_issue(issues, "invalid_timestamp", "error", f"{k} is not a valid ISO-8601 date/timestamp: {v!r}", k)
        else:
            valid[k] = v
    def dt(k):
        return parse_time(valid.get(k)) if valid.get(k) else None
    pub, obsv, evt, evt_end, retr = dt("published_at"), dt("observed_at"), dt("event_date"), dt("event_end"), dt("retrieved_at")
    if evt and evt_end and evt_end < evt:
        _add_issue(issues, "event_end_before_start", "error", "event_end precedes event_date.", "dates")
    if evt and pub and evt > pub + timedelta(days=1):
        _add_issue(issues, "event_after_publication", "warning", "event_date is after publication date.", "dates")
    if obsv and pub and obsv > pub + timedelta(days=1):
        _add_issue(issues, "observed_after_publication", "warning", "observed_at is after publication date.", "dates")
    if pub and retr and pub > retr + timedelta(days=1):
        _add_issue(issues, "published_after_retrieval", "warning", "publication date is after acquisition/retrieval timestamp.", "dates")
    for k, d in (("published_at", pub), ("retrieved_at", retr)):
        if d and d > reference_time + timedelta(days=1):
            _add_issue(issues, "timestamp_in_future", "error", f"{k} is in the future relative to the assessment time.", k)
    if evt and evt > reference_time + timedelta(days=1):
        _add_issue(issues, "event_in_future", "warning", "event_date is in the future relative to the assessment time.", "event_date")
    itype = claim.get("intelligence_type") or "unknown"
    used_field, used_date = None, None
    for fld in ("observed_at", "event_date", "published_at"):
        if valid.get(fld):
            used_field, used_date = fld, parse_time(valid[fld])
            break
    threshold = FRESHNESS_THRESHOLDS.get(itype, 365)
    freshness = {"value": "unknown", "date_used": valid.get(used_field) if used_field else None,
                 "date_field": used_field, "age_days": None, "threshold_days": threshold,
                 "intelligence_type": itype, "within_investigation_window": None,
                 "basis": "observed_at preferred; event_date; then published_at"}
    if used_date:
        age = max(0, (reference_time - used_date).days)
        if age > threshold:
            fval = "stale"
            _set_flags(claim, ["stale"])
            _limitation_set(claim, [f"stale: age {age}d exceeds {threshold}d threshold for {itype}"])
        elif age > max(7, threshold // 4):
            fval = "aging"
        else:
            fval = "fresh"
        freshness.update({"value": fval, "age_days": age})
    else:
        _limitation_set(claim, ["temporal_unknown: no usable publication/observation/event date"])
    temporal = (ws.data.get("constraints") or {}).get("temporal") or {}
    if temporal and used_date:
        start = parse_time(temporal.get("start"))
        end = parse_time(temporal.get("end"))
        if start or end or temporal.get("days"):
            if end is None and temporal.get("days"):
                end = reference_time
            if start is None and end and temporal.get("days"):
                start = end - timedelta(days=int(temporal["days"]))
            within = True
            if start and used_date < start - timedelta(days=1):
                within = False
            if end and used_date > end + timedelta(days=1):
                within = False
            freshness["within_investigation_window"] = within
            if not within:
                _limitation_set(claim, ["outside_investigation_window"])
                _set_flags(claim, ["outside_investigation_window"])
    claim["timestamps"] = valid
    claim["freshness"] = freshness
    return valid, freshness


def _compute_deception(claim: dict, computed: dict, issues: list, existing_screen: dict | None = None) -> dict:
    ctype = claim.get("claim_type")
    src = claim.get("primary_source") or claim.get("source") or {}
    flags = []
    why = []
    if ctype == "actor_claim":
        _set_flags(claim, ["actor_sourced"])
        flags.append({"claim_id": claim["claim_id"], "flag": "actor_sourced",
                      "reason": "Claim originates from the actor; motive to mislead/inflate."})
        why.append("actor claim")
    if computed.get("negative"):
        flags.append({"claim_id": claim["claim_id"], "flag": "negative_evidence_misuse",
                      "reason": "Absent/negative search results were treated as proof of benign/safe status."})
        why.append("negative evidence inference")
    if computed.get("press_originated"):
        _set_flags(claim, ["press_originated"])
        flags.append({"claim_id": claim["claim_id"], "flag": "press_originated",
                      "reason": "Unattributed press assertion with no resolved primary."})
        why.append("press assertion")
    if src.get("interest") == "commercial":
        _set_flags(claim, ["commercial_interest"])
        flags.append({"claim_id": claim["claim_id"], "flag": "commercial_interest",
                      "reason": "Primary source states a commercial interest; assess whether claim favors its products."})
    if computed.get("circular"):
        flags.append({"claim_id": claim["claim_id"], "flag": "circular_reporting",
                      "reason": "Lineage dependency cycle detected; corroboration may be circular."})
    all_text = (claim.get("claim_text") or "") + " " + " ".join(e.get("excerpt") or "" for e in claim.get("evidence") or [])
    if _DECEPTION_TEXT_RE.search(all_text):
        _set_flags(claim, ["possible_false_flag_indicators"])
        _limitation_set(claim, ["deception_or_false_flag_terms_present_requires_review"])
        flags.append({"claim_id": claim["claim_id"], "flag": "possible_false_flag_indicators",
                      "reason": "Claim/excerpt contains false-flag/planted/disinformation language; requires review, not proof either way."})
    if computed.get("syndicated"):
        flags.append({"claim_id": claim["claim_id"], "flag": "syndicated_or_copied_reporting",
                      "reason": "Evidence chain transmits another primary's reporting; count independent primaries."})
    # Heuristic for unwarranted certainty
    txt = claim.get("claim_text") or ""
    if _CERTAINTY_RE.search(txt) and (computed.get("independent", 0) < 2 or computed.get("negative") or
                                      computed.get("press_originated") or computed.get("circular")):
        _set_flags(claim, ["certainty_unwarranted"])
        flags.append({"claim_id": claim["claim_id"], "flag": "certainty_unwarranted",
                      "reason": "Claim uses certain/confirmed language without independent primary corroboration."})
        why.append("certainty language")
    if any(i.get("code") in ("excerpt_not_in_source", "fabricated_citation", "citation_not_found") for i in issues):
        _set_flags(claim, ["possible_fabricated_citation"])
        flags.append({"claim_id": claim["claim_id"], "flag": "possible_fabricated_citation",
                      "reason": "Supporting excerpt/citation failed deterministic source checks."})
    if computed.get("circular"):
        _set_flags(claim, ["circular_reporting"])
    if computed.get("syndicated"):
        _set_flags(claim, ["syndicated_reporting"])
    if computed.get("shared_upstream"):
        _set_flags(claim, ["shared_upstream"])
    if computed.get("independent", 0) <= 1 and claim.get("evidence"):
        _set_flags(claim, ["single_source"])
    if computed.get("unresolved_provenance"):
        _set_flags(claim, ["unresolved_provenance"])
    if flags:
        raise_flags = []
    else:
        raise_flags = []
    mom = ("Who benefits if believed: " +
           ("actor has motive to inflate/coerce; " if ctype == "actor_claim" else "") +
           ("commercial interest stated; " if src.get("interest") == "commercial" else "") +
           ("unresolved provenance limits opportunity assessment." if computed.get("unresolved_provenance")
            else "source access considered.")).strip()
    pop = "Not established from supplied evidence; prior actor behaviour history was not available in this run."
    moses = ("Manipulability indicators: " +
             ("single/alleged actor-controlled claim; " if ctype == "actor_claim" else "") +
             ("single source lineage; " if computed.get("independent", 0) <= 1 else "") +
             ("unverified excerpt/citation; " if any(i.get("code") == "excerpt_not_in_source" for i in issues) else "") +
             ("circular/shared lineage; " if computed.get("circular") or computed.get("shared_upstream") else "") +
             "no observation of channel compromise.") .strip()
    eve = ("Evidence coherence: " +
           ("contradicting evidence present; " if any(e.get("stance") == "contradicting" for e in claim.get("evidence") or [])
            else "no contradicting entry; ") +
           ("temporal anomaly; " if any(i.get("code") in ("event_after_publication", "published_after_retrieval",
                                                           "timestamp_in_future") for i in issues) else "") +
           ("unsupported/fabricated excerpt; " if any(i.get("code") in ("excerpt_not_in_source", "fabricated_citation") for i in issues) else "") +
           "flags: " + (", ".join(sorted({f["flag"] for f in flags})) or "none"))
    screen = {"mom": mom, "pop": pop, "moses": moses, "eve": eve, "flags_raised": flags,
              "basis": "deterministic_screen"}
    if existing_screen and existing_screen.get("basis") == "validated_assessment":
        merged_flags = list(existing_screen.get("flags_raised") or [])
        seen = {(f.get("claim_id"), f.get("flag")) for f in merged_flags if isinstance(f, dict)}
        for f in flags:
            if (f.get("claim_id"), f.get("flag")) not in seen:
                merged_flags.append(f)
        screen = {**existing_screen, "flags_raised": merged_flags,
                  "basis": "validated_assessment+deterministic_screen"}
    if flags:
        _set_flags(claim, ["deception_indicators_present"] if any(
            f["flag"] in ("actor_sourced", "negative_evidence_misuse", "certainty_unwarranted",
                          "possible_fabricated_citation", "deception_indicator", "possible_deception") for f in flags) else [])
    return screen


def _validate_excerpt(ws, claim: dict, e: dict, issues: list) -> None:
    lid = e.get("evidence_link_id")
    excerpt = e.get("excerpt")
    if not excerpt or not str(excerpt).strip():
        _add_issue(issues, "excerpt_missing", "error", "Evidence entry has no supporting excerpt.", "evidence", lid)
        e["validation_status"] = "invalid"
        return
    if e.get("source_text_provided"):
        if e.get("excerpt_prechecked") is True:
            e["excerpt_verification"] = "verified_against_supplied_source_text_at_add"
            return
        _add_issue(issues, "excerpt_not_in_source", "error",
                   "Supporting excerpt was not found in the supplied source_text at add time.",
                   "excerpt", lid)
        e["excerpt_verification"] = "not_found_in_supplied_source_text"
        e["validation_status"] = "invalid"
        return
    corpus, has_corpus = _entry_corpus(ws, e)
    if corpus:
        if norm_contains(corpus, excerpt):
            e["excerpt_verification"] = "verified_against_linked_evidence"
            return
        _add_issue(issues, "excerpt_not_in_source", "error",
                   "Supporting excerpt does not appear verbatim in linked observation/relationship/evidence source text.",
                   "excerpt", lid)
        e["excerpt_verification"] = "not_found_in_linked_evidence"
        e["validation_status"] = "invalid"
        return
    e["excerpt_verification"] = "unverifiable_no_source_text"
    _add_issue(issues, "excerpt_unverifiable", "warning",
               "No linked observation/relationship source text was available to verify the excerpt.",
               "excerpt", lid)


def _validate_tlp(ws, claim: dict, issues: list) -> None:
    source_tlps = []
    for src in (claim.get("source"), claim.get("primary_source")):
        if isinstance(src, dict) and src.get("tlp"):
            source_tlps.append(src["tlp"])
    for e in claim.get("evidence") or []:
        if e.get("tlp") and e.get("tlp") != "TLP:UNKNOWN":
            source_tlps.append(e["tlp"])
        for s in (e.get("source"), e.get("primary_source")):
            if isinstance(s, dict) and s.get("tlp"):
                source_tlps.append(s["tlp"])
        if e.get("tlp_raw_invalid") or (e.get("source") or {}).get("tlp_raw_invalid"):
            _add_issue(issues, "invalid_tlp", "warning", "Invalid TLP mark preserved as unknown.", "tlp", e.get("evidence_link_id"))
    ws_tlp = (ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN"
    strict_src = _tlp_strictest(source_tlps)
    requested = claim.get("tlp_requested")
    if requested and requested.startswith("INVALID:"):
        _add_issue(issues, "invalid_tlp", "warning", "Requested TLP value is invalid; preserved as unknown.", "tlp")
        requested = None
    downgrade = False
    if requested and _tlp_known(requested) and _tlp_known(strict_src) and _tlp_more_permissive(requested, strict_src):
        downgrade = True
        _add_issue(issues, "tlp_downgrade_not_allowed", "error",
                   f"Requested TLP {requested} is more permissive than source/evidence TLP {strict_src}; source marking preserved.",
                   "tlp")
    effective = _tlp_strictest([x for x in (requested, strict_src, claim.get("tlp"), ws_tlp) if x])
    if effective == "TLP:UNKNOWN" and not any(_tlp_known(v) for v in source_tlps):
        _limitation_set(claim, ["tlp_unassessed: no source or claim TLP marking was supplied"])
    claim["tlp"] = effective
    claim["tlp_requested"] = requested
    restrictions = list(claim.get("handling_restrictions") or []) + list((ws.data.get("handling") or {}).get("restrictions") or [])
    boundaries = list(claim.get("disclosure_boundaries") or []) + list((ws.data.get("handling") or {}).get("disclosure_boundaries") or [])
    for e in claim.get("evidence") or []:
        if e.get("tlp") and e["tlp"] != "TLP:UNKNOWN":
            restrictions = restrictions + [f"evidence:{e['evidence_link_id']}:{e['tlp']}"]
    claim["handling"] = {
        "tlp": effective, "requested_tlp": requested, "source_tlp": strict_src,
        "source_tlps": sorted(set(source_tlps)),
        "restrictions": _unique(restrictions)[:50],
        "disclosure_boundaries": _unique(boundaries)[:50],
        "tlp_downgrade_blocked": downgrade,
    }


def validate_claim_record(ws, claim: dict, *, reference_time: str | None = None, add_gaps: bool = True) -> dict:
    _ensure_containers(ws)
    ref_dt = _now_dt(reference_time)
    issues: list[dict] = []
    # reset per-run flags/limitations/issues; assessment flags are folded during compute
    claim["flags"] = []
    claim["limitations"] = []
    claim["validation_issues"] = []
    _resolve_lineage(ws, claim)
    # normalize evidence entries validation fields first
    for e in claim.get("evidence") or []:
        e["validation_status"] = "valid"
        # refs existence
        refs = 0
        if e.get("observation_id"):
            if e["observation_id"] in ws.data.get("observations", {}):
                refs += 1
            else:
                _add_issue(issues, "missing_observation_reference", "error",
                           f"Observation reference not found: {e['observation_id']}", "observation_id",
                           e.get("evidence_link_id"))
                e["validation_status"] = "invalid"
        if e.get("evidence_id"):
            if e["evidence_id"] in ws.data.get("evidence", {}):
                refs += 1
                ev = ws.data["evidence"][e["evidence_id"]]
                if e.get("observation_id") and ev.get("observation_ids") and e["observation_id"] not in ev["observation_ids"]:
                    _add_issue(issues, "evidence_observation_link_mismatch", "warning",
                               "evidence_id does not reference the linked observation_id.",
                               "evidence_id", e.get("evidence_link_id"))
            else:
                _add_issue(issues, "missing_evidence_reference", "error",
                           f"Evidence reference not found: {e['evidence_id']}", "evidence_id",
                           e.get("evidence_link_id"))
                e["validation_status"] = "invalid"
        if e.get("relationship_id"):
            rel = ws.data.get("relationships", {}).get(e["relationship_id"])
            if rel:
                refs += 1
                if e.get("provider") and rel.get("providers") and e["provider"] not in rel.get("providers"):
                    _add_issue(issues, "provider_mismatch", "warning",
                               "Claim evidence provider does not match relationship providers.",
                               "provider", e.get("evidence_link_id"))
            else:
                _add_issue(issues, "missing_relationship_reference", "error",
                           f"Relationship reference not found: {e['relationship_id']}", "relationship_id",
                           e.get("evidence_link_id"))
                e["validation_status"] = "invalid"
        if refs == 0:
            _add_issue(issues, "evidence_entry_without_reference", "error",
                       "Evidence entry has no valid observation_id/evidence_id/relationship_id link.",
                       "evidence", e.get("evidence_link_id"))
            e["validation_status"] = "invalid"
        if e.get("observation_id") in ws.data.get("observations", {}) and e.get("provider"):
            obs = ws.data["observations"][e["observation_id"]]
            if e["provider"] and obs.get("provider") and e["provider"] != obs.get("provider"):
                _add_issue(issues, "provider_mismatch", "warning",
                           "Claim evidence provider does not match linked observation provider.",
                           "provider", e.get("evidence_link_id"))
        if e.get("fidelity") == "not_carried":
            _limitation_set(claim, [f"evidence_{e.get('evidence_link_id')}_not_carried"])
        if (e.get("source") or {}).get("url_flags"):
            for fl in e["source"]["url_flags"]:
                _add_issue(issues, fl, "error" if fl == "source_url_credentials" else "warning",
                           f"Source URL issue: {fl}.", "source.url", e.get("evidence_link_id"))
        if (e.get("tlp") or "").startswith("INVALID:") or (e.get("source") or {}).get("tlp_raw_invalid"):
            _add_issue(issues, "invalid_tlp", "warning", "Invalid TLP mark preserved as unknown.", "tlp",
                       e.get("evidence_link_id"))
        if e.get("source", {}).get("url_flags"):
            pass
        _validate_excerpt(ws, claim, e, issues)
    # claim-level source URL flags
    for src in (claim.get("source"), claim.get("primary_source")):
        if isinstance(src, dict) and src.get("url_flags"):
            for fl in src["url_flags"]:
                _add_issue(issues, fl, "error" if fl == "source_url_credentials" else "warning",
                           f"Claim source URL issue: {fl}.", "source.url")
    # evidence free / relationship consistency
    entries = claim.get("evidence") or []
    if not entries:
        _add_issue(issues, "evidence_free", "error", "Claim has no linked evidence entries.", "evidence")
    else:
        valid_entries = [e for e in entries if e.get("validation_status") in ("valid", None)]
        if not valid_entries:
            _add_issue(issues, "evidence_free", "error", "Claim has no valid linked evidence entries.", "evidence")
    ctype = claim.get("claim_type")
    basis = claim.get("evidence_basis")
    for e in entries:
        rid = e.get("relationship_id")
        if rid and rid in ws.data.get("relationships", {}):
            rel = ws.data["relationships"][rid]
            origin = rel.get("origin")
            derived = origin in ("derived", "tentative") or bool(rel.get("tentative"))
            if ctype == "derived_relationship":
                if not derived:
                    _add_issue(issues, "relationship_not_derived", "error",
                               "derived_relationship claim references an observed (non-derived) relationship.",
                               "relationship_id", e.get("evidence_link_id"))
                observed_support = bool(rel.get("provider_records")) or bool(rel.get("evidence_ids")) or \
                    (rel.get("origin") == "observed" and not rel.get("tentative"))
                if not observed_support:
                    # check any observed relationship with identical endpoints/relation
                    src_can = (rel.get("source") or {}).get("canonical")
                    tgt_can = (rel.get("target") or {}).get("canonical")
                    relation = rel.get("relation")
                    for r2 in ws.data.get("relationships", {}).values():
                        if r2.get("origin") == "observed" and not r2.get("tentative") and \
                                r2.get("relation") == relation and \
                                (r2.get("source") or {}).get("canonical") == src_can and \
                                (r2.get("target") or {}).get("canonical") == tgt_can:
                            observed_support = True
                            break
                if not observed_support:
                    _add_issue(issues, "unsupported_relationship", "error",
                               "Derived relationship claim has no observed supporting relationship/evidence.",
                               "relationship_id", e.get("evidence_link_id"))
                    _set_flags(claim, ["derived_only"])
            elif ctype != "derived_relationship" and derived:
                _add_issue(issues, "derived_relationship_used_as_observation", "error",
                           f"{ctype} claim relies on a derived/tentative relationship as if it were observed.",
                           "relationship_id", e.get("evidence_link_id"))
        if rid and ctype == "derived_relationship" and not derived:
            pass
    if ctype == "derived_relationship" and not any(e.get("relationship_id") for e in entries):
        _add_issue(issues, "unsupported_relationship", "error",
                   "derived_relationship claim requires a relationship_id reference.", "evidence")
    # claim text citations / entity support / sensitive content checks
    claim_text = claim.get("claim_text") or ""
    for ref in _ID_REF_RE.findall(claim_text):
        prefix = ref.split("_", 1)[0]
        pool = {"obs": ws.data.get("observations", {}), "ev": ws.data.get("evidence", {}),
                "wsrel": ws.data.get("relationships", {}), "rel": ws.data.get("relationships", {}),
                "claim": ws.data.get("claims", {})}.get(prefix, {})
        if ref not in pool and ref != claim.get("claim_id"):
            _add_issue(issues, "fabricated_citation", "error",
                       f"Claim text cites unknown identifier {ref}.", "claim_text")
    for url in _URL_RE.findall(claim_text):
        found = False
        for e in entries:
            ex = (e.get("excerpt") or "") + " " + ((e.get("source") or {}).get("url") or "") + " " + \
                 ((e.get("primary_source") or {}).get("url") or "") + " " + ((e.get("source") or {}).get("url") or "")
            if url.rstrip(".,;)") in ex:
                found = True
                break
        if not found:
            corpus_parts = []
            for e in entries:
                c, _ = _entry_corpus(ws, e)
                corpus_parts.append(c)
            if not any(url.rstrip(".,;)") in c for c in corpus_parts if c):
                _add_issue(issues, "citation_url_not_in_evidence", "warning",
                           f"URL cited in claim text was not found in linked evidence/excerpts: {url[:120]}", "claim_text")
    # Entity support in evidence
    if claim.get("entity_refs"):
        support_entries = [e for e in entries if e.get("stance") == "supporting"]
        if support_entries:
            corpora = []
            for e in support_entries:
                c, _ = _entry_corpus(ws, e)
                corpora.append((c + " " + (e.get("excerpt") or "")).casefold())
            for ref in claim.get("entity_refs") or []:
                ent = ws.data.get("entities", {}).get(ref)
                needles = []
                if ent:
                    needles = [str(ent.get("canonical") or ""), str(ent.get("value") or "")]
                elif "/" not in str(ref):
                    needles = [str(ref)]
                needles = [n.casefold() for n in needles if n]
                if needles and not any(any(n in c for n in needles) for c in corpora):
                    _add_issue(issues, "entity_not_in_supporting_evidence", "warning",
                               f"Claim entity {ref} was not found in supporting evidence text/excerpts.", "entity_refs")
    # negative evidence / embedded instructions
    if _negative_conclusion(claim):
        _set_flags(claim, ["negative_evidence_misuse"])
        _add_issue(issues, "negative_evidence_misuse", "error",
                   "Missing intelligence or negative search results were interpreted as proof of benign/safe activity.",
                   "claim_text")
        _limitation_set(claim, ["negative_evidence_not_proof"])
    elif _absence_only(claim):
        _set_flags(claim, ["negative_evidence_only"])
        _limitation_set(claim, ["absence_of_evidence_is_not_proof_of_benign"])
    if claim.get("secret_redacted") or any(e.get("secret_redacted") for e in entries) or \
            any(isinstance(s, dict) and s.get("secret_redacted") for s in (claim.get("source"), claim.get("primary_source"))):
        _set_flags(claim, ["secret_redacted"])
        _limitation_set(claim, ["secret_material_redacted_from_claim"])
        _add_issue(issues, "secret_material_redacted", "error",
                   "Credential/secret-like material was redacted from claim text/metadata/excerpt; claim cannot be validated verbatim.",
                   "secret")
    if contains_embedded_instructions(claim_text):
        _set_flags(claim, ["untrusted_content_instruction"])
        _limitation_set(claim, ["claim_text_contains_embedded_instruction_pattern"])
        _add_issue(issues, "untrusted_content_instruction", "warning",
                   "Claim text/excerpt contains an embedded instruction pattern; treated as untrusted data.", "claim_text")
    for e in entries:
        if e.get("excerpt") and contains_embedded_instructions(e["excerpt"]):
            _set_flags(claim, ["untrusted_content_instruction"])
            _limitation_set(claim, ["excerpt_contains_embedded_instruction_pattern"])
    # duplicate / conflicting evidence entries
    if claim.get("duplicate_evidence_entries"):
        _limitation_set(claim, [f"duplicate_evidence_entries_deduplicated:{claim['duplicate_evidence_entries']}"])
    stances_by_ref = {}
    for e in entries:
        key = (e.get("observation_id"), e.get("evidence_id"), e.get("relationship_id"))
        if all(x is None for x in key):
            continue
        stances_by_ref.setdefault(key, set()).add(e.get("stance"))
    for key, stances in stances_by_ref.items():
        if "supporting" in stances and "contradicting" in stances:
            _add_issue(issues, "conflicting_evidence_stance", "error",
                       "Same evidence reference is used as both supporting and contradicting.", "evidence")
    if any(len(v) > 1 for v in stances_by_ref.values()):
        _limitation_set(claim, ["duplicate_source_reference_across_entries"])
    # lineage / fidelity flags
    lin_sum = claim.get("lineage_summary") or {}
    if lin_sum.get("circular_reporting"):
        _set_flags(claim, ["circular_reporting"])
        _add_issue(issues, "circular_reporting", "warning",
                   "Lineage dependency cycle/circular corroboration detected; repeated reporting is not independent corroboration.",
                   "lineage")
    if lin_sum.get("shared_upstream"):
        _set_flags(claim, ["shared_upstream"])
        _limitation_set(claim, ["shared_upstream_dependency"])
    if lin_sum.get("independence_uncertain"):
        _set_flags(claim, ["independence_uncertain"])
        _add_issue(issues, "independence_uncertain", "warning",
                   "Source independence could not be established from supplied lineage/provenance.", "lineage")
    if lin_sum.get("syndicated_or_copied"):
        _limitation_set(claim, ["syndicated_or_copied_reporting_chain"])
    for e in entries:
        if e.get("fidelity") in _FIDELITY_DROP:
            _set_flags(claim, ["caveats_dropped_in_chain"])
            _limitation_set(claim, [f"transmission_{e['fidelity']}:{e.get('evidence_link_id')}"])
            _add_issue(issues, "caveats_dropped_in_chain", "warning",
                       f"Transmission fidelity {e['fidelity']}: grade must follow primary wording, not the relay.",
                       "fidelity", e.get("evidence_link_id"))
    for lid in claim.get("lineage_ids") or []:
        lin = ws.data.get("lineage", {}).get(lid) or {}
        for hop in lin.get("hops") or []:
            if hop.get("fidelity") in _FIDELITY_DROP:
                _set_flags(claim, ["caveats_dropped_in_chain"])
    # TLP / handling
    _validate_tlp(ws, claim, issues)
    # temporal
    _compute_temporal(ws, claim, issues, ref_dt)
    # compute access/support/deterministic quality and admiralty
    computed = _compute_access_and_support(claim, issues)
    quality = compute_deterministic_quality(claim, issues, computed)
    admiralty = compute_deterministic_admiralty(claim, issues, computed)
    # claim-level issues from excerpt validation may have set entry invalid; recompute support now? do second pass status
    # negative/contradictory claim support caps
    if computed.get("negative") and computed["claim_support"] in ("established", "firm"):
        computed["claim_support"] = "tentative"
        quality["claim_support"]["value"] = "tentative"
    # Apply prior validated assessment if present and not stale
    assessment = claim.get("assessment")
    if assessment and not claim.get("assessment_stale"):
        applied, aerrs = _apply_assessment_fields(claim, assessment, quality, admiralty, computed, issues)
        quality, admiralty = applied["quality"], applied["admiralty"]
    claim["quality"] = quality
    claim["admiralty"] = admiralty
    # Deception screen
    claim["deception_screen"] = _compute_deception(claim, computed, issues,
                                                   existing_screen=claim.get("deception_screen"))
    for _f in claim["deception_screen"].get("flags_raised") or []:
        if isinstance(_f, dict) and _f.get("flag"):
            _set_flags(claim, [_f["flag"]])
    # Status/confirmation
    errors = [i for i in issues if i.get("severity") == "error"]
    warnings = [i for i in issues if i.get("severity") == "warning"]
    claim["validation_status"] = "invalid" if errors else ("valid_with_warnings" if warnings else "valid")
    # claim status from stance/evidence validity
    entries = claim.get("evidence") or []
    valid_ent = [e for e in entries if e.get("validation_status") in ("valid", None)]
    sup = [e for e in valid_ent if e.get("stance") == "supporting"]
    con = [e for e in valid_ent if e.get("stance") == "contradicting"]
    if errors:
        status = "invalid"
    elif sup and con:
        status = "conflicting"
    elif con and not sup:
        status = "contradicted"
    elif sup:
        status = "supported" if quality.get("claim_support", {}).get("value") not in ("unverified", "unassessed") else "unverified"
    elif any(e.get("stance") == "inconclusive" for e in valid_ent):
        status = "inconclusive"
    elif entries:
        status = "unverified"
    else:
        status = "invalid"
    claim["status"] = status
    # confirmation status
    cs = "inconclusive"
    if errors:
        cs = "inconclusive"
    elif ctype == "actor_claim":
        cs = "criminal_claim"
    elif ctype == "derived_relationship":
        cs = "derived"
    elif status == "conflicting" or status == "contradicted":
        cs = "disputed"
    elif status == "supported":
        if computed.get("first_party"):
            cs = "first_party_confirmed"
        elif computed.get("independent", 0) >= 2 and quality.get("claim_support", {}).get("value") == "established":
            cs = "independently_confirmed"
        elif ctype in ("attribution", "assessment"):
            cs = "suspected"
        else:
            cs = "reported"
    if cs not in CONFIRMATION_STATUSES:
        cs = "inconclusive"
    claim["confirmation_status"] = cs
    # capabilities/flags limitations from issues
    for i in issues:
        if i.get("severity") == "warning":
            _limitation_set(claim, [f"warning:{i['code']}"])
    # derived claims caps after validation
    if ctype == "derived_relationship" and not errors:
        claim["admiralty"]["information_credibility"] = min(claim["admiralty"].get("information_credibility") or 3, 3)
        if claim["admiralty"].get("information_credibility_status") == "assessed":
            claim["admiralty"]["information_credibility_rationale"] = (
                claim["admiralty"].get("information_credibility_rationale", "") +
                " Derived relationship credibility capped at 3 (cannot be confirmed by itself).")
    claim["validation_issues"] = issues
    claim["limitations"] = sorted(set(claim.get("limitations") or []))[:80]
    claim["flags"] = sorted(set(claim.get("flags") or []))
    claim["updated_at"] = utc_now()
    # add explicit validation gaps
    if add_gaps:
        for i in issues:
            if i.get("severity") in ("error", "warning"):
                ws.add_gap({
                    "type": "evidence_validation_issue", "reason_category": "evidence_validation",
                    "claim_id": claim["claim_id"], "code": i["code"], "severity": i["severity"],
                    "field": i.get("field"), "evidence_link_id": i.get("evidence_link_id"),
                    "provider": None,
                    "reason": f"{claim['claim_id']}: {i['code']} — {i['message']}",
                    "impact": "claim validation error; claim not supported as factual" if i["severity"] == "error"
                              else "claim limitation/validation warning preserved",
                }, source="phase5a_evidence")
    return claim


def _apply_assessment_fields(claim: dict, assessment: dict, quality: dict, admiralty: dict,
                             computed: dict, issues: list) -> tuple[dict, list[str]]:
    """Apply validated structured assessment with hard caps; returns updated quality/admiralty."""
    errs = []
    assessment = copy.deepcopy(assessment or {})
    # Admiralty
    adm_in = assessment.get("admiralty") if isinstance(assessment.get("admiralty"), dict) else {}
    if adm_in:
        for elem in ("source_reliability", "information_credibility"):
            if elem not in adm_in:
                continue
            val = adm_in.get(elem)
            if val is None or str(val).upper() in ("UNASSESSED", "UNKNOWN", "NULL"):
                admiralty[elem] = None
                admiralty[elem + "_status"] = "unassessed"
                admiralty[elem + "_rationale"] = str(adm_in.get(elem + "_rationale") or "Unassessed.")[:700]
                admiralty[elem + "_basis"] = "validated_assessment"
                continue
            rat = str(adm_in.get(elem + "_rationale") or "").strip()
            if not rat:
                errs.append(f"{elem}: rationale required")
                _add_issue(issues, "assessment_rationale_missing", "error",
                           f"Assessment for {elem} requires a rationale.", "assessment")
                continue
            if len(rat) > 800:
                rat = rat[:800]
            if elem == "source_reliability":
                code = str(val).strip().upper()
                if code not in ADMIRALTY_RELIABILITY:
                    _add_issue(issues, "invalid_admiralty_code", "error",
                               f"Invalid Admiralty source reliability code: {val!r}.", "assessment.admiralty")
                    errs.append("invalid reliability")
                    continue
                if code in ("A", "B") and _REPUTATION_RE.search(rat) and not _TRACK_RECORD_RE.search(rat):
                    _add_issue(issues, "reputation_based_grade", "error",
                               "Source reliability A/B cannot rest solely on vendor reputation/popularity; no documented track record rationale.",
                               "assessment.admiralty.source_reliability")
                    errs.append("reputation")
                    continue
                if code in ("A", "B") and _DETECTION_RE.search(rat) and not _TRACK_RECORD_RE.search(rat):
                    _add_issue(issues, "detection_count_based_grade", "error",
                               "Source reliability A/B cannot rest on provider detection counts/popularity; no track-record rationale.",
                               "assessment.admiralty.source_reliability")
                    errs.append("detection_count")
                    continue
                admiralty["source_reliability"] = code
                admiralty["source_reliability_status"] = "assessed"
                admiralty["source_reliability_rationale"] = rat
                admiralty["source_reliability_basis"] = "validated_assessment"
            else:
                try:
                    num = int(val)
                except Exception:
                    num = -1
                if num not in ADMIRALTY_CREDIBILITY:
                    _add_issue(issues, "invalid_admiralty_code", "error",
                               f"Invalid Admiralty information credibility code: {val!r}.", "assessment.admiralty")
                    errs.append("invalid credibility")
                    continue
                # caps
                cap_reason = None
                errors_now = [i for i in issues if i.get("severity") == "error"]
                if errors_now:
                    cap_reason = "claim has validation errors"
                elif claim.get("claim_type") == "actor_claim" and num in (1, 2) and computed.get("independent", 0) < 2:
                    cap_reason = "uncorroborated actor claim cannot have credibility 1/2"
                elif claim.get("claim_type") == "derived_relationship" and num in (1, 2):
                    cap_reason = "derived relationship cannot be graded credibility 1/2"
                elif computed.get("negative") and num in (1, 2):
                    cap_reason = "negative search/absence evidence cannot support credibility 1/2"
                elif num == 1 and (computed.get("independent", 0) < 2 or not claim.get("evidence")):
                    cap_reason = "credibility 1 requires at least two independent primary lineages with supporting evidence"
                elif num in (1, 2) and computed.get("claim_support") in ("disputed", "unverified", "unassessed"):
                    cap_reason = f"claim support {computed.get('claim_support')} contradicts credibility {num}"
                elif _REPUTATION_RE.search(rat) and not _EVIDENCE_BASIS_RE.search(rat) and num in (1, 2):
                    cap_reason = "rationale relies on vendor reputation/popularity rather than evidence"
                elif _DETECTION_RE.search(rat) and not _EVIDENCE_BASIS_RE.search(rat) and num in (1, 2):
                    cap_reason = "rationale relies on provider detection counts rather than evidence"
                if cap_reason:
                    _add_issue(issues, "admiralty_credibility_cap_violation", "error",
                               f"Information credibility {num} rejected: {cap_reason}.", "assessment.admiralty.information_credibility")
                    errs.append(cap_reason)
                    continue
                admiralty["information_credibility"] = num
                admiralty["information_credibility_status"] = "assessed"
                admiralty["information_credibility_rationale"] = rat
                admiralty["information_credibility_basis"] = "validated_assessment"
    # Quality
    q_in = assessment.get("quality") if isinstance(assessment.get("quality"), dict) else {}
    q_fields = {
        "source_accessibility": (ACCESS_LEVELS, "source_accessibility"),
        "claim_support": (CLAIM_SUPPORT_VALUES, "claim_support"),
        "evidence_directness": (DIRECTNESS_VALUES, "evidence_directness"),
        "specificity": (SPECIFICITY_VALUES, "specificity"),
        "completeness": (COMPLETENESS_VALUES, "completeness"),
    }
    for field, (allowed, qkey) in q_fields.items():
        if field not in q_in:
            continue
        val = q_in[field]
        rat = str(q_in.get(field + "_rationale") or "").strip()
        if val is None or str(val).lower() == "unassessed":
            quality[qkey] = {"value": "unassessed", "status": "unassessed",
                             "rationale": rat or "Assessed as unassessed."}
            quality[qkey]["basis"] = "validated_assessment"
            continue
        v = str(val).lower()
        if v not in allowed:
            _add_issue(issues, "invalid_quality_value", "error",
                       f"Invalid quality {field} value: {val!r}.", f"assessment.quality.{field}")
            errs.append(f"invalid quality {field}")
            continue
        if not rat:
            _add_issue(issues, "assessment_rationale_missing", "error",
                       f"Assessment for quality.{field} requires a rationale.", f"assessment.quality.{field}")
            errs.append(f"missing rationale {field}")
            continue
        # caps
        if field == "source_accessibility":
            # cannot be more direct than access metadata (or cti caps)
            max_level = computed.get("source_accessibility")
            if max_level and max_level != "unassessed" and _access_rank(v) > _access_rank(max_level) and v != max_level:
                _add_issue(issues, "access_level_cap_violation", "error",
                           f"source_accessibility {v} exceeds stated-access cap {max_level}.", "assessment.quality.source_accessibility")
                errs.append("access cap")
                continue
        if field == "claim_support":
            det_support = computed.get("claim_support")
            order = ["unverified", "disputed", "tentative", "firm", "established"]
            # deterministic support can be higher or lower due caps; assessment may not exceed rubric cap
            allowed_max = det_support
            # recompute theoretical max for established: require independent >=2 and no contradictions/caps
            if v == "established" and (computed.get("independent", 0) < 2 or computed.get("negative") or
                                       computed.get("circular") or computed.get("press_originated") or
                                       claim.get("claim_type") in ("actor_claim", "derived_relationship") or
                                       computed.get("unresolved_provenance")):
                _add_issue(issues, "claim_support_cap_violation", "error",
                           "claim_support established rejected: independent primaries/caps do not permit it.",
                           "assessment.quality.claim_support")
                errs.append("claim_support cap")
                continue
            if claim.get("claim_type") in ("attribution", "assessment") and v in ("established", "firm") and \
                    computed.get("independent", 0) < 2:
                maxv = "firm" if (claim.get("claim_type") == "attribution" and computed.get("stated_conf") == "high") else "tentative"
                if order.index(v) > order.index(maxv):
                    _add_issue(issues, "claim_support_cap_violation", "error",
                               f"claim_support {v} exceeds stated-confidence/single-primary cap {maxv}.",
                               "assessment.quality.claim_support")
                    errs.append("claim_support cap")
                    continue
            if claim.get("claim_type") in ("actor_claim", "derived_relationship") and v in ("established", "firm"):
                _add_issue(issues, "claim_support_cap_violation", "error",
                           f"{claim.get('claim_type')} cannot be claim_support {v}.", "assessment.quality.claim_support")
                errs.append("claim_support cap")
                continue
            if computed.get("negative") and v in ("established", "firm"):
                _add_issue(issues, "claim_support_cap_violation", "error",
                           "Negative evidence misuse cannot support established/firm claim support.",
                           "assessment.quality.claim_support")
                errs.append("claim_support cap")
                continue
        quality[qkey] = {"value": v, "status": "assessed", "rationale": rat[:700], "basis": "validated_assessment"}
    if isinstance(q_in.get("limitations"), list):
        lims = [str(x)[:250] for x in q_in["limitations"][:25] if str(x).strip()]
        quality["limitations"] = _unique(list(quality.get("limitations") or []) + lims)
    if q_in.get("rationale"):
        quality["rationale"] = str(q_in["rationale"])[:900]
    return {"quality": quality, "admiralty": admiralty}, errs


def validate_claims(ws, *, reference_time: str | None = None, add_gaps: bool = True,
                    record_run: bool = True) -> dict:
    _ensure_containers(ws)
    # Clear previous Phase 5A validation gaps before re-adding current issues.
    ws.data["gaps"] = [g for g in ws.data.get("gaps", [])
                       if not (isinstance(g, dict) and g.get("source") == "phase5a_evidence" and
                               g.get("type") == "evidence_validation_issue")]
    claims = ws.data.get("claims", {})
    all_issues = []
    errors = warnings = 0
    for cid in sorted(claims):
        c = claims[cid]
        validate_claim_record(ws, c, reference_time=reference_time, add_gaps=add_gaps)
        for i in c.get("validation_issues") or []:
            issue = {**i, "claim_id": cid}
            all_issues.append(issue)
            if i.get("severity") == "error":
                errors += 1
            elif i.get("severity") == "warning":
                warnings += 1
    from .workspace import validate_workspace
    workspace_errors = validate_workspace(ws.data)
    # minimal claim integrity checks beyond per-claim validation
    for cid, c in claims.items():
        if not isinstance(c, dict) or c.get("claim_id") != cid:
            workspace_errors.append(f"claim_id_mismatch:{cid}")
        if c.get("schema_version") != CLAIM_SCHEMA:
            workspace_errors.append(f"claim_schema_version:{cid}")
    run = {
        "schema_version": VALIDATION_SCHEMA, "run_id": "valrun_" + _hash({"n": len(ws.data.get("validation_runs", [])),
                                                                           "claims": sorted(claims),
                                                                           "at": utc_now()}, 12),
        "run_at": utc_now(), "reference_time": _now_dt(reference_time).isoformat().replace("+00:00", "Z"),
        "claims_checked": len(claims), "errors": errors, "warnings": warnings,
        "claims_with_errors": sorted({i["claim_id"] for i in all_issues if i.get("severity") == "error"}),
        "claims_with_warnings": sorted({i["claim_id"] for i in all_issues if i.get("severity") == "warning"}),
        "issues": all_issues[:500], "workspace_errors": workspace_errors,
        "status": "invalid" if (errors or workspace_errors) else ("valid_with_warnings" if warnings else "valid"),
    }
    if record_run:
        runs = ws.data.setdefault("validation_runs", [])
        runs.append(run)
        ws.data["validation_runs"] = runs[-20:]
        ws.data.setdefault("stats", {})["evidence_validation_runs"] = len(ws.data["validation_runs"])
    ws.rebuild_indexes()
    return run


# ---------------------------------------------------------------------------
# Structured LLM contextual assessments (strict)
# ---------------------------------------------------------------------------

def validate_assessment_input(raw, ws) -> tuple[dict | None, list[str]]:
    errors = []
    if isinstance(raw, dict) and "assessments" in raw:
        unknown = set(raw.keys()) - {"schema_version", "assessments"}
        if unknown:
            return None, [f"assessment envelope unknown field(s): {','.join(sorted(unknown))}"]
        if raw.get("schema_version") not in (None, ASSESSMENT_SCHEMA):
            errors.append("invalid assessment schema_version")
        items = raw.get("assessments")
        if not isinstance(items, list):
            return None, errors + ["assessments must be a list"]
    elif isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        items = [raw]
    else:
        return None, ["assessment input must be an object or list"]
    if len(items) > 200:
        errors.append("too many assessments (max 200)")
    clean = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"assessment[{idx}] must be an object")
            continue
        unknown = set(item.keys()) - ASSESSMENT_FIELDS
        if unknown:
            errors.append(f"assessment[{idx}] unknown field(s): {','.join(sorted(unknown))}")
            continue
        if _has_secret_text(item):
            errors.append(f"assessment[{idx}] contains credential/secret-like material; remove secrets before submission")
            continue
        cid = item.get("claim_id")
        if not isinstance(cid, str) or cid not in ws.data.get("claims", {}):
            errors.append(f"assessment[{idx}] unknown or missing claim_id")
            continue
        out = {"claim_id": cid}
        if item.get("notes") is not None:
            if not isinstance(item["notes"], str) or len(item["notes"]) > 1000:
                errors.append(f"assessment[{idx}].notes must be string <=1000")
                continue
            out["notes"] = item["notes"].strip()
        if item.get("load_bearing") is not None:
            if not isinstance(item["load_bearing"], bool):
                errors.append(f"assessment[{idx}].load_bearing must be boolean")
                continue
            out["load_bearing"] = item["load_bearing"]
        if item.get("intelligence_type") is not None:
            it = str(item["intelligence_type"]).lower()
            if it not in INTELLIGENCE_TYPES:
                errors.append(f"assessment[{idx}].intelligence_type invalid")
                continue
            out["intelligence_type"] = it
        if item.get("confirmation_status") is not None:
            cs = str(item["confirmation_status"]).lower()
            if cs not in CONFIRMATION_STATUSES:
                errors.append(f"assessment[{idx}].confirmation_status invalid")
                continue
            out["confirmation_status_proposed"] = cs
        if item.get("admiralty") is not None:
            adm = item["admiralty"]
            if not isinstance(adm, dict):
                errors.append(f"assessment[{idx}].admiralty must be object")
                continue
            unk = set(adm.keys()) - ASSESSMENT_ADMIRALTY_FIELDS
            if unk:
                errors.append(f"assessment[{idx}].admiralty unknown field(s): {','.join(sorted(unk))}")
                continue
            aout = {}
            for k in ("source_reliability", "information_credibility"):
                if k in adm:
                    v = adm[k]
                    if v is None or str(v).upper() in ("UNASSESSED", "UNKNOWN"):
                        aout[k] = None
                    elif k == "source_reliability":
                        if str(v).upper() not in ADMIRALTY_RELIABILITY:
                            errors.append(f"assessment[{idx}].admiralty.source_reliability invalid")
                            continue
                        aout[k] = str(v).upper()
                    else:
                        if isinstance(v, bool) or not isinstance(v, int) or v not in ADMIRALTY_CREDIBILITY:
                            errors.append(f"assessment[{idx}].admiralty.information_credibility invalid")
                            continue
                        aout[k] = v
                    rk = k + "_rationale"
                    if adm.get(rk) is not None:
                        if not isinstance(adm[rk], str) or len(adm[rk]) > 1200:
                            errors.append(f"assessment[{idx}].admiralty.{rk} must be string <=1200")
                            continue
                        aout[rk] = adm[rk].strip()
                elif k + "_rationale" in adm:
                    errors.append(f"assessment[{idx}].admiralty.{k}_rationale requires {k}")
                    continue
            out["admiralty"] = aout
        if item.get("quality") is not None:
            q = item["quality"]
            if not isinstance(q, dict):
                errors.append(f"assessment[{idx}].quality must be object")
                continue
            unk = set(q.keys()) - ASSESSMENT_QUALITY_FIELDS
            if unk:
                errors.append(f"assessment[{idx}].quality unknown field(s): {','.join(sorted(unk))}")
                continue
            qout = {}
            for field, allowed in (("source_accessibility", ACCESS_LEVELS), ("claim_support", CLAIM_SUPPORT_VALUES),
                                   ("evidence_directness", DIRECTNESS_VALUES), ("specificity", SPECIFICITY_VALUES),
                                   ("completeness", COMPLETENESS_VALUES)):
                if field in q:
                    v = q[field]
                    if v is None or str(v).lower() == "unassessed":
                        qout[field] = "unassessed"
                    elif str(v).lower() not in allowed:
                        errors.append(f"assessment[{idx}].quality.{field} invalid")
                        continue
                    else:
                        qout[field] = str(v).lower()
                    rk = field + "_rationale"
                    if q.get(rk) is not None:
                        if not isinstance(q[rk], str) or len(q[rk]) > 1200:
                            errors.append(f"assessment[{idx}].quality.{rk} must be string <=1200")
                            continue
                        qout[rk] = q[rk].strip()
                    if qout.get(field) != "unassessed" and not qout.get(rk or ""):
                        errors.append(f"assessment[{idx}].quality.{field} requires {rk}")
                        continue
                elif field + "_rationale" in q:
                    errors.append(f"assessment[{idx}].quality.{field}_rationale requires {field}")
                    continue
            if q.get("limitations") is not None:
                if not isinstance(q["limitations"], list) or not all(isinstance(x, str) for x in q["limitations"]):
                    errors.append(f"assessment[{idx}].quality.limitations must be list[str]")
                    continue
                qout["limitations"] = [x[:250] for x in q["limitations"][:25]]
            if q.get("rationale") is not None:
                if not isinstance(q["rationale"], str) or len(q["rationale"]) > 1200:
                    errors.append(f"assessment[{idx}].quality.rationale must be string <=1200")
                    continue
                qout["rationale"] = q["rationale"].strip()
            out["quality"] = qout
        if item.get("deception_screen") is not None:
            ds = item["deception_screen"]
            if not isinstance(ds, dict):
                errors.append(f"assessment[{idx}].deception_screen must be object")
                continue
            unk = set(ds.keys()) - {"mom", "pop", "moses", "eve", "flags_raised"}
            if unk:
                errors.append(f"assessment[{idx}].deception_screen unknown field(s): {','.join(sorted(unk))}")
                continue
            dout = {}
            for k in ("mom", "pop", "moses", "eve"):
                if k in ds:
                    if not isinstance(ds[k], str) or len(ds[k]) > 1000:
                        errors.append(f"assessment[{idx}].deception_screen.{k} must be string <=1000")
                        continue
                    dout[k] = ds[k].strip()
            if "flags_raised" in ds:
                if not isinstance(ds["flags_raised"], list):
                    errors.append(f"assessment[{idx}].deception_screen.flags_raised must be list")
                    continue
                fout = []
                for f in ds["flags_raised"][:20]:
                    if not isinstance(f, dict) or set(f.keys()) - {"flag", "reason"}:
                        errors.append(f"assessment[{idx}].deception_screen.flags_raised entries allow flag,reason only")
                        continue
                    if not isinstance(f.get("flag"), str) or not isinstance(f.get("reason"), str):
                        errors.append(f"assessment[{idx}].deception_screen flags entries require string flag/reason")
                        continue
                    fout.append({"claim_id": cid, "flag": f["flag"][:80], "reason": f["reason"][:500]})
                dout["flags_raised"] = fout
            out["deception_screen"] = dout
        if item.get("transmission_fidelity") is not None:
            tf = item["transmission_fidelity"]
            if not isinstance(tf, dict) or len(tf) > 60:
                errors.append(f"assessment[{idx}].transmission_fidelity must be object mapping evidence_link_id to fidelity")
                continue
            tout = {}
            for k, v in tf.items():
                if k not in {e.get("evidence_link_id") for e in ws.data["claims"][cid].get("evidence") or []}:
                    errors.append(f"assessment[{idx}].transmission_fidelity unknown evidence_link_id {k}")
                    continue
                if not isinstance(v, str) or v.lower() not in FIDELITY_VALUES:
                    errors.append(f"assessment[{idx}].transmission_fidelity.{k} invalid fidelity")
                    continue
                tout[k] = v.lower()
            out["transmission_fidelity"] = tout
        clean.append(out)
    if errors:
        return None, errors
    return {"schema_version": ASSESSMENT_SCHEMA, "assessments": clean}, []


def apply_assessments(ws, raw, *, reference_time: str | None = None) -> dict:
    _ensure_containers(ws)
    clean, errs = validate_assessment_input(raw, ws)
    if errs or clean is None:
        return {"applied": 0, "errors": errs, "schema_valid": False}
    applied = 0
    for item in clean["assessments"]:
        claim = ws.data["claims"][item["claim_id"]]
        old = {k: copy.deepcopy(claim.get(k)) for k in ("admiralty", "quality", "deception_screen", "assessment")}
        assessment = {k: copy.deepcopy(v) for k, v in item.items() if k != "claim_id"}
        assessment["schema_version"] = ASSESSMENT_SCHEMA
        assessment["assessed_at"] = utc_now()
        assessment["assessment_basis"] = "model-judged"
        assessment["model_judgements"] = ["claim_type", "transmission_fidelity", "rationale", "deception_screen",
                                          "quality_dimensions", "admiralty_rationale"]
        # Evidence digest check / history preservation
        prev_assessment = claim.get("assessment")
        if prev_assessment:
            claim.setdefault("assessment_history", []).append(copy.deepcopy(prev_assessment))
            if prev_assessment.get("source_evidence_digest") and \
                    prev_assessment.get("source_evidence_digest") != claim.get("evidence_digest"):
                claim["assessment_stale"] = True
        assessment["source_evidence_digest"] = claim.get("evidence_digest")
        claim["assessment"] = assessment
        if item.get("load_bearing") is not None:
            claim["load_bearing"] = bool(item["load_bearing"])
        if item.get("intelligence_type"):
            claim["intelligence_type"] = item["intelligence_type"]
        if item.get("notes"):
            claim["assessment_notes"] = item["notes"]
        # transmission fidelity overrides on matching evidence entries
        for e in claim.get("evidence") or []:
            lid = e.get("evidence_link_id")
            if lid in (item.get("transmission_fidelity") or {}):
                e["fidelity"] = item["transmission_fidelity"][lid]
        # deception screen validated merge
        ds_in = item.get("deception_screen") or {}
        if ds_in:
            ds = {"basis": "validated_assessment", "mom": ds_in.get("mom") or "",
                  "pop": ds_in.get("pop") or "", "moses": ds_in.get("moses") or "",
                  "eve": ds_in.get("eve") or "", "flags_raised": ds_in.get("flags_raised") or []}
            claim["deception_screen"] = ds
            for f in ds["flags_raised"]:
                _set_flags(claim, [f["flag"]])
        old_load = claim.get("load_bearing")
        old_intel = claim.get("intelligence_type")
        validate_claim_record(ws, claim, reference_time=reference_time or utc_now(), add_gaps=True)
        assessment_error_codes = {"assessment_rationale_missing", "invalid_admiralty_code", "reputation_based_grade",
                                  "detection_count_based_grade", "admiralty_credibility_cap_violation",
                                  "invalid_quality_value", "access_level_cap_violation",
                                  "claim_support_cap_violation"}
        new_codes = sorted({i.get("code") for i in claim.get("validation_issues") or []
                            if i.get("code") in assessment_error_codes})
        if not new_codes:
            applied += 1
        else:
            # Reject invalid/capped proposed assessment; restore previous assessment/state and revalidate.
            claim["assessment"] = prev_assessment
            claim["load_bearing"] = old_load
            claim["intelligence_type"] = old_intel
            validate_claim_record(ws, claim, reference_time=reference_time or utc_now(), add_gaps=True)
            rejection = {"at": utc_now(), "claim_id": claim["claim_id"], "errors": new_codes,
                         "proposed_assessment": assessment,
                         "reason": "Proposed contextual assessment rejected or capped by deterministic evidence validation; grades preserved/reverted."}
            claim.setdefault("assessment_rejections", []).append(rejection)
            # keep explicit rejection gaps (not cleared by validate_claims)
            for code in new_codes:
                ws.add_gap({"type": "evidence_assessment_rejected", "reason_category": "evidence_validation",
                            "claim_id": claim["claim_id"], "code": code, "severity": "error", "provider": None,
                            "reason": f"{claim['claim_id']}: assessment rejected ({code})",
                            "impact": "proposed contextual grade not applied; previous/baseline grade preserved"},
                           source="phase5a_evidence")
    ws.data["stats"]["claims_assessed"] = sum(1 for c in ws.data["claims"].values() if c.get("assessment"))
    ws.rebuild_indexes()
    return {"applied": applied, "errors": [], "schema_valid": True}


# ---------------------------------------------------------------------------
# Deterministic extraction from existing workspace evidence (no new API calls)
# ---------------------------------------------------------------------------

def _pick_excerpt(obs: dict) -> str | None:
    pf = obs.get("provider_fields") if isinstance(obs.get("provider_fields"), dict) else {}
    val = obs.get("value")
    candidates = []
    for key in ("excerpt", "content_excerpt", "summary", "description", "title", "headline"):
        if isinstance(pf.get(key), str) and pf[key].strip():
            candidates.append(pf[key].strip())
    if isinstance(val, dict):
        for key in ("excerpt", "content_excerpt", "summary", "description", "title", "headline", "claim",
                    "text", "body", "note"):
            if isinstance(val.get(key), str) and val[key].strip():
                candidates.append(val[key].strip())
    elif isinstance(val, (str, int, float)) and not isinstance(val, bool):
        sval = str(val).strip()
        if sval:
            candidates.append(sval)
    if not candidates:
        texts = _texts_from_obj(val)
        candidates = [t.strip() for t in texts if len(t.strip()) >= 8]
    for c in candidates:
        if len(c) >= 8:
            return c[:400]
    return None


def _extract_claim_input_from_observation(ws, obs: dict, *, tlp: str | None = None) -> dict:
    oid = obs.get("observation_id")
    ent = obs.get("entity") if isinstance(obs.get("entity"), dict) else {}
    canon = ent.get("canonical") or ent.get("value")
    val = obs.get("value")
    pf = obs.get("provider_fields") if isinstance(obs.get("provider_fields"), dict) else {}
    summary = _pick_excerpt(obs) or ""
    if not summary:
        return None
    attr = obs.get("attribute") or "observation"
    provider = obs.get("provider") or "unknown"
    otype = str(obs.get("observation_type") or "").lower()
    verdict = str(obs.get("verdict") or "").lower()
    claim_type = "observation"
    if "criminal_claim" in otype or verdict in ("criminal_claim", "criminal_claim_unverified") or "ransomware_victim" in otype:
        claim_type = "actor_claim"
    elif any(k in otype for k in ("article", "cti_report", "feed", "rss", "news", "research_report",
                                  "vendor_advisory", "cert_advisory", "extracted", "report")):
        claim_type = "source_reported_claim"
    elif otype in ("enrichment", "resolution", "passive_dns", "dns_resolution", "host_context", "ssl_cert",
                   "http_headers", "whois", "certificate", "lookup", "claim", ""):
        claim_type = "observation"
    else:
        claim_type = "source_reported_claim"
    basis = "source_reported_claim" if claim_type != "observation" else "direct_observation"
    claim_text = f"{provider} reports {attr} for {canon or 'indicator'}: {_short(summary or _short(str(val), 200), 260)}"
    claim_text = _short(" ".join(claim_text.split()), 1000)
    evidence_ids = obs.get("evidence_ids") or []
    eid = evidence_ids[0] if evidence_ids else None
    src_url = None
    for k in ("url", "source_url", "html_url", "link"):
        if isinstance(pf.get(k), str) and pf[k].startswith(("http://", "https://")):
            src_url = pf[k]
            break
        if isinstance(val, dict) and isinstance(val.get(k), str) and val[k].startswith(("http://", "https://")):
            src_url = val[k]
            break
    source = {"org": str(provider), "type": "unknown", "url": src_url,
              "title": pf.get("title") if isinstance(pf.get("title"), str) else None,
              "published_at": None, "access": "unassessed", "stated_confidence": "not stated",
              "interest": "unknown"}
    for k in ("published_at", "publication_date"):
        if isinstance(pf.get(k), str) and parse_time(pf[k]):
            source["published_at"] = pf[k]
            break
    if not source["published_at"] and isinstance(val, dict):
        for k in ("published_at", "publication_date"):
            if isinstance(val.get(k), str) and parse_time(val[k]):
                source["published_at"] = val[k]
                break
    if not source["published_at"]:
        source.pop("published_at", None)
    if claim_type == "actor_claim":
        source["type"] = "actor"
        source["access"] = "actor_statement"
        source["interest"] = "actor"
    obs_tlp = None
    for k in ("tlp", "TLP"):
        if isinstance(pf.get(k), str):
            obs_tlp = pf[k]
            break
    tlp_val = tlp or obs_tlp or ((ws.data.get("handling") or {}).get("tlp") if (ws.data.get("handling") or {}).get("tlp") != "TLP:UNKNOWN" else None)
    dates = {}
    if source.get("published_at"):
        dates["published_at"] = source["published_at"]
    for k in ("observed_at", "event_date", "event_end", "retrieved_at"):
        if isinstance(pf.get(k), str) and parse_time(pf[k]):
            dates[k] = pf[k]
    if obs.get("first_seen") and parse_time(obs["first_seen"]):
        dates.setdefault("observed_at", obs["first_seen"])
    if obs.get("retrieved_at") and parse_time(obs["retrieved_at"]):
        dates["retrieved_at"] = obs["retrieved_at"]
    e = {
        "stance": "supporting", "observation_id": oid,
        "excerpt": summary, "provider": provider, "source": source,
        "directness": "unknown",
    }
    if eid:
        e["evidence_id"] = eid
    if dates:
        e["dates"] = dates
    if tlp_val:
        e["tlp"] = tlp_val
    raw = {
        "claim": claim_text, "claim_type": claim_type, "evidence_basis": basis,
        "entities": [canon] if canon else [], "source": source, "evidence": [e],
        "load_bearing": False, "intelligence_type": "actor" if claim_type == "actor_claim" else "indicator",
    }
    if dates:
        raw["dates"] = dates
    if tlp_val:
        raw["tlp"] = tlp_val
    if claim_type == "actor_claim":
        raw["intelligence_type"] = "ransomware"
    return raw


def extract_claims_from_workspace(ws, *, limit: int = 25, entity: str | None = None, provider: str | None = None,
                                  include_relationships: bool = True, tlp: str | None = None) -> dict:
    _ensure_containers(ws)
    if not isinstance(limit, int) or limit < 1 or limit > 500:
        raise ClaimInputError("limit must be an integer 1..500")
    ent_ref = None
    if entity:
        ent = ws.data.get("entities", {}).get(entity) or ws.find_entity(entity)
        if not ent:
            raise ClaimInputError(f"unknown entity filter: {entity}")
        ent_ref = ent["entity_id"]
    obs_sorted = sorted(ws.data.get("observations", {}).values(), key=lambda o: o.get("observation_id", ""))
    selected = []
    for o in obs_sorted:
        if provider and o.get("provider") != provider:
            continue
        if ent_ref:
            eid = o.get("entity_id")
            ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
            if eid != ent_ref and ent.get("canonical") != ws.data["entities"][ent_ref].get("canonical"):
                continue
        selected.append(o)
    selected = selected[:limit]
    created = merged = 0
    claim_ids = []
    selected_observations = 0
    for o in selected:
        raw = _extract_claim_input_from_observation(ws, o, tlp=tlp)
        if not raw:
            continue
        ex = (raw.get("evidence") or [{}])[0].get("excerpt")
        if not ex or not norm_contains(observation_corpus(ws, o), ex):
            continue
        selected_observations += 1
        cid = claim_id_for(raw["claim"], raw["claim_type"], raw.get("entities") or [])
        existed = cid in ws.data["claims"]
        c = add_claim(ws, raw, as_of=utc_now())
        claim_ids.append(c["claim_id"])
        if existed:
            merged += 1
        else:
            created += 1
    if include_relationships and len(claim_ids) < limit:
        rels = sorted(ws.data.get("relationships", {}).values(), key=lambda r: r.get("relationship_id", ""))
        for rel in rels:
            if len(claim_ids) >= limit:
                break
            if provider and rel.get("source_entity_id") and provider not in (rel.get("providers") or []):
                if provider not in (rel.get("provider_records") or [{}])[0].get("provider", ""):
                    # relationship provider model may store provider_records; filter string safely
                    provs = set(rel.get("providers") or []) | {pr.get("provider") for pr in (rel.get("provider_records") or []) if isinstance(pr, dict)}
                    if provider not in provs:
                        continue
            src = rel.get("source") or {}
            tgt = rel.get("target") or {}
            if ent_ref:
                if ent_ref not in (rel.get("source_entity_id"), rel.get("target_entity_id")):
                    continue
            derived = rel.get("origin") in ("derived", "tentative") or bool(rel.get("tentative"))
            ctype = "derived_relationship" if derived else "source_reported_claim"
            basis = "derived_relationship" if derived else "source_reported_claim"
            provs = sorted({str(x) for x in (rel.get("providers") or []) if x})
            prov = provs[0] if provs else "workspace"
            claim_text = _short(f"{prov} reports relationship {src.get('canonical')} {rel.get('relation')} {tgt.get('canonical')}", 1000)
            excerpt = f"{src.get('canonical')} {rel.get('relation')} {tgt.get('canonical')}"
            ent_ids = [x for x in (rel.get("source_entity_id"), rel.get("target_entity_id")) if x]
            ev = {"stance": "supporting", "relationship_id": rel.get("relationship_id"), "excerpt": excerpt,
                  "provider": prov, "directness": "derived" if derived else "indirect"}
            if rel.get("evidence_ids"):
                ev["evidence_id"] = rel["evidence_ids"][0]
            raw = {"claim": claim_text, "claim_type": ctype, "evidence_basis": basis,
                   "entities": ent_ids, "evidence": [ev], "load_bearing": False,
                   "intelligence_type": "unknown"}
            if tlp:
                raw["tlp"] = tlp
            cid = claim_id_for(claim_text, ctype, ent_ids)
            existed = cid in ws.data["claims"]
            c = add_claim(ws, raw, as_of=utc_now())
            claim_ids.append(c["claim_id"])
            created += 0 if existed else 1
            merged += 1 if existed else 0
    run = validate_claims(ws, reference_time=utc_now(), add_gaps=True, record_run=True)
    ws.data["stats"]["claims_total"] = len(ws.data["claims"])
    return {"selected_observations": selected_observations, "created": created, "merged": merged,
            "claim_ids": claim_ids, "validation": run}


def claim_bundle(ws, claim_id: str) -> dict:
    _ensure_containers(ws)
    claim = ws.data.get("claims", {}).get(claim_id)
    if not claim:
        raise KeyError(f"unknown claim_id: {claim_id}")
    linked_evidence = []
    seen_ev = set()
    for e in claim.get("evidence") or []:
        evid = e.get("evidence_id")
        if evid and evid not in seen_ev and evid in ws.data.get("evidence", {}):
            seen_ev.add(evid)
            linked_evidence.append({"evidence_id": evid, "evidence": ws.data["evidence"][evid],
                                    "bundle": ws.get_evidence_bundle(evid)})
    return {"claim": claim, "linked_evidence": linked_evidence}


def claims_summary(ws) -> dict:
    _ensure_containers(ws)
    claims = list(ws.data.get("claims", {}).values())
    status = {}
    validation = {}
    admiralty_rel = {}
    admiralty_cred = {}
    for c in claims:
        status[c.get("status")] = status.get(c.get("status"), 0) + 1
        validation[c.get("validation_status")] = validation.get(c.get("validation_status"), 0) + 1
        adm = c.get("admiralty") or {}
        r = adm.get("source_reliability") or "unassessed"
        cr = adm.get("information_credibility") or "unassessed"
        admiralty_rel[str(r)] = admiralty_rel.get(str(r), 0) + 1
        admiralty_cred[str(cr)] = admiralty_cred.get(str(cr), 0) + 1
    last_run = (ws.data.get("validation_runs") or [None])[-1]
    return {
        "workspace_id": ws.data.get("workspace_id"), "schema_version": "hermes-ti.claims-summary/1.0",
        "claims": len(claims), "claims_by_status": dict(sorted(status.items())),
        "claims_by_validation_status": dict(sorted(validation.items())),
        "admiralty_source_reliability": dict(sorted(admiralty_rel.items())),
        "admiralty_information_credibility": dict(sorted(admiralty_cred.items())),
        "lineage_records": len(ws.data.get("lineage") or {}),
        "validation_runs": len(ws.data.get("validation_runs") or []),
        "last_validation": ({k: last_run.get(k) for k in ("run_id", "run_at", "claims_checked", "errors", "warnings",
                                                           "status", "workspace_errors")} if last_run else None),
        "handling": ws.data.get("handling"),
        "claims_with_unassessed_reliability": sum(1 for c in claims if not (c.get("admiralty") or {}).get("source_reliability")),
        "claims_with_unassessed_credibility": sum(1 for c in claims if (c.get("admiralty") or {}).get("information_credibility") is None),
        "assessment_rejections": sum(len(c.get("assessment_rejections") or []) for c in claims),
    }


def validate_workspace_claims(ws) -> list[str]:
    _ensure_containers(ws)
    errs = []
    for cid, c in (ws.data.get("claims") or {}).items():
        if not isinstance(c, dict):
            errs.append(f"claim_not_object:{cid}")
        elif c.get("claim_id") != cid:
            errs.append(f"claim_id_mismatch:{cid}")
        for e in c.get("evidence") or []:
            for key, pool in (("observation_id", "observations"), ("evidence_id", "evidence"),
                              ("relationship_id", "relationships")):
                ref = e.get(key)
                if ref and ref not in ws.data.get(pool, {}):
                    errs.append(f"dangling_{key}:{cid}:{ref}")
    return errs
