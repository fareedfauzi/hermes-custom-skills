"""Phase 7 — evidence-driven advanced threat attribution for Hermes TI.

Extends the existing workspace, Phase 5A claims/evidence, Phase 5B reasoning,
Phase 4 recursion and Phase 6 MARE/DFIR integration with deterministic feature
extraction, comparison, candidate/cluster discovery, Diamond Model event
records, strict attribution assessment validation, scope thresholds,
safeguards and case-scoped revisions.

Hermes LLM supplies contextual attribution reasoning through strict structured
outputs; deterministic software handles extraction, linkage, comparison
validation, scope gating, deduplication, state, revisions and Markdown/JSON.
No persistent actor database, graph database, new service or new dependency.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from .config import Redactor
from .evidence import (TLP_RANK, _clean_url, contains_embedded_instructions, normalize_tlp, parse_time,
                       validate_claims)
from .extraction import extract_iocs
from .integration import (_execute_research_task, _ioc_public_safe, _route_caps_cached, _safe_under,
                          _tlp_of)
from .planner import CAPABILITY_DESCRIPTIONS
from .reasoning import (CONFIDENCE_LEVELS, GAP_TYPES, LIKELIHOOD_LEVELS, PRIORITIES, REASONING_SCHEMA,
                        ReasoningInputError, apply_reasoning, evaluate_reasoning,
                        normalize_reasoning_input)
from .schemas import utc_now

ATTRIBUTION_FEATURE_SCHEMA = "hermes-ti.attribution-feature/1.0"
ATTRIBUTION_COMPARISON_SCHEMA = "hermes-ti.attribution-comparison/1.0"
ATTRIBUTION_EVENT_SCHEMA = "hermes-ti.attribution-diamond-event/1.0"
ATTRIBUTION_CANDIDATE_SCHEMA = "hermes-ti.attribution-candidate/1.0"
ATTRIBUTION_CLUSTER_SCHEMA = "hermes-ti.attribution-cluster/1.0"
ATTRIBUTION_ASSESSMENT_SCHEMA = "hermes-ti.attribution-assessment/1.0"
ATTRIBUTION_RESEARCH_SCHEMA = "hermes-ti.attribution-research/1.0"
ATTRIBUTION_VALIDATION_SCHEMA = "hermes-ti.attribution-validation/1.0"
ATTRIBUTION_RUN_SCHEMA = "hermes-ti.attribution-run/1.0"
ATTRIBUTION_SEED_SCHEMA = "hermes-ti.attribution-seed/1.0"

FEATURE_CATEGORIES = ("malware_code", "infrastructure_network", "ttp_operational",
                      "victim_temporal", "historical_intelligence")
FEATURE_CLASSIFICATIONS = ("observed", "derived", "inferred", "source_reported")
COMPARISON_METHODS = ("exact", "normalized", "semantic", "source_reported", "manual", "unavailable")
SIMILARITY_TYPES = ("exact", "normalized", "semantic", "source_reported", "none", "manual", "unavailable")
SHARED_ORIGIN_ASSESSMENTS = (
    "same_artifact", "custom_development", "common_library", "common_compiler_or_toolchain",
    "leaked_source", "builder", "packer", "public_tool", "commercial_product", "shared_service",
    "shared_hosting_or_cdn", "compromised_or_reassigned_infrastructure", "shared_infrastructure_context",
    "common_crypto_library", "false_flag_or_deception", "unknown",
)
NON_LINEAGE_SHARED_ORIGINS = {
    "common_library", "common_compiler_or_toolchain", "leaked_source", "builder", "packer",
    "public_tool", "commercial_product", "shared_service", "shared_hosting_or_cdn",
    "compromised_or_reassigned_infrastructure", "false_flag_or_deception",
}
SCOPE_INFRA_SHARED_FLAGS = {
    "shared_hosting_or_cdn", "shared_hosting_or_asn", "shared_asn", "shared_registrar",
    "common_cdn_or_hosting", "reserved_or_documentation_range", "scanner_or_security_service",
    "sinkhole", "compromised_infrastructure", "infrastructure_reassignment", "vpn_or_proxy",
}
ATTRIBUTION_SCOPES = (
    "malware_family_tool",
    "technical_lineage",
    "infrastructure_cluster",
    "activity_cluster",
    "campaign_association",
    "threat_actor_association",
    "organizational_responsibility_state_sponsorship",
)
SCOPE_STATUSES = ("assessed", "provisional", "source_reported_only", "rejected",
                  "insufficient_evidence", "unknown", "not_assessed")
ATTRIBUTION_ORIGINS = ("hermes_derived", "source_reported", "none")
ALIAS_EQUIVALENCE = ("exact", "partial", "overlapping", "disputed", "unknown")
DIAMOND_VERTICES = ("adversary", "capability", "infrastructure", "victim")
CANDIDATE_TYPES = (
    "malware_family", "tool", "technical_lineage", "infrastructure_cluster", "activity_cluster",
    "campaign", "known_actor", "provisional_actor", "unknown_actor", "unrelated_activity",
    "common_developer_or_lineage", "shared_tool_or_builder", "shared_or_compromised_infrastructure",
    "affiliate_or_service_provider", "deception_false_flag", "organization_or_state",
)
CANDIDATE_STATUSES = ("candidate", "provisional", "supported", "weakened", "rejected",
                      "unresolved", "insufficient")
SCOPE_CANDIDATE_TYPES = {
    "malware_family_tool": {"malware_family", "tool", "technical_lineage"},
    "technical_lineage": {"technical_lineage", "malware_family"},
    "infrastructure_cluster": {"infrastructure_cluster", "activity_cluster", "provisional_actor",
                               "known_actor", "affiliate_or_service_provider", "campaign"},
    "activity_cluster": {"activity_cluster", "provisional_actor", "campaign", "known_actor",
                         "affiliate_or_service_provider"},
    "campaign_association": {"campaign", "activity_cluster", "known_actor", "provisional_actor",
                             "affiliate_or_service_provider"},
    "threat_actor_association": {"known_actor", "provisional_actor", "activity_cluster"},
    "organizational_responsibility_state_sponsorship": {"known_actor", "provisional_actor",
                                                         "organization_or_state"},
}
HYPOTHESIS_CLASSES = (
    "known_actor_association", "related_distinct_actor", "common_developer_or_lineage",
    "shared_tools_builders_or_services", "shared_or_compromised_infrastructure",
    "affiliate_contractor_or_iab", "deception_or_false_flag", "unknown_actor",
    "unrelated_or_coincidental",
)
HYPOTHESIS_CLASS_PATTERNS = {
    "known_actor_association": r"(?i)\bknown (?:named |threat )?actor\b|\bnamed actor\b|\bknown actor association\b",
    "related_distinct_actor": r"(?i)\brelated (?:but )?distinct actor\b|\bdifferent actor\b|\bseparate actor\b|\brelated actor\b",
    "common_developer_or_lineage": r"(?i)\bcommon (?:malware )?(?:developer|codebase|lineage|source)\b|\bshared (?:malware )?developer\b|\btechnical lineage\b|\bshared source\b|\bleaked source\b",
    "shared_tools_builders_or_services": r"(?i)\bshared (?:tools?|builders?|services?|mau?as|service provider|tooling)\b|\bcommon (?:tools?|builders?|service|tooling)\b|\bservice provider\b|\bbuilder\b|\bmau?as\b|\binitial access broker\b",
    "shared_or_compromised_infrastructure": r"(?i)\bshared (?:or compromised )?infrastructure\b|\bcompromised infrastructure\b|\bshared hosting\b|\breassigned infrastructure\b|\bshared c2\b|\bshared command",
    "affiliate_contractor_or_iab": r"(?i)\baffiliate\b|\bcontractor\b|\binitial access broker\b|\biab\b|\bsubcontract",
    "deception_or_false_flag": r"(?i)\bfalse flag\b|\bdeception\b|\bdeliberate misattribution\b|\bplanted\b|\bmisleading metadata\b",
    "unknown_actor": r"(?i)\bunknown actor\b|\bpreviously unknown\b|\bunknown activity\b|\bunknown (?:group|cluster|threat actor)\b|\bunattributed\b",
    "unrelated_or_coincidental": r"(?i)\bunrelated\b|\bcoincidental\b|\bcoincidence\b|\bunconnected\b|\bindependent activity\b",
}
SCOPE_RULES = {
    "malware_family_tool": {
        "label": "Malware family or tool identification",
        "requirements": ["validated technical classification or appropriately qualified source-reported classification",
                         "feature/claim evidence linked with provenance"],
        "rejections": ["YARA signature alone is not confirmed technical lineage",
                       "family/tool identification does not establish a threat actor"],
    },
    "technical_lineage": {
        "label": "Technical lineage or implementation relationship",
        "requirements": ["meaningful implementation or artifact relationship with supported comparison evidence",
                         "shared dependency / common tooling alternatives evaluated"],
        "rejections": ["shared libraries, compilers, builders, packers, public tools, commercial products or leaked source alone",
                       "YARA match alone", "semantic/function similarity without supporting comparison result", "hash equality alone without context"],
    },
    "infrastructure_cluster": {
        "label": "Infrastructure relationship or cluster",
        "requirements": ["temporally valid infrastructure relationships", "common-control alternatives considered",
                         "distinctive infrastructure evidence beyond shared provider/ASN/registrar"],
        "rejections": ["shared hosting, CDN, ASN, registrar, VPN/proxy, sinkhole, scanner or reassigned/compromised infrastructure as sole basis",
                       "non-overlapping validity periods", "present-day infrastructure state without historical context"],
    },
    "activity_cluster": {
        "label": "Operational activity cluster",
        "requirements": ["coherent operational relationships beyond generic shared indicators",
                         "procedure-level behavior/evidence linked with temporal coherence",
                         "unrelated/coincidental activity alternative considered"],
        "rejections": ["generic TTP/ATT&CK overlap or IOC overlap alone", "vendor label or alias alone",
                       "transitive merge based on shared infrastructure, malware or labels"],
    },
    "campaign_association": {
        "label": "Campaign association",
        "requirements": ["supporting technical, operational and historical context from linked evidence",
                         "independent evidence for Hermes-derived conclusions",
                         "temporal/chronology consistency and alternative explanations"],
        "rejections": ["single-domain overlap (malware family, TTP or infrastructure only)",
                       "vendor campaign label alone", "syndicated/copied reports counted as independent corroboration"],
    },
    "threat_actor_association": {
        "label": "Threat actor association",
        "requirements": ["distinctive, sufficiently corroborated cross-domain evidence (technical/operational/infrastructure)",
                         "independently corroborated sources and lineage evaluation",
                         "all material competing hypotheses evaluated including unknown/unrelated",
                         "competing explanations and deception assessment"],
        "rejections": ["malware family equals actor", "code similarity equals common operator",
                       "shared C2/infrastructure/ASN/hosting/registrar equals common control or campaign",
                       "common TTPs equal common actor", "YARA match equals confirmed lineage",
                       "shared cryptographic key/algorithm equals developer", "public/leaked tooling equals exclusive capability",
                       "geography, language, victimology, timestamps or vendor alias used as sole attribution basis",
                       "multiple syndicated reports counted as independent corroboration"],
    },
    "organizational_responsibility_state_sponsorship": {
        "label": "Organizational responsibility or state sponsorship",
        "requirements": ["separate authoritative/official attribution evidence (government/legal/regulatory formal attribution)",
                         "independent corroboration and satisfied lower-scope actor association",
                         "explicit assessment of state/organizational control, not inferred from actor label alone"],
        "rejections": ["automatic progression from named actor association", "geography/language/victimology/state interest alone",
                       "unsupported or single-source speculation without separate official evidence"],
    },
}
SCOPE_CONCLUSION_FIELDS = {
    "scope", "conclusion_status", "candidate_id", "actor_label", "attribution_origin", "likelihood",
    "confidence", "rationale", "evidence_refs", "claim_ids", "requirements_met",
    "requirements_missing", "rejection_conditions_checked", "limitations", "recommended_actions",
}
CANDIDATE_ASSESSMENT_FIELDS = {
    "candidate_id", "status", "rationale", "supporting_feature_ids", "contradicting_feature_ids",
    "neutral_feature_ids", "comparison_ids", "aliases", "limitations",
}
ALIAS_FIELDS = {"name", "source", "equivalence", "rationale", "source_refs"}
ASSESSMENT_INPUT_FIELDS = {
    "schema_version", "attribution_assessment_id", "analytical_question", "investigation_scope",
    "entry_point", "intelligence_level", "threat_context", "revision_reason", "reasoning",
    "competing_hypotheses", "scope_conclusions", "candidate_assessments", "events", "diamond_events",
    "source_reported_attribution", "hermes_derived_attribution", "alternative_explanations",
    "deception_assessment", "intelligence_gaps", "collection_limitations", "recommendations",
    "evidence_references", "limitations", "executive_summary", "notes", "observed_facts",
}
RESEARCH_AUTHORIZATION_STATES = ("pending_authorization", "blocked_tlp_red_no_external",
                                 "blocked_sensitive_disclosure_authorization_required",
                                 "blocked_policy_non_public_indicator", "authorized_ready",
                                 "executed_via_existing_ti_engine", "authorized_execution_failed")
_SENSITIVE_KEY_HINTS = ("password", "passwd", "secret", "token", "cookie", "authorization", "api_key",
                        "apikey", "private_key", "credential", "session", "ntlm", "credit_card", "ssh_key")
_GENERIC_STRINGS = {
    "this program cannot be run in dos mode", "microsoft windows", "rich", "upx!", "kernel32.dll",
    "user32.dll", "advapi32.dll", "ntdll.dll", "msvcrt.dll", "powershell", "cmd.exe", "program",
}
_STOP_LABELS = {
    "windows", "linux", "microsoft", "powershell", "cmd", "script", "loader", "dropper", "malware",
    "family", "variant", "backdoor", "trojan", "ransomware", "implant", "threat", "actor", "group",
    "campaign", "operation", "unknown", "activity", "cluster", "payload", "document", "file",
}
_REDACTOR = Redactor({})
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
_PERSISTENCE_RE = re.compile(r"(?i)\b(?:schtasks|sc\s+create|new-service|reg\s+add|run\s+key|startup|scheduled task|service install|wmi\s+event|lsass|sshd|authorized_keys)\b")
_CMD_RE = re.compile(r"(?i)(?:powershell(?:\.exe)?\s+[^;\n]{0,180}|\bcmd(?:\.exe)?\s+/[ckc]\s+[^;\n]{0,180}|\bwmic\s+[^;\n]{0,180}|\bcertutil\s+[^;\n]{0,180}|\bmshta\s+[^;\n]{0,180}|\brundll32\s+[^;\n]{0,180})")
_TTP_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_ASN_RE = re.compile(r"\bAS\d{3,10}\b", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{20,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_XMR_RE = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
_PDB_RE = re.compile(r"(?i)(?:[A-Za-z]:\\|\\\\)?[A-Za-z0-9_.\\/-]{1,220}\.pdb\b")
_COMPILER_RE = re.compile(r"(?i)\b(?:Microsoft Visual C\+\+[^\x00\n]{0,40}|GCC[:\s][\d.]+|Go build ID[^\x00\n]{0,60}|rustc[^\x00\n]{0,40}|clang[^\x00\n]{0,30}|MinGW[^\x00\n]{0,30}|PyInstaller[^\x00\n]{0,30}|UPX!?|VMProtect|Themida|\.NET Framework[^\x00\n]{0,30}|IL2CPP|Delphi|Borland)\b")
_WALLET_RE = re.compile(r"(?i)\b(?:bitcoin|btc|monero|xmr|wallet)\b")
_RANSOM_NOTE_RE = re.compile(r"(?i)\b(?:your files (?:are|have been) encrypted|decrypt(?:ion)? key|pay the ransom|ransom note|contact us to recover)\b")
_LANG_ARTIFACT_RE = re.compile(r"(?i)\b(?:language|spelling|translation|localized|locale|keyboard layout|ime|cyrillic|chinese characters|russian words)\b")
_OFFICIAL_ATTRIBUTION_RE = re.compile(r"(?i)\b(?:indictment|indicted|sanction(?:s|ed)?|formal attribution|official attribution|government attribution|state-sponsored|state sponsored|intelligence agency (?:attributed|assessed|stated)|justice department|treasury|foreign ministry|regulator)\b")
_NEG_WINDOW = ("not", "no ", "cannot", "can't", "does not", "doesn't", "do not", "don't", "never",
               "avoid", "prevent", "alone", "insufficient", "does not establish", "not evidence",
               "without", "rather than", "must not", "should not", "unresolved", "unconfirmed",
               "unknown", "may ", "might ", "could ", "possible", "possibly", "hypothes")
_FORBIDDEN_ASSERTIONS = (
    ("unsupported_actor_from_malware_family",
     r"(?i)(?:malware\s+(?:\w+\s+)?(?:family|variant)|same\s+malware|shared\s+malware).{0,55}?\b(?:is|equals?|identifies?|confirms?|proves?|shows?|means?|represents?)\b.{0,35}?\b(?:threat\s+actor|actor|actor\s+identity|group)\b"),
    ("unsupported_actor_from_code_similarity",
     r"(?i)(?:code|function(?:-level)?|implementation)\s+similarity.{0,55}?\b(?:equals?|proves?|confirms?|demonstrates?|means?|shows?)\b.{0,40}?\b(?:common\s+(?:operator|actor|developer)|same\s+(?:actor|operator|group)|attribution)\b"),
    ("unsupported_actor_from_shared_infrastructure",
     r"(?i)(?:shared|same|overlap(?:ping)?)\s+(?:c2|command[- ]and[- ]control|infrastructure|certificate|asn|hosting|registrar|ip|domain).{0,45}?\b(?:equals?|proves?|confirms?|means?|shows?|demonstrates?)\b.{0,35}?\b(?:common\s+control|same\s+actor|same\s+campaign|common\s+actor|actor\s+identity)\b"),
    ("unsupported_actor_from_ttps",
     r"(?i)(?:common|same|overlap(?:ping)?)\s+(?:ttps?|techniques?|tactics?|behavior).{0,35}?\b(?:equals?|proves?|confirms?|means?|shows?|demonstrates?)\b.{0,30}?\b(?:same\s+actor|actor|common\s+actor|attribution)\b"),
    ("yara_match_equals_lineage",
     r"(?i)\byara\s+(?:match|hit|signature|rule).{0,45}?\b(?:equals?|proves?|confirms?|demonstrates?|establishes?)\b.{0,35}?\b(?:technical\s+lineage|lineage|common\s+developer|same\s+family)\b"),
    ("shared_key_equals_developer",
     r"(?i)\b(?:shared|same)\s+(?:cryptographic\s+)?(?:key|constant|algorithm).{0,45}?\b(?:equals?|proves?|confirms?|shows?|means?)\b.{0,40}?\b(?:common\s+developer|same\s+developer|same\s+actor|common\s+operator)\b"),
    ("public_tool_exclusive_actor_capability",
     r"(?i)\b(?:public|leaked|open[- ]source)\s+tool(?:ing)?\b.{0,50}?\b(?:exclusive\s+(?:actor|group)\s+(?:capability|tool)|only\s+used\s+by|unique\s+to|proves?\s+(?:the\s+)?actor|confirms?\s+(?:the\s+)?actor)\b"),
    ("unsupported_nationality_from_geography_or_language",
     r"(?i)\b(?:language|linguistic|hosting\s+(?:geography|location)|geograph(?:y|ic)|ip\s+location|server\s+location|country\s+of\s+hosting|timezone|compilation\s+timestamp)\b.{0,55}?\b(?:equals?|proves?|confirms?|indicates?|shows?|means?|suggests?|demonstrates?)\b.{0,35}?\b(?:nationality|state\s+sponsor(?:ship)?|government|country\s+of\s+origin|operator\s+location|actor\s+location)\b"),
    ("unsupported_motivation_from_victimology",
     r"(?i)\b(?:victim(?:ology)?|target(?:ing|s)?|targeted\s+sector)\b.{0,45}?\b(?:equals?|proves?|confirms?|shows?|means?|indicates?|demonstrates?)\b.{0,30}?\b(?:motivation|objective|state\s+sponsor(?:ship)?|political\s+intent)\b"),
    ("unsupported_alias_equivalence",
     r"(?i)\b(?:vendor\s+alias|alias(?:es)?|vendor\s+label)\b.{0,45}?\b(?:equals?|proves?|confirms?|is\s+exactly|means?)\b.{0,30}?\b(?:same\s+actor|exact\s+actor|equivalent\s+actor|same\s+group)\b"),
    ("unsupported_criminal_claim_as_verified_incident",
     r"(?i)\b(?:criminal|actor|vendor)\s+claim\b.{0,35}?\b(?:equals?|proves?|confirms?)\b.{0,25}?\b(?:verified\s+incident|confirmed\s+incident|incident)\b"),
    ("unsupported_state_sponsorship_from_actor",
     r"(?i)\b(?:state[- ]sponsored|state\s+sponsorship|government[- ]sponsored|organizational\s+responsibility)\b.{0,45}?\b(?:automatic(?:ally)?|follows?|equals?|is\s+(?:confirmed|established|proven)|proves?)\b.{0,40}?\b(?:actor\s+association|named\s+actor|actor\s+attribution|geography|victimology|language|actor\s+label)\b"),
    ("unsupported_timezone_from_timestamp",
     r"(?i)\b(?:compilation\s+timestamp|compile\s+timestamp|timestamp)\b.{0,45}?\b(?:equals?|proves?|confirms?|shows?|indicates?)\b.{0,30}?\b(?:operator\s+timezone|timezone|operator\s+location|nationality)\b"),
    ("numeric_confidence_percentage",
     r"(?i)\b(?:\d{1,3}(?:\.\d+)?\s?%|percent\s+confidence|probability\s+of\s+\d)\b"),
)


class AttributionInputError(ValueError):
    """Structural attribution input error (CLI exit 2); semantic rejections are returned."""


def _s(obj) -> str:
    return "" if obj is None else str(obj)


def _short(v, n=900):
    s = _s(v)
    return s if len(s) <= n else s[: n - 1] + "…"


_ATTR_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret(?:[_-]?key)?|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|session[_-]?token|token|credential)\b\s*[:=]\s*([\"']?)[^\s\"',;]+\2"),
     lambda m: f"{m.group(1)}=***REDACTED***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), lambda m: "***REDACTED_AWS_KEY***"),
]


def _redact(v):
    s = _s(v)
    if not s:
        return s
    for pat, repl in _ATTR_SECRET_PATTERNS:
        s = pat.sub(repl, s)
    return str(_REDACTOR.redact(s))


def _hash(obj, n=14):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


def _norm(v):
    return re.sub(r"\s+", " ", _s(v).strip().casefold())


def _uniq(items):
    out, seen = [], set()
    for x in items:
        k = json.dumps(x, sort_keys=True, default=str) if isinstance(x, (dict, list)) else _s(x)
        if k not in seen:
            seen.add(k); out.append(x)
    return out


def _ensure_containers(ws):
    d = ws.data
    for k, default in (
        ("attribution_features", {}), ("attribution_comparisons", {}), ("attribution_candidates", {}),
        ("attribution_clusters", {}), ("attribution_events", {}), ("attribution_assessments", {}),
        ("attribution_history", {}), ("attribution_rejections", []), ("attribution_runs", []),
        ("attribution_research", {}), ("attribution_aliases", {}), ("attribution_state", {}),
    ):
        d.setdefault(k, default)


def _run_log(ws, kind, summary):
    _ensure_containers(ws)
    rec = {"schema_version": ATTRIBUTION_RUN_SCHEMA, "run_id": "arun_" + _hash({"kind": kind, "at": utc_now(), "s": summary}, 12),
           "kind": kind, "at": utc_now(), "summary": summary}
    ws.data["attribution_runs"].append(rec)
    ws.data["attribution_runs"] = ws.data["attribution_runs"][-40:]
    return rec


def _normalize_tlp(value, default=None):
    if value is None:
        return default
    t = normalize_tlp(value)
    if t.startswith("INVALID:"):
        raise AttributionInputError(f"invalid TLP value: {str(value)[:32]}")
    return t


def _matching_texts(text, patterns):
    return any(re.search(p, text or "") for p in patterns)


def _assertive_forbidden(text):
    hits = []
    for code, pat in _FORBIDDEN_ASSERTIONS:
        for m in re.finditer(pat, text or ""):
            pre = (text or "")[max(0, m.start() - 70):m.start()].casefold()
            post = (text or "")[m.end():m.end() + 50].casefold()
            ctx = pre + " " + post
            if any(w in ctx for w in _NEG_WINDOW):
                continue
            hits.append(code)
            break
    return sorted(set(hits))


def _has_secret_text(obj):
    d = _REDACTOR.redact(json.dumps(obj, ensure_ascii=False, default=str))
    return d != json.dumps(obj, ensure_ascii=False, default=str)


def _iter_strings(obj, path="root"):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, f"{path}[{i}]")


def _security_screen(raw):
    for path, s in _iter_strings(raw if isinstance(raw, (dict, list)) else str(raw)):
        if _has_secret_text(s):
            raise AttributionInputError(f"{path}: credential/secret-like material is not allowed")
        if contains_embedded_instructions(s):
            raise AttributionInputError(f"{path}: untrusted embedded instruction pattern is not allowed")
    return True


def _feature_id(category, subtype, normalized, classification):
    return "af_" + _hash({"c": category, "s": subtype, "n": normalized, "cl": classification}, 16)


def _feature_refs(ws, refs):
    out = {"claims": [], "observations": [], "cross_skill": [], "evidence": [], "relationships": []}
    for r in refs or []:
        r = _s(r)
        if not r:
            continue
        if r.startswith("claim_") and r in ws.data.get("claims", {}):
            out["claims"].append(r)
        elif r.startswith("obs_") and r in ws.data.get("observations", {}):
            out["observations"].append(r)
        elif r.startswith("xsk_") and r in ws.data.get("cross_skill_evidence", {}):
            out["cross_skill"].append(r)
        elif r.startswith("ev_") and r in ws.data.get("evidence", {}):
            out["evidence"].append(r)
        elif r.startswith(("wsrel_", "rel_")) and r in ws.data.get("relationships", {}):
            out["relationships"].append(r)
        elif r.startswith(("ifnd_", "itl_", "iioc_", "ienr_", "ixcor_")) and any(
                r in (ws.data.get(pool) or {}) for pool in ("integrated_findings", "integration_timeline",
                                                            "integration_iocs", "integration_enrichment",
                                                            "integration_correlations")):
            out.setdefault("integration", []).append(r)
        else:
            # Unknown references are preserved so validation can flag them, not silently dropped.
            out.setdefault("unknown", []).append(r)
    for k in list(out):
        out[k] = sorted(set(out[k]))
    return out


def _add_feature(ws, *, category, subtype, value, context_id, classification="observed",
                 comparison_method="exact", comparison_result=None, comparison_evidence_refs=None,
                 refs=None, artifact_hashes=None, candidate_entities=None, validity=None, timestamps=None,
                 distinctiveness="unknown", diagnostic_value="unknown", alternative_explanations=None,
                 shared_origin_flags=None, limitations=None, statement=None, activity_basis=None,
                 attributes=None, tlp=None, handling=None, flags=None, provenance=None):
    _ensure_containers(ws)
    if category not in FEATURE_CATEGORIES:
        raise AttributionInputError(f"unknown feature category: {category}")
    if classification not in FEATURE_CLASSIFICATIONS:
        raise AttributionInputError(f"unknown feature classification: {classification}")
    if comparison_method not in COMPARISON_METHODS:
        raise AttributionInputError(f"unknown comparison method: {comparison_method}")
    raw_value = _s(value).strip()
    if not raw_value:
        return None
    value_clean = _short(_redact(raw_value), 700)
    normalized = _norm(value_clean)
    flags_set = set(flags or [])
    if contains_embedded_instructions(raw_value) or contains_embedded_instructions(statement or ""):
        flags_set.add("untrusted_instruction_present")
    if _redact(raw_value) != raw_value:
        flags_set.add("secret_redacted")
    fid = _feature_id(category, subtype, normalized, classification)
    now = utc_now()
    r = _feature_refs(ws, refs or [])
    rec = ws.data["attribution_features"].get(fid)
    if rec is None:
        rec = {
            "schema_version": ATTRIBUTION_FEATURE_SCHEMA, "feature_id": fid, "category": category,
            "subtype": subtype, "value": value_clean, "normalized_value": normalized,
            "classification": classification, "context_id": context_id,
            "comparison_method": comparison_method, "comparison_result": comparison_result,
            "comparison_evidence_refs": sorted(set(comparison_evidence_refs or [])),
            "evidence_refs": {"claims": [], "observations": [], "cross_skill": [], "integration": [], "evidence": [], "relationships": []},
            "artifact_hashes": [], "candidate_entities": [], "validity": {},
            "timestamps": {}, "quality": {"claim_ids": [], "independence_status": "unassessed",
                                           "circular_reporting": False, "transmission_fidelity": "unknown"},
            "distinctiveness": distinctiveness if distinctiveness in ("high", "medium", "low", "unknown") else "unknown",
            "diagnostic_value": diagnostic_value if diagnostic_value in ("high", "medium", "low", "unknown") else "unknown",
            "alternative_explanations": [], "shared_origin_flags": [], "limitations": [],
            "statement": _short(_redact(statement or value_clean), 900), "activity_basis": activity_basis,
            "attributes": {}, "tlp": tlp or "TLP:AMBER", "handling": handling or {},
            "flags": [], "provenance": [], "created_at": now, "updated_at": now,
        }
        ws.data["attribution_features"][fid] = rec
    for k in ("claims", "observations", "cross_skill", "integration", "evidence", "relationships"):
        rec["evidence_refs"].setdefault(k, [])
        rec["evidence_refs"][k] = sorted(set(rec["evidence_refs"][k] + (r.get(k) or [])))
    if r.get("unknown"):
        rec["evidence_refs"].setdefault("unknown", [])
        rec["evidence_refs"]["unknown"] = sorted(set(rec["evidence_refs"]["unknown"] + r["unknown"]))
    rec["artifact_hashes"] = sorted(set((rec.get("artifact_hashes") or []) + [h for h in (artifact_hashes or []) if h]))
    rec["candidate_entities"] = _uniq((rec.get("candidate_entities") or []) + (candidate_entities or []))[:40]
    for dkey, src in (("validity", validity), ("timestamps", timestamps), ("attributes", attributes)):
        for k, v in (src or {}).items():
            if v not in (None, ""):
                rec[dkey][k] = _short(v, 300) if isinstance(v, str) else v
    rec["alternative_explanations"] = sorted(set((rec.get("alternative_explanations") or []) +
                                                 [str(x) for x in (alternative_explanations or [])]))
    rec["shared_origin_flags"] = sorted(set((rec.get("shared_origin_flags") or []) +
                                            [str(x) for x in (shared_origin_flags or [])]))
    rec["limitations"] = sorted(set((rec.get("limitations") or []) + [str(x) for x in (limitations or [])]))
    rec["flags"] = sorted(set(rec.get("flags") or []) | set(flags_set))
    rec["provenance"] = _uniq((rec.get("provenance") or []) + (provenance or []))[:40]
    if comparison_result and not rec.get("comparison_result"):
        rec["comparison_result"] = comparison_result
    if comparison_evidence_refs:
        rec["comparison_evidence_refs"] = sorted(set(rec.get("comparison_evidence_refs") or []) | set(comparison_evidence_refs))
    if distinctiveness in ("high", "medium", "low") and rec.get("distinctiveness") == "unknown":
        rec["distinctiveness"] = distinctiveness
    if diagnostic_value in ("high", "medium", "low") and rec.get("diagnostic_value") == "unknown":
        rec["diagnostic_value"] = diagnostic_value
    if handling and not rec.get("handling"):
        rec["handling"] = copy.deepcopy(handling)
    if tlp and (not rec.get("tlp") or rec.get("tlp") == "TLP:UNKNOWN"):
        rec["tlp"] = tlp
    rec["updated_at"] = now
    return fid


def _timestamps_from_text_or_obj(ws, claim_or_obj, fallback=None):
    dates = {}
    if isinstance(claim_or_obj, dict):
        for k in ("published_at", "observed_at", "event_date", "event_end", "retrieved_at"):
            v = (claim_or_obj.get("dates") or {}).get(k) or (claim_or_obj.get("timestamps") or {}).get(k)
            if v:
                dates[k] = _short(v, 80)
    return dates or (fallback or {})


def _extract_ttp_features_from_text(ws, text, *, context_id, classification, activity_basis, tlp, handling,
                                    refs, timestamps, statement_prefix=""):
    ids = []
    for tid in sorted(set(_TTP_RE.findall(text or ""))):
        fid = _add_feature(
            ws, category="ttp_operational", subtype="attack_technique", value=tid, context_id=context_id,
            classification=classification, comparison_method="source_reported" if classification == "source_reported" else "normalized",
            comparison_result={"method": "ATT&CK ID extraction", "technique_id": tid},
            refs=refs, validity=timestamps, timestamps=timestamps, distinctiveness="low",
            diagnostic_value="low", activity_basis=activity_basis,
            alternative_explanations=["ATT&CK technique overlap is generic and does not identify an actor",
                                      "technique may be mislabeled or inherited from tooling"],
            limitations=["technique-level mapping only unless procedure-level evidence is linked"],
            statement=f"{statement_prefix}ATT&CK technique reference {tid} extracted as untrusted data",
            provenance=[{"source": "deterministic_ttp_extraction", "context_id": context_id}], tlp=tlp, handling=handling)
        if fid:
            ids.append(fid)
    for m in _CMD_RE.finditer(text or ""):
        cmd = _short(_redact(m.group(0).strip()), 260)
        if not cmd:
            continue
        # normalize volatile paths/users/paths conservatively for comparison; preserve raw only as metadata
        pat = re.sub(r"(?i)(?:[A-Za-z]:\\[^ \t;]+|/[^\s;]+)", "<path>", cmd)
        pat = re.sub(r"\b[0-9a-fA-F]{8,}\b", "<hex>", pat)
        pat = re.sub(r"\s+", " ", pat).strip()
        fid = _add_feature(
            ws, category="ttp_operational", subtype="procedure_pattern", value=pat, context_id=context_id,
            classification=classification, comparison_method="normalized",
            comparison_result={"normalized_command_pattern": True, "activity_basis": activity_basis},
            refs=refs, validity=timestamps, timestamps=timestamps, distinctiveness="medium",
            diagnostic_value="medium", activity_basis=activity_basis,
            alternative_explanations=["command pattern may belong to shared public tooling or benign administration",
                                      "shared command/process pattern does not establish common operator"],
            limitations=["command/script content derived from untrusted evidence; pattern normalized for comparison"],
            statement=f"{statement_prefix}Suspicious procedure/command pattern observed in evidence (untrusted data)",
            attributes={"raw_command_preview": _short(_redact(m.group(0)), 160) if False else None},
            provenance=[{"source": "deterministic_procedure_extraction", "context_id": context_id}], tlp=tlp, handling=handling,
            flags=["untrusted_instruction_present"] if contains_embedded_instructions(m.group(0)) else [])
        if fid:
            ids.append(fid)
    for m in _PERSISTENCE_RE.finditer(text or ""):
        token = _norm(m.group(0))
        fid = _add_feature(
            ws, category="ttp_operational", subtype="persistence_procedure", value=token, context_id=context_id,
            classification=classification, comparison_method="normalized",
            comparison_result={"normalized_procedure": token, "activity_basis": activity_basis},
            refs=refs, validity=timestamps, timestamps=timestamps, distinctiveness="medium",
            diagnostic_value="medium", activity_basis=activity_basis,
            alternative_explanations=["common persistence technique used by multiple actors and administrative tools",
                                      "shared persistence mechanism does not establish common actor"],
            statement=f"{statement_prefix}Persistence-related procedure indicator observed (procedure-level evidence)",
            provenance=[{"source": "deterministic_persistence_extraction", "context_id": context_id}],
            tlp=tlp, handling=handling)
        if fid:
            ids.append(fid)
    return ids


def _extract_infrastructure_metadata_features(ws, key, val, *, context_id, classification, tlp, handling,
                                             refs, timestamps, artifact_hashes=None, statement_prefix=""):
    if isinstance(val, (dict, list)):
        return []
    if val is None or isinstance(val, bool):
        return []
    v = _s(val).strip()
    if not v or len(v) > 800:
        return []
    k = key.casefold()
    if any(tok in k for tok in _SENSITIVE_KEY_HINTS):
        return []
    fid = None
    base_kw = dict(context_id=context_id, classification=classification, refs=refs, timestamps=timestamps,
                   artifact_hashes=artifact_hashes or [], tlp=tlp, handling=handling)
    if any(tok in k for tok in ("certificate", "cert_sha", "cert_fingerprint", "tls_cert", "x509")):
        norm = re.sub(r"[^a-f0-9]", "", v.casefold())
        if re.fullmatch(r"[a-f0-9]{32,64}", norm):
            fid = _add_feature(ws, category="infrastructure_network", subtype="certificate_fingerprint",
                               value=norm, comparison_method="exact",
                               comparison_result={"method": "exact certificate fingerprint match"}, validity=timestamps,
                               distinctiveness="high", diagnostic_value="high",
                               alternative_explanations=["certificate may be shared by hosting/CDN or compromised/reassigned infrastructure",
                                                         "certificate reuse alone does not establish common operational control"],
                               statement=f"{statement_prefix}Historical certificate fingerprint observed", **base_kw)
    elif "favicon" in k or "mmh3" in k:
        fid = _add_feature(ws, category="infrastructure_network", subtype="favicon_hash", value=v,
                           comparison_method="normalized", validity=timestamps, distinctiveness="medium",
                           diagnostic_value="medium",
                           alternative_explanations=["favicon may come from shared web framework, phishing kit or legitimate service"],
                           statement=f"{statement_prefix}Favicon/hash indicator observed", **base_kw)
    elif "jarm" in k or "ja3" in k or "ja4" in k:
        fid = _add_feature(ws, category="infrastructure_network", subtype="service_fingerprint", value=v,
                           comparison_method="exact", validity=timestamps, distinctiveness="medium",
                           diagnostic_value="medium",
                           alternative_explanations=["TLS/service fingerprint may be shared by common tooling or CDN"],
                           statement=f"{statement_prefix}TLS/service fingerprint observed", **base_kw)
    elif "pdb" in k:
        fid = _add_feature(ws, category="malware_code", subtype="pdb_path", value=v,
                           comparison_method="normalized", validity=timestamps, distinctiveness="high",
                           diagnostic_value="high",
                           alternative_explanations=["PDB path may reveal build environment or be forged/shared toolchain; not operator timezone/nationality"],
                           statement=f"{statement_prefix}PDB/build path artifact observed", **base_kw)
    elif "c2_protocol" in k or k in ("protocol", "http_header", "header", "custom_header", "uri_path", "uri", "beacon", "beacon_period", "jitter", "user_agent"):
        subtype = "c2_protocol" if "protocol" in k else ("uri_path" if "uri" in k else ("http_header" if "header" in k else "beacon_characteristic"))
        fid = _add_feature(ws, category="infrastructure_network", subtype=subtype, value=v,
                           comparison_method="normalized", validity=timestamps,
                           distinctiveness="medium" if subtype != "beacon_characteristic" else "low",
                           diagnostic_value="medium" if subtype != "beacon_characteristic" else "low",
                           alternative_explanations=["protocol/header characteristic may be common web service or shared kit",
                                                     "beacon timing alone is a weak indicator"],
                           statement=f"{statement_prefix}Network protocol/communication characteristic observed", **base_kw)
    elif any(tok in k for tok in ("first_seen", "last_seen", "passive_dns", "dns_history", "resolved_ip", "cname", "ptr", "nameserver", "mx")):
        fid = _add_feature(ws, category="infrastructure_network", subtype="dns_or_chronology_record", value=v,
                           comparison_method="normalized", validity=timestamps,
                           distinctiveness="low", diagnostic_value="low",
                           alternative_explanations=["historical DNS/passive DNS may reflect shared hosting, reassignment, sinkhole or monitoring"],
                           statement=f"{statement_prefix}Historical DNS/chronology metadata observed", **base_kw)
    elif "asn" in k or "as_number" in k:
        fid = _add_feature(ws, category="infrastructure_network", subtype="asn", value=v.upper(),
                           comparison_method="normalized", distinctiveness="low", diagnostic_value="low",
                           shared_origin_flags=["shared_hosting_or_asn"],
                           alternative_explanations=["ASN/hosting provider is shared by many unrelated customers; not common control"],
                           statement=f"{statement_prefix}ASN/provider metadata observed", **base_kw)
    elif any(tok in k for tok in ("registrar", "hosting", "as_owner", "org", "provider", "server_location", "hosting_country")):
        subtype = "hosting_country" if "country" in k or "location" in k else ("registrar" if "registrar" in k else "hosting_provider")
        fid = _add_feature(ws, category="infrastructure_network", subtype=subtype, value=v,
                           comparison_method="normalized", distinctiveness="low", diagnostic_value="low",
                           shared_origin_flags=["shared_hosting_or_cdn"] if subtype != "hosting_country" else [],
                           alternative_explanations=["hosting/registrar metadata is shared infrastructure and does not establish common control",
                                                     "hosting geography does not establish nationality or state sponsorship"],
                           statement=f"{statement_prefix}Hosting/registrar context observed", **base_kw)
    elif "domain" in k or "hostname" in k:
        fid = _add_feature(ws, category="infrastructure_network", subtype="ioc_domain", value=v.casefold().rstrip("."),
                           comparison_method="exact", validity=timestamps, distinctiveness="medium", diagnostic_value="medium",
                           alternative_explanations=["domains may share hosting/registrar or be reassigned/compromised; exact same domain needs historical validation"],
                           statement=f"{statement_prefix}Domain indicator observed", **base_kw)
    elif k in ("ip", "ipv4", "ipv6", "src_ip", "dst_ip", "resolved_ip"):
        tried = v
        itype = "ioc_ipv6" if ":" in tried else "ioc_ipv4"
        fid = _add_feature(ws, category="infrastructure_network", subtype=itype, value=tried.casefold(),
                           comparison_method="exact", validity=timestamps,
                           distinctiveness="medium" if itype == "ioc_ipv6" else "low", diagnostic_value="low",
                           alternative_explanations=["IP addresses are frequently reassigned/shared hosting/VPN/proxy/compromised/scanner"],
                           statement=f"{statement_prefix}Network address indicator observed", **base_kw)
    elif k == "url":
        fid = _add_feature(ws, category="infrastructure_network", subtype="ioc_url", value=v,
                           comparison_method="exact", validity=timestamps, distinctiveness="medium", diagnostic_value="medium",
                           alternative_explanations=["URL path/host may be shared infrastructure or compromised legitimate site"],
                           statement=f"{statement_prefix}URL indicator observed", **base_kw)
    elif "compiler" in k or "linker" in k or "build_id" in k or "toolchain" in k or "packer" in k or "protector" in k:
        flags_o = ["common_compiler_or_toolchain"] if ("compiler" in k or "linker" in k or "toolchain" in k) else []
        flags_o += ["packer", "public_tool"] if ("packer" in k or "protector" in k) else []
        fid = _add_feature(ws, category="malware_code", subtype="compiler_or_build_artifact", value=v,
                           comparison_method="normalized", validity=timestamps, distinctiveness="low", diagnostic_value="low",
                           shared_origin_flags=flags_o,
                           alternative_explanations=["compiler/linker/build/packer artifacts are shared by many unrelated samples",
                                                     "public or commercial packers are not exclusive actor capability"],
                           statement=f"{statement_prefix}Compiler/linker/build characteristic observed", **base_kw)
    elif any(tok in k for tok in ("imphash", "ssdeep", "tlsh", "fuzzy")):
        subtype = "imphash" if "imphash" in k else "fuzzy_hash"
        fid = _add_feature(ws, category="malware_code", subtype=subtype, value=v,
                           comparison_method="exact" if subtype == "imphash" else "normalized", validity=timestamps,
                           distinctiveness="medium", diagnostic_value="medium",
                           shared_origin_flags=["common_library"] if subtype == "imphash" else [],
                           alternative_explanations=["import/fuzzy similarity may reflect common libraries, compiler or public tools",
                                                     "similarity indicator requires comparison context"],
                           statement=f"{statement_prefix}Code similarity indicator observed", **base_kw)
    return [fid] if fid else []


# ---------------------------------------------------------------------------
# Feature extraction (deterministic, provenance-preserving)
# ---------------------------------------------------------------------------

STRUCTURED_FEATURE_FIELDS = {
    "category", "subtype", "value", "classification", "comparison_method", "comparison_result",
    "comparison_evidence_refs", "comparison_evidence", "claim_ids", "observation_ids", "xsk_ids",
    "evidence_ids", "relationship_ids", "refs", "artifact_hashes", "candidate_entities", "validity",
    "timestamps", "distinctiveness", "diagnostic_value", "alternative_explanations",
    "shared_origin_flags", "limitations", "statement", "activity_basis", "attributes", "tlp",
    "handling", "context_id", "provenance", "flags", "source_report_ref",
}
_MARE_ALLOWED_CATALOGS = {
    "similarity.json", "configuration.json", "config.json", "malware_config.json", "metadata.json",
    "sections.json", "imports.json", "exports.json", "strings.json", "signatures.json",
    "capabilities.json", "iocs.json", "tool_findings.json", "analysis_gaps.json",
    "unresolved_stages.json", "artifacts.json",
}
_CRYPTO_NAME_RE = re.compile(r"(?i)\b(?:AES(?:-?\d{2,3})?(?:-(?:CBC|GCM|CTR|ECB|CFB|OFB))?|ChaCha20(?:-Poly1305)?|RSA|ECDSA|Ed25519|Blowfish|Camellia|RC4|3DES|Twofish|SHA-?1|SHA-?256|SHA-?512|MD5|HMAC|PBKDF2|CryptoAPI|BCrypt|CNG|Salsa20|XSalsa20|Rijndael)\b")
_PUBLIC_MARKERS_RE = re.compile(r"(?i)\b(?:UPX!?|PyInstaller|VMProtect|Themida|NSIS|Inno Setup|MSI|InstallShield|Go build ID|rustc|MinGW|Microsoft Visual C\+\+|clang|GCC|\.NET|IL2CPP|Delphi|Borland|AutoIt|Nim|Electron)\b")


def _clean_feature_input(raw):
    if not isinstance(raw, dict):
        raise AttributionInputError("structured feature must be an object")
    unknown = {k for k in raw if not str(k).startswith("_ws_")} - STRUCTURED_FEATURE_FIELDS
    if unknown:
        raise AttributionInputError(f"structured feature has unknown field(s): {','.join(sorted(unknown)[:5])}")
    cat = _s(raw.get("category"))
    sub = _s(raw.get("subtype")).strip()
    val = raw.get("value")
    cl = _s(raw.get("classification") or "observed")
    if cat not in FEATURE_CATEGORIES:
        raise AttributionInputError(f"structured feature unknown category: {cat}")
    if not sub or len(sub) > 80:
        raise AttributionInputError("structured feature requires a bounded subtype")
    if val is None or _s(val).strip() == "":
        raise AttributionInputError("structured feature requires a non-empty value")
    if cl not in FEATURE_CLASSIFICATIONS:
        raise AttributionInputError(f"structured feature unknown classification: {cl}")
    method = _s(raw.get("comparison_method") or "exact")
    if method not in COMPARISON_METHODS:
        raise AttributionInputError(f"structured feature unknown comparison_method: {method}")
    refs = []
    for field in ("claim_ids", "observation_ids", "xsk_ids", "evidence_ids", "relationship_ids", "refs"):
        v = raw.get(field)
        if isinstance(v, str):
            refs.append(v)
        elif isinstance(v, list):
            refs.extend(_s(x) for x in v if x)
    refs = sorted(set(refs))
    for r in refs:
        valid = ((r.startswith("claim_") and r in raw.get("_ws_claims", {})) or
                 (r.startswith("obs_") and r in raw.get("_ws_obs", {})) or
                 (r.startswith("xsk_") and r in raw.get("_ws_xsk", {})) or
                 (r.startswith("ev_") and r in raw.get("_ws_ev", {})) or
                 (r.startswith(("wsrel_", "rel_")) and r in raw.get("_ws_rel", {})))
        if not valid:
            raise AttributionInputError(f"structured feature references unknown evidence: {r}")
    timestamps = raw.get("timestamps") if isinstance(raw.get("timestamps"), dict) else {}
    validity = raw.get("validity") if isinstance(raw.get("validity"), dict) else {}
    for k in ("observed_at", "event_time", "valid_from", "valid_to"):
        if raw.get(k):
            validity[k] = raw[k]
        if timestamps.get(k) and k not in validity:
            validity[k] = timestamps[k]
    flags = []
    lims = list(raw.get("limitations") or []) if isinstance(raw.get("limitations"), list) else []
    comp_result = raw.get("comparison_result")
    comp_ev = list(raw.get("comparison_evidence_refs") or []) if isinstance(raw.get("comparison_evidence_refs"), list) else []
    if raw.get("comparison_evidence"):
        lims.append("comparison_evidence:" + _short(_redact(json.dumps(raw["comparison_evidence"], default=str)), 300))
    if method == "semantic" and not (comp_result and (comp_ev or raw.get("comparison_evidence"))):
        method = "manual"
        flags.append("unsupported_semantic_comparison_marked_manual")
        lims.append("semantic similarity unsupported by comparison evidence; marked manual")
    if method in ("manual", "unavailable"):
        lims.append(f"comparison_method_{method}: supporting comparison data unavailable/not deterministic")
    value = raw["value"]
    return {
        "category": cat, "subtype": sub, "value": value, "classification": cl,
        "comparison_method": method, "comparison_result": comp_result,
        "comparison_evidence_refs": comp_ev, "refs": refs,
        "artifact_hashes": list(raw.get("artifact_hashes") or [])[:40],
        "candidate_entities": raw.get("candidate_entities") or [],
        "validity": validity, "timestamps": timestamps,
        "distinctiveness": _s(raw.get("distinctiveness") or "unknown"),
        "diagnostic_value": _s(raw.get("diagnostic_value") or "unknown"),
        "alternative_explanations": list(raw.get("alternative_explanations") or [])[:20],
        "shared_origin_flags": list(raw.get("shared_origin_flags") or [])[:20],
        "limitations": sorted(set(str(x) for x in lims))[:20],
        "statement": raw.get("statement"), "activity_basis": raw.get("activity_basis"),
        "attributes": raw.get("attributes") if isinstance(raw.get("attributes"), dict) else {},
        "tlp": _normalize_tlp(raw.get("tlp"), None), "handling": raw.get("handling") or {},
        "context_id": _s(raw.get("context_id") or ("structured:" + sub)),
        "provenance": raw.get("provenance") or [{"source": "structured_feature_input"}],
        "flags": flags + list(raw.get("flags") or []),
    }


def _domain_pattern(domain):
    d = _s(domain).casefold().strip(".")
    labels = []
    for label in d.split("."):
        if not label:
            continue
        if re.fullmatch(r"[a-f0-9]{8,}", label):
            labels.append("<hex>")
        elif re.search(r"\d", label) and re.search(r"[a-z]", label):
            labels.append(re.sub(r"\d+", "#", label))
        elif re.fullmatch(r"\d+", label) and len(label) >= 2:
            labels.append("<num>")
        else:
            labels.append(label)
    return ".".join(labels)


def _walk_kv(obj, *, depth=0, max_depth=4, leaf_cap=120, out=None):
    if out is None:
        out = []
    if len(out) >= leaf_cap or depth > max_depth:
        return out
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:80]:
            kl = _s(k).casefold()
            if any(tok in kl for tok in _SENSITIVE_KEY_HINTS):
                continue
            if isinstance(v, (dict, list)):
                _walk_kv(v, depth=depth + 1, max_depth=max_depth, leaf_cap=leaf_cap, out=out)
            elif v is not None and not isinstance(v, bool):
                out.append((_s(k), v))
            if len(out) >= leaf_cap:
                break
    elif isinstance(obj, list):
        for v in obj[:40]:
            if isinstance(v, (dict, list)):
                _walk_kv(v, depth=depth + 1, max_depth=max_depth, leaf_cap=leaf_cap, out=out)
            elif v is not None and not isinstance(v, bool):
                out.append(("item", v))
            if len(out) >= leaf_cap:
                break
    return out


def _claim_classification(claim):
    ct = _s(claim.get("claim_type"))
    basis = _s(claim.get("evidence_basis"))
    src = claim.get("source") if isinstance(claim.get("source"), dict) else {}
    st = _s(src.get("type"))
    if ct == "observation" and basis == "direct_observation" and st in ("first_party", "victim", "unknown", ""):
        return "observed"
    if ct in ("source_reported_claim", "attribution", "actor_claim") or basis == "source_reported_claim":
        return "source_reported"
    if basis == "derived_relationship" or ct == "derived_relationship":
        return "derived"
    if st == "first_party":
        return "observed" if ct == "observation" else "derived"
    return "source_reported"


def _claim_text_for_feature(claim):
    parts = [_s(claim.get("claim_text"))]
    for e in (claim.get("evidence") or [])[:3]:
        if isinstance(e, dict) and e.get("excerpt"):
            parts.append(_s(e["excerpt"]))
    return " \n ".join(parts)[:2400]


def _entity_by_ref(ws, ref):
    ent = ws.data.get("entities", {}).get(ref)
    if isinstance(ent, dict):
        return ent
    for e in ws.data.get("entities", {}).values():
        if e.get("canonical") == ref or e.get("value") == ref:
            return e
    return None


def _named_matches(text):
    found = {"actor": [], "malware_family": [], "campaign": [], "tool": []}
    patterns = {
        "actor": r"(?i)\b(?:tracked as|designated as|attributed to|linked to|conducted by|operated by|named)\s+[\"']?([A-Z][A-Za-z0-9_-]{2,30}(?:\s+[A-Z][A-Za-z0-9_-]{2,30})?)",
        "malware_family": r"(?i)\b(?:malware family|campaign|variant|loader|dropper|backdoor|trojan|ransomware|implant)\s+(?:called|named|dubbed|tracked as)?\s*[\"']?([A-Z][A-Za-z0-9_.-]{2,40})",
        "campaign": r"(?i)\b(?:campaign|operation)\s+[\"']?([A-Z][A-Za-z0-9 _.-]{2,40})",
        "tool": r"(?i)\b(?:tool|utility|framework)\s+(?:called|named|dubbed)?\s*[\"']?([A-Z][A-Za-z0-9_.-]{2,40})",
    }
    for kind, pat in patterns.items():
        for m in re.finditer(pat, text or ""):
            val = m.group(1).strip(" \"'.,;")
            if not val or val.casefold() in _STOP_LABELS or len(val.split()) > 4:
                continue
            if kind == "actor" and val.casefold() in ("the", "this", "that", "activity", "attacker"):
                continue
            found[kind].append(val)
    return {k: sorted(set(v)) for k, v in found.items()}


def _ioc_feature_kind(itype):
    t = _s(itype).casefold()
    if t == "ip":
        t = "ipv4"
    if t in ("ipv4", "ipv6", "domain", "url", "email"):
        return "infrastructure_network", f"ioc_{t}"
    if t in ("sha256", "md5", "sha1"):
        return "malware_code", "file_hash"
    if t == "cve":
        return "ttp_operational", "vulnerability_evidence"
    return None, None


def _add_ioc_feature(ws, it, *, context_id, classification, tlp, handling, refs, timestamps,
                     artifact_hashes=None, source_label="", activity_basis=None):
    itype, subtype = _ioc_feature_kind(it.get("type"))
    val = _s(it.get("value")).strip()
    if not itype or not val:
        return None
    valid_val, _ = _clean_url(val) if itype == "infrastructure_network" and subtype == "ioc_url" else (val, [])
    if itype == "infrastructure_network" and subtype == "ioc_url" and not valid_val:
        return None
    v = valid_val
    if subtype == "ioc_domain":
        v = v.casefold().rstrip(".")
    elif subtype in ("file_hash", "ioc_ipv4", "ioc_ipv6"):
        v = v.casefold()
    distinct = "high" if subtype == "file_hash" else ("medium" if subtype in ("ioc_domain", "ioc_url", "ioc_ipv6") else "low")
    diag = "medium" if subtype in ("file_hash", "ioc_domain", "ioc_url") else "low"
    alts = ["indicator overlap may reflect shared hosting, public infrastructure, compromise, reassignment or coincidence"]
    flags = []
    if subtype == "file_hash":
        alts = ["exact file hash identifies the same artifact, not the operator or developer"]
    if subtype == "vulnerability_evidence":
        alts = ["vulnerability targeting/exploitation is shared by many unrelated actors"]
    if subtype in ("ioc_url", "ioc_domain"):
        flags.append("shared_infrastructure_context")
    fid = _add_feature(
        ws, category=itype, subtype=subtype, value=v, context_id=context_id, classification=classification,
        comparison_method="exact", comparison_result={"method": f"normalized {subtype} extraction"},
        refs=refs, artifact_hashes=artifact_hashes or [], timestamps=timestamps, validity=timestamps,
        distinctiveness=distinct, diagnostic_value=diag, alternative_explanations=alts, flags=flags,
        statement=f"{source_label}Indicator ({subtype}) extracted from untrusted evidence with provenance",
        activity_basis=activity_basis, provenance=[{"source": "deterministic_ioc_extraction", "context_id": context_id}],
        tlp=tlp, handling=handling)
    if fid and subtype == "ioc_domain":
        pat = _domain_pattern(v)
        _add_feature(ws, category="infrastructure_network", subtype="domain_naming_pattern", value=pat,
                     context_id=context_id, classification=classification, comparison_method="normalized",
                     comparison_result={"normalized_pattern": pat, "basis": "lexical normalization only"},
                     refs=refs, artifact_hashes=artifact_hashes or [], timestamps=timestamps, validity=timestamps,
                     distinctiveness="low", diagnostic_value="low",
                     alternative_explanations=["domain naming patterns may reflect common DGA/kit/registrar or coincidental naming",
                                               "lexical pattern is not operational control"],
                     statement=f"{source_label}Domain naming pattern (lexical normalization)", tlp=tlp,
                     handling=handling, provenance=[{"source": "deterministic_domain_pattern", "context_id": context_id}])
    return fid


def _extract_claim_features(ws, claim, stats):
    cid = claim.get("claim_id")
    if not cid or claim.get("validation_status") == "invalid":
        stats["skipped_invalid_claims"] += 1
        return
    text = _claim_text_for_feature(claim)
    if not text.strip():
        return
    cl = _claim_classification(claim)
    tlp = claim.get("tlp") if claim.get("tlp") in TLP_RANK else _s((ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
    handling = claim.get("handling") or {}
    dates = claim.get("dates") or {}
    ts = claim.get("timestamps") or {}
    timestamps = {}
    for k in ("published_at", "observed_at", "event_date", "event_end", "retrieved_at"):
        v = dates.get(k) or ts.get(k)
        if v:
            timestamps[k] = _short(v, 80)
    validity = {}
    if timestamps.get("event_date") or timestamps.get("observed_at"):
        validity["valid_from"] = timestamps.get("event_date") or timestamps.get("observed_at")
    if timestamps.get("event_end"):
        validity["valid_to"] = timestamps["event_end"]
    elif timestamps.get("published_at") and not timestamps.get("event_date"):
        validity["source_reported_time"] = timestamps["published_at"]
    obs_ids = []
    for e in (claim.get("evidence") or [])[:8]:
        if isinstance(e, dict) and e.get("observation_id"):
            obs_ids.append(e["observation_id"])
    refs = [cid] + obs_ids
    activity_basis = ("observed_execution" if cl == "observed" and _s((claim.get("source") or {}).get("access")) in ("telemetry", "ir_engagement", "sample_analysis")
                      else ("source_reported_behavior" if cl == "source_reported" else "inferred_or_derived_behavior"))
    # normalized entities
    for er in claim.get("entity_refs") or []:
        ent = _entity_by_ref(ws, er)
        if not ent:
            continue
        et = _s(ent.get("type"))
        val = _s(ent.get("value") or ent.get("canonical"))
        if not val:
            continue
        ctx = cid
        cand = [{"type": et, "value": _short(val, 200), "entity_id": ent.get("entity_id")}]
        if et == "actor":
            _add_feature(ws, category="historical_intelligence", subtype="source_reported_actor", value=val,
                         context_id=ctx, classification="source_reported", comparison_method="source_reported",
                         refs=refs, timestamps=timestamps, validity=validity, distinctiveness="medium",
                         diagnostic_value="low", statement=f"Source-reported actor label in claim {cid}",
                         alternative_explanations=["vendor/source actor naming differs; aliases may be partial, overlapping or disputed",
                                                   "source-reported actor label is not a Hermes-derived attribution"],
                         candidate_entities=cand, flags=["source_reported_actor_label"],
                         provenance=[{"source": "workspace_entity", "entity_id": ent.get("entity_id"), "claim_id": cid}],
                         tlp=tlp, handling=handling)
        elif et in ("malware_family", "campaign", "tool"):
            if et == "malware_family":
                cat, st = "malware_code", "malware_family"
            elif et == "campaign":
                cat, st = "victim_temporal", "source_reported_campaign"
            else:
                cat, st = "ttp_operational", "tool"
            _add_feature(ws, category=cat, subtype=st, value=val, context_id=ctx, classification=cl if et != "campaign" else "source_reported",
                         comparison_method="source_reported" if cl == "source_reported" else "normalized",
                         refs=refs, timestamps=timestamps, validity=validity, distinctiveness="medium",
                         diagnostic_value="medium" if et != "campaign" else "low",
                         statement=f"Normalized workspace entity ({et}) referenced by claim {cid}",
                         alternative_explanations=["family/campaign/tool labels can overlap, change or be shared across actors",
                                                   "label is not actor identity"],
                         candidate_entities=cand, flags=["label_source_scoped"],
                         provenance=[{"source": "workspace_entity", "entity_id": ent.get("entity_id"), "claim_id": cid}],
                         tlp=tlp, handling=handling)
        elif et in ("country", "sector", "organization", "victim", "host"):
            _add_feature(ws, category="victim_temporal", subtype=f"victim_{et}", value=val,
                         context_id=ctx, classification=cl if cl == "observed" else "source_reported",
                         comparison_method="source_reported" if cl == "source_reported" else "normalized",
                         refs=refs, timestamps=timestamps, validity=validity, distinctiveness="low",
                         diagnostic_value="low", statement=f"Victim/context entity ({et}) referenced by claim {cid}",
                         alternative_explanations=["collection bias and visibility limits affect victimology",
                                                   "victimology does not establish motivation, nationality or actor identity"],
                         candidate_entities=cand, flags=["victimology_context"],
                         provenance=[{"source": "workspace_entity", "entity_id": ent.get("entity_id"), "claim_id": cid}],
                         tlp=tlp, handling=handling)
    # IOCs, TTPs, procedures, wallets, ransom notes, language artifacts
    for it in extract_iocs(text, max_items=25):
        if isinstance(it, dict) and it.get("value"):
            _add_ioc_feature(ws, it, context_id=cid, classification=("source_reported" if cl == "source_reported" else cl),
                             tlp=tlp, handling=handling, refs=refs, timestamps=timestamps,
                             source_label="Claim-linked ", activity_basis=activity_basis)
    _extract_ttp_features_from_text(ws, text, context_id=cid, classification=cl, activity_basis=activity_basis,
                                    tlp=tlp, handling=handling, refs=refs, timestamps=timestamps,
                                    statement_prefix="Claim-linked ")
    for w in sorted(set(_BTC_RE.findall(text) + _XMR_RE.findall(text)))[:5]:
        _add_feature(ws, category="victim_temporal", subtype="crypto_wallet_identifier", value=w,
                     context_id=cid, classification=cl, comparison_method="exact", timestamps=timestamps,
                     distinctiveness="high", diagnostic_value="medium",
                     alternative_explanations=["wallet may be shared affiliate/service infrastructure, reused or deliberately misleading"],
                     statement="Public wallet identifier extracted from evidence (untrusted context)",
                     flags=["public_wallet_identifier"], refs=refs, tlp=tlp, handling=handling,
                     provenance=[{"source": "deterministic_wallet_extraction", "claim_id": cid}])
    if _RANSOM_NOTE_RE.search(text):
        m = _RANSOM_NOTE_RE.search(text)
        phrase = _norm(m.group(0))
        _add_feature(ws, category="victim_temporal", subtype="ransom_note_template_phrase", value=phrase,
                     context_id=cid, classification=cl, comparison_method="normalized",
                     comparison_result={"phrase": phrase}, timestamps=timestamps,
                     distinctiveness="low", diagnostic_value="low",
                     alternative_explanations=["ransom note templates are shared/copied across affiliates and copycats"],
                     statement="Ransom-note phrase/template indicator observed", refs=refs, tlp=tlp, handling=handling)
    if _LANG_ARTIFACT_RE.search(text):
        m = _LANG_ARTIFACT_RE.search(text)
        _add_feature(ws, category="victim_temporal", subtype="language_artifact_context", value=_norm(m.group(0)),
                     context_id=cid, classification=cl, comparison_method="source_reported", timestamps=timestamps,
                     distinctiveness="low", diagnostic_value="low",
                     alternative_explanations=["language artifacts can be localized, translated or deliberately deceptive",
                                               "language does not establish nationality or physical location"],
                     statement="Language artifact context noted; not a nationality indicator",
                     flags=["language_context_only"], refs=refs, tlp=tlp, handling=handling)
    # Named source-reported labels from explicit attribution language
    if cl == "source_reported" or claim.get("claim_type") in ("attribution", "actor_claim"):
        named = _named_matches(text)
        for kind, vals in named.items():
            if kind == "actor" and claim.get("claim_type") not in ("attribution", "actor_claim") and not re.search(r"(?i)\b(?:attributed to|linked to|conducted by|operated by|tracked as)\b", text):
                continue
            cat, subtype = {"actor": ("historical_intelligence", "source_reported_actor"),
                            "malware_family": ("malware_code", "malware_family"),
                            "campaign": ("victim_temporal", "source_reported_campaign"),
                            "tool": ("ttp_operational", "tool")}[kind]
            for val in vals[:4]:
                _add_feature(ws, category=cat, subtype=subtype, value=val, context_id=cid,
                             classification="source_reported", comparison_method="source_reported",
                             refs=refs, timestamps=timestamps, validity=validity,
                             distinctiveness="medium" if kind != "campaign" else "low",
                             diagnostic_value="low",
                             statement=f"Source-reported {kind} label in claim text (untrusted data)",
                             alternative_explanations=["named labels are source-scoped and may conflict across vendors",
                                                       "name extraction does not establish actor equivalence"],
                             flags=["named_label_from_text", "source_reported_context"],
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "deterministic_named_label_extraction", "claim_id": cid}])
    # chronology feature for temporal evidence
    if timestamps:
        key_ts = timestamps.get("event_date") or timestamps.get("observed_at") or timestamps.get("published_at")
        if key_ts:
            _add_feature(ws, category="victim_temporal", subtype="chronology_timestamp", value=_short(key_ts, 40),
                         context_id=cid, classification=cl, comparison_method="exact", timestamps=timestamps,
                         validity=validity, distinctiveness="low", diagnostic_value="low",
                         alternative_explanations=["timestamps may be manipulated, localized, misconfigured or reflect collection time rather than event time"],
                         statement="Chronology/timestamp marker associated with linked claim",
                         flags=["temporal_context_only"], refs=refs, tlp=tlp, handling=handling)


def _extract_observation_features(ws, obs, stats):
    oid = obs.get("observation_id")
    if not oid:
        return
    ent = obs.get("entity") if isinstance(obs.get("entity"), dict) else {}
    etype, eval_ = _s(ent.get("type")), _s(ent.get("value") or ent.get("canonical"))
    tlp = _s(obs.get("tlp") or (ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
    if tlp not in TLP_RANK:
        tlp = "TLP:UNKNOWN"
    pf = obs.get("provider_fields") or {}
    ts = obs.get("first_seen") or obs.get("last_seen") or {}
    timestamps = {}
    for k, v in (("observed_at", obs.get("retrieved_at")), ("valid_from", obs.get("first_seen")), ("valid_to", obs.get("last_seen"))):
        if v:
            timestamps[k] = _short(v, 80)
    validity = {k: timestamps[k] for k in ("valid_from", "valid_to") if k in timestamps}
    refs = [oid]
    if eval_ and etype in ("domain", "ipv4", "ipv6", "url", "sha256", "md5", "sha1", "cve", "email"):
        itype = etype
        _add_ioc_feature(ws, {"type": itype, "value": eval_}, context_id=oid, classification="observed",
                         tlp=tlp, handling={"restrictions": ["provider_observation"]}, refs=refs, timestamps=timestamps,
                         source_label="Provider observation ")
    if etype in ("actor", "malware_family", "campaign", "tool", "country", "sector", "organization", "host") and eval_:
        mapping = {"actor": ("historical_intelligence", "observed_actor_label"),
                   "malware_family": ("malware_code", "malware_family"),
                   "campaign": ("victim_temporal", "campaign"), "tool": ("ttp_operational", "tool"),
                   "country": ("victim_temporal", "victim_country"), "sector": ("victim_temporal", "victim_sector"),
                   "organization": ("victim_temporal", "victim_organization"), "host": ("victim_temporal", "victim_asset")}
        cat, subtype = mapping[etype]
        _add_feature(ws, category=cat, subtype=subtype, value=eval_, context_id=oid,
                     classification="observed", comparison_method="normalized", refs=refs,
                     timestamps=timestamps, validity=validity, distinctiveness="low",
                     diagnostic_value="low",
                     statement=f"Observed workspace entity ({etype}) from provider observation",
                     alternative_explanations=["provider normalization/entity extraction is derived metadata",
                                               "entity appearance is not sufficient for actor attribution"],
                     candidate_entities=[{"type": etype, "value": _short(eval_, 200), "entity_id": ent.get("entity_id")}],
                     tlp=tlp, handling=obs.get("handling") or {})
    leaves = _walk_kv(pf, leaf_cap=100)
    for key, val in leaves:
        _extract_infrastructure_metadata_features(ws, key, val, context_id=oid, classification="observed",
                                                  tlp=tlp, handling=obs.get("handling") or {}, refs=refs,
                                                  timestamps=timestamps, artifact_hashes=[], statement_prefix="Provider field: ")
        k = key.casefold()
        if any(tok in k for tok in ("domain", "url", "ip", "hash", "sha256", "md5", "cve")):
            for it in extract_iocs(_s(val), max_items=4):
                if isinstance(it, dict) and it.get("value"):
                    _add_ioc_feature(ws, it, context_id=oid, classification="observed", tlp=tlp,
                                     handling=obs.get("handling") or {}, refs=refs, timestamps=timestamps,
                                     source_label="Provider-field ")
        if any(tok in k for tok in ("country", "geo", "latitude", "longitude", "timezone")):
            _add_feature(ws, category="victim_temporal", subtype="geolocation_or_timezone_context",
                         value=f"{key}={_short(_redact(val), 180)}", context_id=oid, classification="observed",
                         comparison_method="normalized", refs=refs, timestamps=timestamps,
                         distinctiveness="low", diagnostic_value="low",
                         alternative_explanations=["hosting/IP geolocation may reflect VPN/proxy/CDN/infrastructure location",
                                                   "geography does not establish nationality, timezone or state sponsorship"],
                         flags=["geography_context_only"], statement="Geolocation/timezone context observed (not attribution)",
                         tlp=tlp, handling=obs.get("handling") or {})
    # value if string / dict IOCs
    if isinstance(obs.get("value"), str):
        for it in extract_iocs(obs["value"], max_items=8):
            if isinstance(it, dict) and it.get("value"):
                _add_ioc_feature(ws, it, context_id=oid, classification="observed", tlp=tlp,
                                 handling=obs.get("handling") or {}, refs=refs, timestamps=timestamps,
                                 source_label="Observation value ")


def _extract_relationship_features(ws, rel, stats):
    rid = rel.get("relationship_id")
    if not rid:
        return
    relation = _s(rel.get("relation") or "related_to")
    src = rel.get("source") if isinstance(rel.get("source"), dict) else {}
    tgt = rel.get("target") if isinstance(rel.get("target"), dict) else {}
    sv, tv = _s(src.get("canonical") or src.get("value")), _s(tgt.get("canonical") or tgt.get("value"))
    if not sv or not tv:
        return
    text = f"{sv} {relation} {tv}".casefold()
    if not any(tok in text for tok in ("domain", "ip", "url", "certificate", "cert", "asn", "dns", "cname", "resolves",
                                        "hosting", "registrar", "namespace", "c2", "communicat", "resolved", "registered", "related")):
        return
    origin = _s(rel.get("origin") or "observed")
    cl = "observed" if origin == "observed" else ("derived" if origin == "derived" else "inferred")
    if rel.get("tentative"):
        cl = "inferred"
    tlp = _s(rel.get("tlp") or (ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
    if tlp not in TLP_RANK:
        tlp = "TLP:UNKNOWN"
    timestamps = {}
    for k in ("first_seen", "last_seen", "observed_at"):
        if rel.get(k):
            timestamps[k] = _short(rel[k], 80)
    validity = {}
    if rel.get("first_seen"):
        validity["valid_from"] = _short(rel["first_seen"], 80)
    if rel.get("last_seen"):
        validity["valid_to"] = _short(rel["last_seen"], 80)
    _add_feature(
                 ws, category="infrastructure_network", subtype=f"infra_relationship_{relation}",
                 value=f"{_norm(sv)}|{relation}|{_norm(tv)}", context_id=rid, classification=cl,
                 comparison_method="normalized" if cl != "observed" else "exact",
                 comparison_result={"source": sv, "relation": relation, "target": tv, "origin": origin},
                 refs=[rid] + list(rel.get("evidence_ids") or [])[:4], timestamps=timestamps, validity=validity,
                 distinctiveness="medium" if "cert" in text or "c2" in text else "low",
                 diagnostic_value="medium" if "cert" in text or "c2" in text else "low",
                 alternative_explanations=["relationship may reflect shared hosting, CDN, proxy, sinkhole, compromise, reassignment or passive DNS artifact",
                                           "infrastructure relationship does not establish common operational control"],
                 statement=f"Infrastructure relationship ({origin}): {relation}",
                 tlp=tlp, handling=rel.get("handling") or {},
                 provenance=[{"source": "workspace_relationship", "relationship_id": rid}])

def _extract_integration_features(ws, stats):
    xsks = ws.data.get("cross_skill_evidence") or {}
    sources = ws.data.get("integration_sources") or {}
    source_by_id = sources
    for xid, x in sorted(xsks.items()):
        skill = x.get("skill")
        tlp = x.get("tlp") if x.get("tlp") in TLP_RANK else _s((ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
        if tlp not in TLP_RANK:
            tlp = "TLP:UNKNOWN"
        handling = x.get("handling") or {}
        refs = [xid]
        ts = {}
        for k, v in (x.get("timestamps") or {}).items():
            if v:
                ts[k] = _short(v, 80)
        validity = {}
        if ts.get("valid_from") or ts.get("first_seen"):
            validity["valid_from"] = ts.get("valid_from") or ts.get("first_seen")
        if ts.get("valid_to") or ts.get("last_seen"):
            validity["valid_to"] = ts.get("valid_to") or ts.get("last_seen")
        kind = x.get("kind")
        if kind == "artifact" and x.get("sha256"):
            sha = _s(x.get("sha256")).casefold()
            if re.fullmatch(r"[a-f0-9]{64}", sha):
                _add_feature(ws, category="malware_code", subtype="file_hash", value=sha, context_id=xid,
                             classification="observed", comparison_method="exact",
                             comparison_result={"sha256": sha}, refs=refs, artifact_hashes=[sha],
                             timestamps=ts, validity=validity, distinctiveness="high", diagnostic_value="high",
                             statement=f"Artifact {x.get('title') or sha[:16]} (format={x.get('artifact_format')}; state={x.get('state')})",
                             alternative_explanations=["file hash identifies a specific artifact, not an operator or developer"],
                             provenance=[{"source": "phase6_cross_skill_evidence", "skill": skill, "integration_id": x.get("integration_id")}],
                             tlp=tlp, handling=handling)
                for child in (x.get("child_hashes") or [])[:20]:
                    _add_feature(ws, category="malware_code", subtype="malware_stage_parent_child",
                                 value=f"{sha}->{_s(child).casefold()}", context_id=xid, classification="derived",
                                 comparison_method="exact", comparison_result={"parent_sha256": sha, "child_sha256": child},
                                 refs=refs, artifact_hashes=[sha, _s(child).casefold()], timestamps=ts, validity=validity,
                                 distinctiveness="medium", diagnostic_value="medium",
                                 statement="Recursive multi-stage parent-child artifact relationship",
                                 alternative_explanations=["container/multi-stage extraction can include bundled benign components or shared packers"],
                                 shared_origin_flags=["same_artifact"] if False else [],
                                 provenance=[{"source": "mare_artifact_graph", "parent": sha, "child": child}],
                                 tlp=tlp, handling=handling)
        elif kind == "evidence":
            src = source_by_id.get(x.get("integration_id")) or {}
            prov = x.get("provenance") or []
            host = None
            for p in prov:
                if isinstance(p, dict) and p.get("hostname"):
                    host = _s(p.get("hostname"))
                    break
            if host:
                _add_feature(ws, category="victim_temporal", subtype="victim_asset", value=host,
                             context_id=xid, classification="observed", comparison_method="normalized",
                             refs=refs, timestamps=ts, distinctiveness="low", diagnostic_value="low",
                             statement=f"Forensic evidence asset {host} referenced by DFIR evidence {x.get('original_id')}",
                             alternative_explanations=["asset identity is victim/environment context only"],
                             provenance=[{"source": "phase6_dfir_evidence", "integration_id": x.get("integration_id")}],
                             tlp=tlp, handling=handling)
        elif kind == "finding":
            _extract_finding_features(ws, x, tlp=tlp, handling=handling, refs=refs)
        elif kind == "timeline_event":
            txt = _s(x.get("statement"))
            prov = x.get("provenance") or []
            ts_utc = (x.get("timestamps") or {}).get("utc")
            if ts_utc:
                _add_feature(ws, category="victim_temporal", subtype="chronology_timestamp", value=_short(ts_utc, 40),
                             context_id=xid, classification="observed", comparison_method="exact",
                             refs=refs, timestamps={"event_time": _short(ts_utc, 80)}, validity={"valid_from": _short(ts_utc, 80)},
                             distinctiveness="low", diagnostic_value="low",
                             statement="DFIR timeline event timestamp (untrusted metadata; may be manipulated/localized)",
                             alternative_explanations=["timestamps may be manipulated, localized or affected by clock/timezone issues"],
                             provenance=[{"source": "phase6_dfir_timeline", "integration_id": x.get("integration_id")}],
                             tlp=tlp, handling=handling, flags=["temporal_context_only"])
            host = None
            for p in prov:
                if isinstance(p, dict) and p.get("host"):
                    host = _s(p.get("host")); break
            if host:
                _add_feature(ws, category="victim_temporal", subtype="victim_asset", value=host,
                             context_id=xid, classification="observed", comparison_method="normalized",
                             refs=refs, timestamps=ts, distinctiveness="low", diagnostic_value="low",
                             statement=f"DFIR timeline event on asset {host}", tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_dfir_timeline", "integration_id": x.get("integration_id")}])
            if contains_embedded_instructions(txt):
                stats["untrusted_timeline_events_flagged"] += 1
            else:
                _extract_ttp_features_from_text(ws, txt, context_id=xid, classification="observed",
                                                activity_basis="observed_execution", tlp=tlp, handling=handling,
                                                refs=refs, timestamps=ts, statement_prefix="DFIR timeline: ")
                for it in extract_iocs(txt, max_items=10):
                    if isinstance(it, dict) and it.get("value"):
                        _add_ioc_feature(ws, it, context_id=xid, classification="observed", tlp=tlp,
                                         handling=handling, refs=refs, timestamps=ts, source_label="DFIR timeline ")
    # integrated findings
    for fid, f in sorted((ws.data.get("integrated_findings") or {}).items()):
        if f.get("source_skill") not in ("mare", "dfir"):
            continue
        _extract_finding_features(ws, f, tlp=f.get("tlp") if f.get("tlp") in TLP_RANK else "TLP:UNKNOWN",
                                  handling=f.get("handling") or {}, refs=list(f.get("evidence_refs") or []) + list(f.get("linked_xsk_ids") or []))
    # integration IOCs
    for iid, ioc in sorted((ws.data.get("integration_iocs") or {}).items()):
        if not ioc.get("syntax_valid"):
            continue
        tlp = ioc.get("tlp") if ioc.get("tlp") in TLP_RANK else "TLP:UNKNOWN"
        if tlp not in TLP_RANK:
            tlp = "TLP:UNKNOWN"
        _add_ioc_feature(ws, {"type": ioc.get("type"), "value": ioc.get("value")}, context_id=iid,
                         classification="observed", tlp=tlp, handling=ioc.get("handling") or {},
                         refs=list(ioc.get("xsk_ids") or []),
                         timestamps={}, artifact_hashes=list(ioc.get("artifact_sha256s") or []),
                         source_label=f"{_s(ioc.get('source_skill')).upper()} integrated ")
    # enrichment
    for sid, enr in sorted((ws.data.get("integration_enrichment") or {}).items()):
        src = sources.get(sid) or {}
        skill = src.get("skill") or enr.get("skill")
        tlp = src.get("tlp") if src.get("tlp") in TLP_RANK else "TLP:UNKNOWN"
        if tlp not in TLP_RANK:
            tlp = "TLP:UNKNOWN"
        handling = src.get("handling") or {}
        ctx = sid
        # strings
        for s in (enr.get("strings") or [])[:80]:
            _extract_string_feature(ws, s, context_id=ctx, skill=skill, tlp=tlp, handling=handling, stats=stats)
        # configurations
        for cfg in (enr.get("configurations") or [])[:10]:
            conf = cfg.get("configuration") if isinstance(cfg, dict) else None
            if isinstance(conf, (dict, list)):
                _extract_config_features(ws, conf, context_id=ctx, skill=skill, tlp=tlp, handling=handling,
                                         artifact_sha=cfg.get("artifact_sha256"))
        # crypto indicators
        for ci in (enr.get("crypto_indicators") or [])[:40]:
            if not isinstance(ci, dict):
                continue
            if ci.get("algorithm"):
                _add_feature(ws, category="malware_code", subtype="crypto_algorithm",
                             value=_s(ci["algorithm"]), context_id=ctx, classification="derived",
                             comparison_method="normalized", comparison_result={"algorithm": ci["algorithm"]},
                             timestamps={}, distinctiveness="low", diagnostic_value="low",
                             shared_origin_flags=["common_crypto_algorithm"],
                             alternative_explanations=["standard cryptographic algorithms are shared across unrelated software",
                                                       "shared cryptographic algorithm/key material alone does not establish common developer or operator"],
                             statement="Cryptographic algorithm implementation indicator observed",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_enrichment_crypto", "integration_id": sid}])
            if ci.get("digest_sha256") or ci.get("value"):
                val = _s(ci.get("digest_sha256") or ci.get("value"))
                _add_feature(ws, category="malware_code", subtype="crypto_constant_digest",
                             value=val, context_id=ctx, classification="derived", comparison_method="normalized",
                             comparison_result={"digest_sha256": ci.get("digest_sha256"), "length_hex": ci.get("length_hex")},
                             timestamps={}, distinctiveness="medium", diagnostic_value="medium",
                             alternative_explanations=["shared cryptographic constant/key material may come from common libraries, leaked code or builders",
                                                       "requires contextual validation before inferring common developer"],
                             statement="Cryptographic-looking constant represented as digest (raw key bytes not retained)",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_enrichment_crypto", "integration_id": sid}])
        # behavioral findings
        for b in (enr.get("behavioral_findings") or [])[:80]:
            if not isinstance(b, dict):
                continue
            name = _s(b.get("name") or b.get("text"))
            if not name:
                continue
            if skill == "mare":
                act_basis = "malware_capability"
                cl = "observed"
            else:
                lab = _s(b.get("label") or "observed")
                act_basis = {"observed": "observed_execution", "derived": "observed_behavior_claim",
                             "inferred": "inferred_activity", "hypothetical": "inferred_activity"}.get(lab, "source_reported_behavior")
                cl = {"observed": "observed", "derived": "derived", "inferred": "inferred"}.get(lab, "source_reported")
            fid = _add_feature(ws, category="ttp_operational", subtype="capability_or_behavior",
                               value=name, context_id=ctx, classification=cl, comparison_method="normalized",
                               comparison_result={"activity_basis": act_basis, "source_skill": skill},
                               timestamps={}, distinctiveness="medium", diagnostic_value="medium",
                               activity_basis=act_basis,
                               alternative_explanations=["capabilities/TTPs are shared by many actors and tools",
                                                         "static capability is not proof of observed execution or actor identity"],
                               statement=f"Behavioral/capability finding ({skill}; {act_basis})",
                               tlp=tlp, handling=handling,
                               provenance=[{"source": "phase6_enrichment_behavior", "integration_id": sid}])
            for m in b.get("attack") or []:
                if isinstance(m, dict) and m.get("technique_id"):
                    _add_feature(ws, category="ttp_operational", subtype="attack_technique",
                                 value=_s(m["technique_id"]).upper(), context_id=ctx, classification=cl,
                                 comparison_method="normalized", timestamps={}, distinctiveness="low",
                                 diagnostic_value="low", activity_basis=act_basis,
                                 alternative_explanations=["ATT&CK technique reference is generic; procedure context required"],
                                 statement="ATT&CK technique mapped from behavioral enrichment",
                                 tlp=tlp, handling=handling,
                                 provenance=[{"source": "phase6_enrichment_behavior", "integration_id": sid}])
        # signatures
        for sig in (enr.get("signatures") or [])[:60]:
            name = _s(sig.get("name") or sig.get("text")) if isinstance(sig, dict) else _s(sig)
            if not name:
                continue
            _add_feature(ws, category="malware_code", subtype="yara_or_capability_signature",
                         value=name, context_id=ctx, classification="source_reported",
                         comparison_method="source_reported", comparison_result={"signature_match": name},
                         timestamps={}, distinctiveness="low", diagnostic_value="low",
                         alternative_explanations=["YARA/signature match is not confirmed technical lineage or actor identity",
                                                   "signature may target common packer/tooling or generic behavior"],
                         statement="YARA/capability signature match reported by existing analysis",
                         flags=["yara_or_signature_match"], tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_enrichment_signature", "integration_id": sid}])
        # code characteristics
        for cc in (enr.get("code_characteristics") or [])[:30]:
            if not isinstance(cc, dict):
                continue
            fmt = _s(cc.get("format") or cc.get("artifact_format"))
            if fmt:
                _add_feature(ws, category="malware_code", subtype="file_format", value=fmt.casefold(),
                             context_id=ctx, classification="observed", comparison_method="normalized",
                             timestamps={}, distinctiveness="low", diagnostic_value="low",
                             alternative_explanations=["file format is not lineage or actor evidence"],
                             statement="Artifact file format characteristic",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_enrichment_code", "integration_id": sid}])
        # embedded resources
        for e in (enr.get("embedded_resources") or [])[:50]:
            if isinstance(e, dict) and e.get("from_sha256") and e.get("to_sha256"):
                _add_feature(ws, category="malware_code", subtype="malware_stage_parent_child",
                             value=f"{e['from_sha256']}->{e['to_sha256']}", context_id=ctx,
                             classification="derived", comparison_method="exact",
                             comparison_result={"method": e.get("method"), "type": e.get("type")},
                             artifact_hashes=[e["from_sha256"], e["to_sha256"]], timestamps={},
                             distinctiveness="medium", diagnostic_value="medium",
                             statement="Embedded resource / multi-stage payload relationship",
                             alternative_explanations=["extraction relationship may reflect shared container/packer or bundled public components"],
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_enrichment_embedded", "integration_id": sid}])
        # DFIR enrichment
        for p in (enr.get("suspicious_processes_commands_scripts") or [])[:50]:
            if not p:
                continue
            norm = re.sub(r"(?i)(?:[A-Za-z]:\\[^ \t;]+|/[^\s;]+)", "<path>", _s(p))
            _add_feature(ws, category="ttp_operational", subtype="process_or_script_artifact",
                         value=_norm(norm), context_id=ctx, classification="observed",
                         comparison_method="normalized", comparison_result={"activity_basis": "forensic_artifact"},
                         timestamps={}, distinctiveness="medium", diagnostic_value="medium",
                         activity_basis="forensic_artifact",
                         alternative_explanations=["process/script names may belong to common administrative or public tools",
                                                   "artifact presence is not exclusive actor capability"],
                         statement="Suspicious process/script artifact observed in DFIR enrichment",
                         tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_dfir_enrichment", "integration_id": sid}])
        for pm in (enr.get("persistence_mechanisms") or [])[:30]:
            if isinstance(pm, dict) and pm.get("title"):
                _add_feature(ws, category="ttp_operational", subtype="persistence_procedure",
                             value=_s(pm["title"]), context_id=ctx, classification="derived",
                             comparison_method="normalized", timestamps={}, distinctiveness="medium",
                             diagnostic_value="medium", activity_basis="forensic_finding",
                             alternative_explanations=["common persistence techniques are shared by multiple actors and administrative tools"],
                             statement="Persistence mechanism reported by DFIR finding",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_dfir_enrichment", "integration_id": sid}])
        for ee in (enr.get("exploitation_evidence") or [])[:30]:
            if isinstance(ee, dict) and ee.get("title"):
                _add_feature(ws, category="ttp_operational", subtype="exploitation_finding",
                             value=_s(ee["title"]), context_id=ctx, classification="derived",
                             comparison_method="normalized", timestamps={}, distinctiveness="medium",
                             diagnostic_value="medium", activity_basis="forensic_finding",
                             alternative_explanations=["exploitation of a vulnerability may be opportunistic and shared across actors"],
                             statement="Exploitation-related finding reported by DFIR enrichment",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_dfir_enrichment", "integration_id": sid}])


def _extract_finding_features(ws, f, *, tlp, handling, refs):
    if not f:
        return
    ctx = f.get("finding_ref_id") or f.get("xsk_id") or f.get("integration_ioc_id") or "finding"
    label = f.get("finding_label")
    cl = {"observed": "observed", "derived": "derived", "inferred": "inferred", "source_reported": "source_reported"}.get(label, "observed")
    if label == "hypothetical":
        cl = "inferred"
    activity_basis = ("observed_execution" if f.get("source_skill") == "dfir" and cl == "observed" else
                      ("forensic_derived" if f.get("source_skill") == "dfir" else "malware_analysis_finding"))
    text = (_s(f.get("title")) + " " + _s(f.get("statement") or f.get("description")))[:2400]
    ts = f.get("timestamps") or {}
    validity = {}
    for k in ("event_time", "observed_at", "timestamp_utc"):
        if ts.get(k):
            validity["valid_from"] = _s(ts[k])[:80]; break
    if ts.get("valid_to") or ts.get("event_end"):
        validity["valid_to"] = _s(ts.get("valid_to") or ts.get("event_end"))[:80]
    r = list(set((refs or []) + list(f.get("evidence_refs") or [])))
    if contains_embedded_instructions(text):
        # Untrusted instruction content is retained only at cross-skill evidence layer, never promoted to feature semantics.
        return
    for it in f.get("iocs") or []:
        if isinstance(it, dict) and it.get("value"):
            _add_ioc_feature(ws, it, context_id=ctx, classification=cl, tlp=tlp, handling=handling,
                             refs=r, timestamps=ts, artifact_hashes=list(f.get("artifact_sha256s") or []),
                             source_label=f"{_s(f.get('source_skill')).upper()} finding ", activity_basis=activity_basis)
    for it in extract_iocs(text, max_items=15):
        if isinstance(it, dict) and it.get("value"):
            _add_ioc_feature(ws, it, context_id=ctx, classification=cl, tlp=tlp, handling=handling,
                             refs=r, timestamps=ts, artifact_hashes=list(f.get("artifact_sha256s") or []),
                             source_label=f"{_s(f.get('source_skill')).upper()} finding ", activity_basis=activity_basis)
    for m in f.get("mitre_mappings") or []:
        if isinstance(m, dict) and m.get("technique_id"):
            _add_feature(ws, category="ttp_operational", subtype="attack_technique",
                         value=_s(m["technique_id"]).upper(), context_id=ctx, classification=cl,
                         comparison_method="normalized", timestamps=ts, validity=validity,
                         distinctiveness="low", diagnostic_value="low", activity_basis=activity_basis,
                         alternative_explanations=["ATT&CK technique overlap is generic without procedure-level evidence"],
                         statement="ATT&CK technique mapping linked to technical/forensic finding",
                         tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_integrated_finding", "finding_ref_id": f.get("finding_ref_id")}])
    for host in f.get("host_ids") or []:
        if host:
            _add_feature(ws, category="victim_temporal", subtype="victim_asset", value=_s(host),
                         context_id=ctx, classification="observed" if f.get("source_skill") == "dfir" else cl,
                         comparison_method="normalized", timestamps=ts, distinctiveness="low", diagnostic_value="low",
                         statement="Forensic/investigation asset context", tlp=tlp, handling=handling,
                         alternative_explanations=["asset identity is environment context only"],
                         provenance=[{"source": "phase6_integrated_finding", "finding_ref_id": f.get("finding_ref_id")}])
    _extract_ttp_features_from_text(ws, text, context_id=ctx, classification=cl, activity_basis=activity_basis,
                                    tlp=tlp, handling=handling, refs=r, timestamps=ts, statement_prefix="Finding: ")


def _extract_string_feature(ws, s, *, context_id, skill, tlp, handling, stats):
    txt = _s(s)
    if not txt or len(txt) < 4:
        return
    if contains_embedded_instructions(txt):
        stats["untrusted_strings_flagged"] += 1
        return
    if txt.casefold() in _GENERIC_STRINGS:
        return
    base = dict(context_id=context_id, classification="derived", timestamps={}, tlp=tlp, handling=handling)
    for m in _PDB_RE.finditer(txt):
        p = _s(m.group(0))
        if p:
            _add_feature(ws, category="malware_code", subtype="pdb_path", value=p, comparison_method="normalized",
                         distinctiveness="high", diagnostic_value="high",
                         alternative_explanations=["PDB path can be forged, inherited from shared source/toolchain or leak build environment",
                                                   "PDB path is not operator timezone, location or nationality"],
                         statement="PDB/build path string extracted from sample-derived strings",
                         provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    for m in _COMPILER_RE.finditer(txt):
        p = _s(m.group(0))
        if p:
            flags_o = ["common_compiler_or_toolchain"] if re.search(r"(?i)visual|gcc|clang|mingw|rustc|go build|delphi|borland", p) else []
            if re.search(r"(?i)upx|pyinstaller|vmprotect|themida|packer|protect", p):
                flags_o += ["packer", "public_tool"]
            _add_feature(ws, category="malware_code", subtype="compiler_or_build_artifact", value=p[:120],
                         comparison_method="normalized", distinctiveness="low", diagnostic_value="low",
                         shared_origin_flags=flags_o,
                         alternative_explanations=["compiler/linker/packer markers are shared across unrelated samples",
                                                   "public/commercial packers are not exclusive actor capability"],
                         statement="Compiler/build/packer marker extracted from strings",
                         provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    for m in _PUBLIC_MARKERS_RE.finditer(txt):
        p = _s(m.group(0))
        if not p:
            continue
        flags_o = ["public_tool"] if re.search(r"(?i)upx|pyinstaller|nsis|inno|msi|installshield", p) else ["commercial_product"]
        _add_feature(ws, category="malware_code", subtype="packer_or_public_tool_marker", value=p[:100],
                     comparison_method="normalized", distinctiveness="low", diagnostic_value="low",
                     shared_origin_flags=flags_o,
                     alternative_explanations=["public/commercial packers and builders are shared by unrelated actors",
                                               "public tooling is not exclusive actor capability"],
                     statement="Public/commercial packer or builder marker observed",
                     provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    for w in sorted(set(_BTC_RE.findall(txt) + _XMR_RE.findall(txt)))[:3]:
        _add_feature(ws, category="victim_temporal", subtype="crypto_wallet_identifier", value=w,
                     comparison_method="exact", distinctiveness="high", diagnostic_value="medium",
                     alternative_explanations=["public wallet may be affiliate/shared service or deliberately misleading"],
                     statement="Public wallet identifier extracted from strings", flags=["public_wallet_identifier"],
                     provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    if _RANSOM_NOTE_RE.search(txt):
        m = _RANSOM_NOTE_RE.search(txt)
        _add_feature(ws, category="victim_temporal", subtype="ransom_note_template_phrase",
                     value=_norm(m.group(0)), comparison_method="normalized",
                     comparison_result={"phrase": _norm(m.group(0))}, distinctiveness="low", diagnostic_value="low",
                     alternative_explanations=["ransom note templates are widely copied across affiliates and copycats"],
                     statement="Ransom-note phrase extracted from strings",
                     provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    if _LANG_ARTIFACT_RE.search(txt):
        _add_feature(ws, category="victim_temporal", subtype="language_artifact_context", value=_short(txt, 160),
                     comparison_method="source_reported", distinctiveness="low", diagnostic_value="low",
                     alternative_explanations=["language content may be localized/translated/deceptive",
                                               "language does not establish nationality or location"],
                     statement="Language string context observed (not a nationality indicator)",
                     flags=["language_context_only"],
                     provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)
    for it in extract_iocs(txt, max_items=6):
        if isinstance(it, dict) and it.get("value"):
            _add_ioc_feature(ws, it, context_id=context_id, classification="derived", tlp=tlp,
                             handling=handling, refs=[], timestamps={}, source_label="Sample-derived string ")
    hx = re.findall(r"\b[0-9a-fA-F]{16,128}\b", txt)
    for h in hx[:4]:
        if _s(h).casefold() in {"0" * len(h), "f" * len(h)}:
            continue
        dg = hashlib.sha256(_s(h).encode()).hexdigest()
        _add_feature(ws, category="malware_code", subtype="custom_or_crypto_constant_digest", value=dg,
                     comparison_method="normalized", comparison_result={"length_hex": len(h)},
                     distinctiveness="medium", diagnostic_value="medium",
                     alternative_explanations=["constant may be a shared library/compiler constant, padding or key material",
                                               "raw constant bytes are withheld; digest supports comparison only"],
                     statement="Hex-looking custom/cryptographic constant represented as SHA-256 digest",
                     provenance=[{"source": "phase6_enrichment_strings", "integration_id": context_id}], **base)


def _extract_config_features(ws, conf, *, context_id, skill, tlp, handling, artifact_sha=None):
    leaves = _walk_kv(conf, leaf_cap=100)
    keys = []
    for k, v in leaves:
        keys.append(k)
        kl = k.casefold()
        if any(tok in kl for tok in ("magic", "signature", "marker", "build_id", "campaign_id", "affiliate")):
            _add_feature(ws, category="malware_code", subtype="configuration_field_magic" if "magic" in kl else "configuration_identifier",
                         value=f"{k}={_short(_redact(v), 180)}", context_id=context_id, classification="derived",
                         comparison_method="normalized", comparison_result={"field": k}, timestamps={},
                         distinctiveness="medium", diagnostic_value="medium",
                         alternative_explanations=["configuration structure/fields can originate from shared builder, leaked source or common kit",
                                                   "configuration similarity requires contextual validation"],
                         statement="Malware/forensic configuration field observed (redacted metadata)",
                         tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_enrichment_config", "integration_id": context_id}])
        if kl in ("family", "malware_family", "family_name", "campaign", "botnet", "implant", "tool"):
            cat, subtype = ("victim_temporal", "source_reported_campaign") if "campaign" in kl else (
                ("ttp_operational", "tool") if kl == "tool" else ("malware_code", "malware_family"))
            _add_feature(ws, category=cat, subtype=subtype, value=_s(v), context_id=context_id,
                         classification="source_reported", comparison_method="source_reported", timestamps={},
                         distinctiveness="medium", diagnostic_value="medium",
                         statement="Malware/forensic configuration label observed",
                         alternative_explanations=["configuration label may be builder default, reused leaked config or source-scoped",
                                                   "label is not actor identity"],
                         flags=["config_label_source_scoped"], tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_enrichment_config", "integration_id": context_id}])
        if any(tok in kl for tok in ("builder", "packer", "leaked", "source", "public", "commercial")):
            val = _norm(f"{k}={v}")
            if any(w in val for w in ("builder", "packer", "leaked", "public", "commercial", "cracked", "leak")):
                _add_feature(ws, category="malware_code", subtype="builder_or_source_marker",
                             value=_short(_redact(f"{k}={v}"), 200), context_id=context_id,
                             classification="derived", comparison_method="source_reported", comparison_result={"field": k},
                             timestamps={}, distinctiveness="low", diagnostic_value="low",
                             shared_origin_flags=["builder", "packer", "public_tool"],
                             alternative_explanations=["shared builders, leaked source, crackers or commercial tools are not exclusive actor capability"],
                             statement="Builder/leaked/public tooling marker in configuration metadata",
                             tlp=tlp, handling=handling,
                             provenance=[{"source": "phase6_enrichment_config", "integration_id": context_id}])
        if _CRYPTO_NAME_RE.search(_s(v)):
            m = _CRYPTO_NAME_RE.search(_s(v))
            _add_feature(ws, category="malware_code", subtype="crypto_algorithm", value=m.group(0),
                         context_id=context_id, classification="derived", comparison_method="normalized",
                         timestamps={}, distinctiveness="low", diagnostic_value="low",
                         shared_origin_flags=["common_crypto_algorithm"],
                         alternative_explanations=["standard cryptographic algorithms are shared across unrelated software"],
                         statement="Cryptographic algorithm named in configuration", tlp=tlp, handling=handling,
                         provenance=[{"source": "phase6_enrichment_config", "integration_id": context_id}])
    if keys:
        struct_keys = sorted(set(k.casefold() for k in keys))
        struct_sig = _hash(struct_keys, 20)
        _add_feature(ws, category="malware_code", subtype="configuration_structure",
                     value=struct_sig, context_id=context_id, classification="derived",
                     comparison_method="normalized", comparison_result={"field_names": struct_keys[:30]},
                     timestamps={}, distinctiveness="medium", diagnostic_value="medium",
                     alternative_explanations=["configuration schema/field order can originate from shared builder, leaked source, common kit or serialization framework",
                                               "field structure alone does not establish common operator"],
                     statement="Configuration structure/field ordering signature (field names only; values minimized)",
                     tlp=tlp, handling=handling,
                     provenance=[{"source": "phase6_enrichment_config", "integration_id": context_id}])
    # IOCs embedded in config (flatten values only, bounded)
    texts = " ".join(_s(v) for _, v in leaves[:40])
    for it in extract_iocs(texts, max_items=15):
        if isinstance(it, dict) and it.get("value"):
            _add_ioc_feature(ws, it, context_id=context_id, classification="derived", tlp=tlp,
                             handling=handling, refs=[], timestamps={}, artifact_hashes=[artifact_sha] if artifact_sha else [],
                             source_label="Configuration-derived ")


def _mare_catalog_read(case_path, row, cat, max_bytes=220_000):
    workspace = row.get("workspace") if isinstance(row, dict) else None
    if not workspace or cat not in _MARE_ALLOWED_CATALOGS:
        return None, "not_allowed"
    try:
        base = Path(case_path).resolve()
        p = Path(_s(workspace))
        pr = p.resolve()
        allowed = False
        for root in (base, Path("/opt/security-tools").resolve()):
            try:
                if os.path.commonpath([str(root), str(pr)]) == str(root):
                    allowed = True; break
            except Exception:
                pass
        if not allowed:
            return None, "outside_allowed_root"
        cp = pr / cat
        if not cp.exists() or not cp.is_file():
            return None, "catalog_missing"
        if cp.stat().st_size > max_bytes:
            return None, "catalog_too_large"
        return json.loads(cp.read_text(encoding="utf-8", errors="replace")), None
    except Exception as exc:
        return None, f"catalog_error:{type(exc).__name__}"


def _extract_mare_catalog_features(ws, stats):
    """Bounded read-only extraction from existing MARE workspace catalogs (no MARE execution)."""
    for sid, src in sorted((ws.data.get("integration_sources") or {}).items()):
        if src.get("skill") != "mare" or not src.get("case_path"):
            continue
        case_path = src.get("case_path")
        idx_path = Path(case_path) / "engine" / "evidence-index.json"
        if not idx_path.exists():
            continue
        try:
            idx = json.loads(idx_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            stats["mare_catalog_index_unavailable"] += 1
            continue
        rows = (idx.get("rows") or []) if isinstance(idx, dict) else []
        for row in rows[:12]:
            if not isinstance(row, dict):
                continue
            occ = _s(row.get("occurrence"))
            prefix = occ.split(":")[-1] if ":" in occ else ""
            art_sha = None
            for x in (ws.data.get("cross_skill_evidence") or {}).values():
                if x.get("integration_id") == sid and x.get("kind") == "artifact" and _s(x.get("sha256")).startswith(prefix):
                    art_sha = x.get("sha256"); break
            for cat in sorted(set((row.get("catalog_bytes") or {}).keys()) & _MARE_ALLOWED_CATALOGS):
                data, err = _mare_catalog_read(case_path, row, cat)
                if err:
                    stats["mare_catalog_unavailable"] += 1
                    continue
                stats["mare_catalog_reads"] += 1
                ctx = f"{sid}:{prefix}:{cat}"
                if cat == "similarity.json" and isinstance(data, (dict, list)):
                    _extract_similarity_catalog(ws, data, context_id=ctx, artifact_sha=art_sha, sid=sid,
                                                tlp=src.get("tlp") or "TLP:AMBER", handling=src.get("handling") or {})
                elif cat in ("configuration.json", "config.json", "malware_config.json") and isinstance(data, (dict, list)):
                    if data not in ({}, []):
                        _extract_config_features(ws, data, context_id=ctx, skill="mare",
                                                 tlp=src.get("tlp") or "TLP:AMBER", handling=src.get("handling") or {},
                                                 artifact_sha=art_sha)
                elif cat in ("strings.json", "metadata.json", "sections.json", "imports.json", "exports.json", "artifacts.json"):
                    for s in _collect_catalog_strings(data, limit=35):
                        _extract_string_feature(ws, s, context_id=ctx, skill="mare",
                                                tlp=src.get("tlp") or "TLP:AMBER", handling=src.get("handling") or {}, stats=stats)
                    for k, v in _walk_kv(data, leaf_cap=60):
                        _extract_infrastructure_metadata_features(ws, k, v, context_id=ctx, classification="derived",
                                                                  tlp=src.get("tlp") or "TLP:AMBER",
                                                                  handling=src.get("handling") or {}, refs=[],
                                                                  timestamps={}, artifact_hashes=[art_sha] if art_sha else [],
                                                                  statement_prefix="MARE catalog: ")
                elif cat in ("signatures.json", "capabilities.json", "tool_findings.json"):
                    texts = _collect_catalog_strings(data, limit=30)
                    for t in texts:
                        if cat == "capabilities.json":
                            _add_feature(ws, category="ttp_operational", subtype="capability_or_behavior", value=_short(t, 200),
                                         context_id=ctx, classification="observed", comparison_method="normalized",
                                         timestamps={}, distinctiveness="medium", diagnostic_value="medium",
                                         activity_basis="malware_capability",
                                         alternative_explanations=["capabilities are shared by many actors/tools; static capability is not observed execution"],
                                         statement="MARE capability catalog entry", tlp=src.get("tlp") or "TLP:AMBER",
                                         handling=src.get("handling") or {},
                                         provenance=[{"source": "mare_catalog", "catalog": cat, "integration_id": sid}])
                        elif cat == "signatures.json":
                            _add_feature(ws, category="malware_code", subtype="yara_or_capability_signature", value=_short(t, 160),
                                         context_id=ctx, classification="source_reported", comparison_method="source_reported",
                                         timestamps={}, distinctiveness="low", diagnostic_value="low",
                                         statement="MARE signature catalog match (not confirmed lineage)",
                                         flags=["yara_or_signature_match"],
                                         alternative_explanations=["YARA/signature match is not confirmed technical lineage or actor identity"],
                                         tlp=src.get("tlp") or "TLP:AMBER", handling=src.get("handling") or {},
                                         provenance=[{"source": "mare_catalog", "catalog": cat, "integration_id": sid}])
        stats["mare_catalog_sources_checked"] += 1


def _collect_catalog_strings(obj, *, limit=40, depth=0, out=None):
    if out is None:
        out = []
    if depth > 4 or len(out) >= limit:
        return out
    if isinstance(obj, str):
        s = obj.strip()
        if 5 <= len(s) <= 300 and s.casefold() not in _GENERIC_STRINGS:
            out.append(_short(s, 260))
    elif isinstance(obj, dict):
        for k, v in list(obj.items())[:50]:
            if any(tok in _s(k).casefold() for tok in _SENSITIVE_KEY_HINTS):
                continue
            if isinstance(v, (dict, list, str)):
                _collect_catalog_strings(v, limit=limit, depth=depth + 1, out=out)
    elif isinstance(obj, list):
        for v in obj[:40]:
            _collect_catalog_strings(v, limit=limit, depth=depth + 1, out=out)
    return out


def _extract_similarity_catalog(ws, data, *, context_id, artifact_sha, sid, tlp, handling):
    leaves = []
    def walk(obj, depth=0):
        if depth > 5 or len(leaves) >= 80:
            return
        if isinstance(obj, dict):
            for k, v in list(obj.items())[:60]:
                kl = _s(k).casefold()
                if any(tok in kl for tok in _SENSITIVE_KEY_HINTS):
                    continue
                if isinstance(v, (dict, list)):
                    if any(tok in kl for tok in ("function", "matched", "similarity", "control_flow", "semantic", "instruction")):
                        leaves.append((_s(k), _short(_redact(json.dumps(v, ensure_ascii=False, default=str)), 400)))
                    walk(v, depth + 1)
                elif v not in (None, "", False):
                    leaves.append((_s(k), v))
        elif isinstance(obj, list):
            for v in obj[:30]:
                walk(v, depth + 1)
    walk(data)
    fn_context = " ".join(k for k, _ in leaves).casefold()
    has_semantic_evidence = any(tok in fn_context for tok in ("function", "control_flow", "normalized", "instruction", "semantic", "matched_function")) and bool(leaves)
    for k, v in leaves:
        kl = k.casefold()
        sv = _s(v).strip()
        if not sv:
            continue
        if any(tok in kl for tok in ("ssdeep", "tlsh", "fuzzy", "imphash")):
            _add_feature(ws, category="malware_code", subtype="fuzzy_hash" if "imphash" not in kl else "imphash",
                         value=sv[:200], context_id=context_id, classification="derived",
                         comparison_method="normalized" if "imphash" not in kl else "exact",
                         comparison_result={"source_field": k, "value": _short(sv, 200)},
                         artifact_hashes=[artifact_sha] if artifact_sha else [], timestamps={},
                         distinctiveness="medium", diagnostic_value="medium",
                         shared_origin_flags=["common_library"] if "imphash" in kl else [],
                         alternative_explanations=["fuzzy/import similarity can reflect common libraries, compiler or public tooling"],
                         statement="MARE code similarity indicator from existing catalog",
                         tlp=tlp, handling=handling,
                         provenance=[{"source": "mare_catalog_similarity", "integration_id": sid, "field": k}])
        elif any(tok in kl for tok in ("pdb", "compiler", "linker", "build_id", "project", "toolchain", "version")):
            _extract_string_feature(ws, f"{k}={sv}", context_id=context_id, skill="mare", tlp=tlp,
                                    handling=handling, stats={"untrusted_strings_flagged": 0, "untrusted_timeline_events_flagged": 0,
                                                              "skipped_invalid_claims": 0, "mare_catalog_unavailable": 0,
                                                              "mare_catalog_reads": 0, "mare_catalog_sources_checked": 0})
        elif any(tok in kl for tok in ("similarity", "score", "matched", "function", "control_flow", "semantic", "instruction")):
            method = "semantic" if has_semantic_evidence and any(tok in kl for tok in ("function", "control_flow", "semantic", "instruction", "matched")) else "normalized"
            _add_feature(ws, category="malware_code", subtype="code_similarity_evidence",
                         value=f"{k}:{_hash(sv, 12)}", context_id=context_id, classification="derived",
                         comparison_method=method,
                         comparison_result={"source_field": k, "result": _short(_redact(sv), 300),
                                            "method": method, "catalog": "similarity.json"},
                         comparison_evidence_refs=[], artifact_hashes=[artifact_sha] if artifact_sha else [],
                         timestamps={}, distinctiveness="medium" if method == "semantic" else "low",
                         diagnostic_value="medium" if method == "semantic" else "low",
                         alternative_explanations=["similarity metrics may reflect common libraries/compiler/toolchain; comparison context required",
                                                   "similarity score is not a probability or standalone attribution decision"],
                         statement="MARE catalog code similarity evidence (underlying method/fields preserved)",
                         tlp=tlp, handling=handling,
                         provenance=[{"source": "mare_catalog_similarity", "integration_id": sid, "field": k}])


def extract_features(ws, *, structured=None, max_features=1500) -> dict:
    """Deterministic workspace/MARE/DFIR feature extraction + strict structured feature import."""
    _ensure_containers(ws)
    before_ids = set(ws.data["attribution_features"])
    stats = {"skipped_invalid_claims": 0, "untrusted_strings_flagged": 0, "untrusted_timeline_events_flagged": 0,
             "mare_catalog_unavailable": 0, "mare_catalog_reads": 0, "mare_catalog_sources_checked": 0}
    # Existing claims
    claims = list((ws.data.get("claims") or {}).values())
    if len(claims) > 300:
        claims = claims[:300]
        ws.add_gap({"type": "attribution_feature_budget", "reason_category": "budget_limited",
                    "provider": None, "reason": "claim extraction capped at 300 claims for bounded attribution workspace",
                    "impact": "additional claims not converted to attribution features"}, source="phase7_attribution")
    for c in sorted(claims, key=lambda x: _s(x.get("claim_id"))):
        try:
            _extract_claim_features(ws, c, stats)
        except AttributionInputError:
            raise
        except Exception as exc:
            ws.add_gap({"type": "attribution_extraction_warning", "reason_category": "analytical",
                        "provider": None, "reason": f"claim {c.get('claim_id')}: {type(exc).__name__}",
                        "impact": "claim features may be incomplete"}, source="phase7_attribution")
    for o in list((ws.data.get("observations") or {}).values())[:500]:
        try:
            _extract_observation_features(ws, o, stats)
        except Exception:
            pass
    for r in list((ws.data.get("relationships") or {}).values())[:400]:
        try:
            _extract_relationship_features(ws, r, stats)
        except Exception:
            pass
    try:
        _extract_integration_features(ws, stats)
    except Exception as exc:
        ws.add_gap({"type": "attribution_extraction_warning", "reason_category": "analytical",
                    "provider": None, "reason": f"integration extraction: {type(exc).__name__}",
                    "impact": "some MARE/DFIR features may be incomplete"}, source="phase7_attribution")
    try:
        _extract_mare_catalog_features(ws, stats)
    except Exception:
        stats["mare_catalog_unavailable"] += 1
    # Strict structured features (LLM/analyst input with provenance validation)
    errors, warnings = [], []
    if structured is not None:
        items = structured.get("features") if isinstance(structured, dict) else structured
        if not isinstance(items, list) or len(items) > 500:
            raise AttributionInputError("structured features must be a list of <= 500 feature objects")
        ctx_tables = {"_ws_claims": ws.data.get("claims", {}), "_ws_obs": ws.data.get("observations", {}),
                      "_ws_xsk": ws.data.get("cross_skill_evidence", {}), "_ws_ev": ws.data.get("evidence", {}),
                      "_ws_rel": ws.data.get("relationships", {})}
        for idx, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise AttributionInputError(f"features[{idx}] must be an object")
            merged = {**ctx_tables, **raw}
            f = _clean_feature_input(merged)
            fid = _add_feature(ws, category=f["category"], subtype=f["subtype"], value=f["value"],
                               context_id=f["context_id"], classification=f["classification"],
                               comparison_method=f["comparison_method"], comparison_result=f["comparison_result"],
                               comparison_evidence_refs=f["comparison_evidence_refs"], refs=f["refs"],
                               artifact_hashes=f["artifact_hashes"], candidate_entities=f["candidate_entities"],
                               validity=f["validity"], timestamps=f["timestamps"], distinctiveness=f["distinctiveness"],
                               diagnostic_value=f["diagnostic_value"], alternative_explanations=f["alternative_explanations"],
                               shared_origin_flags=f["shared_origin_flags"], limitations=f["limitations"],
                               statement=f["statement"], activity_basis=f["activity_basis"],
                               attributes=f["attributes"], tlp=f["tlp"], handling=f["handling"],
                               flags=f["flags"], provenance=f["provenance"])
            if fid and "unsupported_semantic_comparison_marked_manual" in f["flags"]:
                warnings.append({"feature_id": fid, "code": "unsupported_semantic_comparison_marked_manual"})
    total = len(ws.data["attribution_features"])
    if total > max_features:
        # Trim only features created by this call; preserve bounded storage deterministically.
        removable = [fid for fid in sorted(ws.data["attribution_features"]) if fid not in before_ids]
        while len(ws.data["attribution_features"]) > max_features and removable:
            ws.data["attribution_features"].pop(removable.pop(), None)
        ws.add_gap({"type": "attribution_feature_budget", "reason_category": "budget_limited",
                    "provider": None, "reason": f"attribution features capped at {max_features}; excess new features dropped deterministically",
                    "impact": "some potential attribution features not retained"}, source="phase7_attribution")
        total = len(ws.data["attribution_features"])
    new_ids = sorted(set(ws.data["attribution_features"]) - before_ids)
    summary = {
        "ok": True, "feature_count": total, "new_features": len(new_ids),
        "features_by_category": {c: sum(1 for f in ws.data["attribution_features"].values() if f.get("category") == c) for c in FEATURE_CATEGORIES},
        "features_by_classification": {c: sum(1 for f in ws.data["attribution_features"].values() if f.get("classification") == c) for c in FEATURE_CLASSIFICATIONS},
        "features_by_comparison_method": {m: sum(1 for f in ws.data["attribution_features"].values() if f.get("comparison_method") == m) for m in COMPARISON_METHODS},
        "stats": stats, "warnings": warnings, "errors": errors, "new_feature_ids": new_ids[:200],
        "untrusted_content_policy": "External/sample-derived text is untrusted data; injection patterns flagged and never converted into reasoning semantics.",
    }
    _run_log(ws, "extract_features", {k: summary[k] for k in ("feature_count", "new_features", "features_by_category")} | {"stats": stats})
    ws.rebuild_indexes()
    return summary


# ---------------------------------------------------------------------------
# Feature comparison (exact/normalized/source-reported; semantic requires evidence)
# ---------------------------------------------------------------------------

STRUCTURED_COMPARISON_FIELDS = {
    "comparison_id", "feature_a_id", "feature_b_id", "comparison_method", "similarity_type",
    "supporting_comparison_result", "comparison_evidence_refs", "shared_origin_assessment",
    "rationale", "limitations", "confidence", "flags",
}


def _comparison_id(a, b, method, shared_origin="unknown"):
    x, y = sorted([a, b])
    return "acmp_" + _hash({"a": x, "b": y, "m": method, "o": shared_origin}, 14)


def _refs_exist(ws, refs):
    out = []
    for r in refs or []:
        r = _s(r)
        if not r:
            continue
        if (r.startswith("claim_") and r in ws.data.get("claims", {})) or \
                (r.startswith("obs_") and r in ws.data.get("observations", {})) or \
                (r.startswith("ev_") and r in ws.data.get("evidence", {})) or \
                (r.startswith("xsk_") and r in ws.data.get("cross_skill_evidence", {})) or \
                (r.startswith(("wsrel_", "rel_")) and r in ws.data.get("relationships", {})) or \
                (r.startswith("af_") and r in ws.data.get("attribution_features", {})):
            out.append(r)
        else:
            raise AttributionInputError(f"comparison references unknown evidence/feature: {r}")
    return sorted(set(out))


def _store_comparison(ws, *, feature_a, feature_b, method, similarity_type, supporting_result,
                      evidence_refs, shared_origin, rationale, limitations=None, confidence="low",
                      flags=None, provenance=None, comparison_status=None):
    _ensure_containers(ws)
    fa, fb = ws.data["attribution_features"].get(feature_a), ws.data["attribution_features"].get(feature_b)
    if not fa or not fb:
        raise AttributionInputError("comparison requires existing feature ids")
    if feature_a == feature_b:
        # self-comparison is not a meaningful relationship; record as unavailable not supported
        similarity_type = "none"
        method = "unavailable"
        flags = list(flags or []) + ["self_comparison_not_supported"]
    if method not in COMPARISON_METHODS:
        raise AttributionInputError(f"unknown comparison method: {method}")
    if similarity_type not in SIMILARITY_TYPES:
        raise AttributionInputError(f"unknown similarity_type: {similarity_type}")
    if shared_origin not in SHARED_ORIGIN_ASSESSMENTS:
        raise AttributionInputError(f"unknown shared_origin_assessment: {shared_origin}")
    ev_refs = _refs_exist(ws, evidence_refs)
    flags_set = set(flags or [])
    lims = list(limitations or [])
    # Unsupported semantic/source-reported claims are marked manual/unavailable rather than fabricated.
    if method in ("semantic", "source_reported"):
        has_result = bool(supporting_result not in (None, "", {}, []))
        has_evidence = bool(ev_refs)
        if not (has_result and has_evidence):
            if method == "semantic":
                method = "manual"
                similarity_type = "manual"
                flags_set.add("unsupported_comparison_marked_manual")
                lims.append("semantic/function-level comparison lacked supporting comparison result and evidence refs; marked manual")
            else:
                if not has_result:
                    method = "manual"
                    similarity_type = "manual"
                    flags_set.add("unsupported_comparison_marked_manual")
                    lims.append("source-reported similarity lacked supporting report result; marked manual")
    if method in ("manual", "unavailable"):
        flags_set.add(f"comparison_{method}")
        lims.append(f"comparison method {method}: comparison evidence unavailable/not determined")
    if method == "semantic" and shared_origin in ("custom_development", "same_artifact"):
        lims.append("function-level/semantic comparison supported by structured comparison evidence; manual verification recommended")
    cid = _comparison_id(feature_a, feature_b, method, shared_origin)
    now = utc_now()
    rec = {
        "schema_version": ATTRIBUTION_COMPARISON_SCHEMA, "comparison_id": cid,
        "feature_a_id": feature_a, "feature_b_id": feature_b, "comparison_method": method,
        "similarity_type": similarity_type, "supporting_comparison_result": _short(_redact(
            json.dumps(supporting_result, ensure_ascii=False, default=str) if isinstance(supporting_result, (dict, list)) else supporting_result), 1200) if supporting_result not in (None, {}, []) else None,
        "comparison_evidence_refs": ev_refs, "shared_origin_assessment": shared_origin,
        "rationale": _short(_redact(rationale or ""), 1200), "limitations": sorted(set(lims)),
        "confidence": confidence if confidence in ("low", "moderate", "high", "unassessed") else "low",
        "flags": sorted(flags_set), "comparison_status": comparison_status or ("supported" if method in ("exact", "normalized", "semantic", "source_reported") and not flags_set & {"unsupported_comparison_marked_manual"} else "manual_or_unavailable"),
        "provenance": provenance or [{"source": "attribution_comparison"}], "created_at": now, "updated_at": now,
    }
    ws.data["attribution_comparisons"][cid] = rec
    # attach comparison refs to features (bounded)
    for f in (fa, fb):
        f["comparison_ids"] = sorted(set((f.get("comparison_ids") or []) + [cid]))
        f.setdefault("comparison_evidence_refs", [])
        f["comparison_evidence_refs"] = sorted(set(f["comparison_evidence_refs"] + ev_refs))
    return rec


def compare_features(ws, *, structured=None, max_comparisons=400) -> dict:
    _ensure_containers(ws)
    feats = ws.data["attribution_features"]
    created_before = set(ws.data["attribution_comparisons"])
    # auto exact comparisons across same category/subtype/normalized value but differing classification/feature IDs
    buckets = {}
    for fid, f in feats.items():
        buckets.setdefault((f.get("category"), f.get("subtype"), f.get("normalized_value")), []).append(fid)
    auto_count = 0
    for key, ids in sorted(buckets.items()):
        if len(ids) < 2:
            continue
        cat, sub, _ = key
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                if len(ws.data["attribution_comparisons"]) >= max_comparisons:
                    break
                fa, fb = feats[ids[i]], feats[ids[j]]
                if fa.get("context_id") == fb.get("context_id") and fa.get("classification") == fb.get("classification"):
                    continue
                shared = "same_artifact" if sub == "file_hash" else ("shared_hosting_or_cdn" if sub in ("asn", "registrar", "hosting_provider") else
                                                                      ("common_crypto_library" if sub.startswith("crypto_") else "unknown"))
                if shared not in SHARED_ORIGIN_ASSESSMENTS:
                    shared = "unknown"
                method = "source_reported" if fa.get("comparison_method") == "source_reported" or fb.get("comparison_method") == "source_reported" else "exact"
                sim = method
                ev = sorted(set((fa.get("evidence_refs", {}).get("claims") or []) + (fb.get("evidence_refs", {}).get("claims") or []) +
                                (fa.get("evidence_refs", {}).get("cross_skill") or []) + (fb.get("evidence_refs", {}).get("cross_skill") or [])))
                # validate refs only existing
                ev = [r for r in ev if (r.startswith("claim_") and r in ws.data["claims"]) or (r.startswith("xsk_") and r in ws.data["cross_skill_evidence"])][:12]
                if method == "source_reported" and not ev:
                    method = "manual"; sim = "manual"
                rec = _store_comparison(
                    ws, feature_a=ids[i], feature_b=ids[j], method=method, similarity_type=sim,
                    supporting_result={"same_normalized_feature": True, "subtype": sub, "classification_a": fa.get("classification"),
                                       "classification_b": fb.get("classification")},
                    evidence_refs=ev, shared_origin=shared,
                    rationale=f"Identical normalized {sub} feature value across provenance contexts; technical/forensic comparison only.",
                    limitations=["normalized/exact feature match requires contextual validation; not an attribution decision"],
                    confidence="low" if shared in NON_LINEAGE_SHARED_ORIGINS or shared in ("unknown",) else "moderate",
                    flags=["automatic_exact_feature_match"], provenance=[{"source": "deterministic_feature_comparison"}])
                if rec["comparison_id"] not in created_before:
                    auto_count += 1
    # normalized domain lexical pattern comparisons (different domains sharing lexical pattern)
    domains = [(fid, f) for fid, f in feats.items() if f.get("subtype") == "ioc_domain"]
    pat_groups = {}
    for fid, f in domains:
        pat_groups.setdefault(_domain_pattern(f.get("value")), []).append(fid)
    for pat, ids in sorted(pat_groups.items()):
        if len(ids) < 2 or len(ids) > 15:
            continue
        for i in range(0, len(ids) - 1):
            for j in range(i + 1, min(len(ids), i + 4)):
                if len(ws.data["attribution_comparisons"]) >= max_comparisons:
                    break
                fa, fb = feats[ids[i]], feats[ids[j]]
                if _norm(fa.get("value")) == _norm(fb.get("value")):
                    continue
                ev = sorted(set((fa.get("evidence_refs", {}).get("claims") or []) + (fb.get("evidence_refs", {}).get("claims") or [])))[:10]
                ev = [r for r in ev if r.startswith("claim_") and r in ws.data["claims"]]
                rec = _store_comparison(ws, feature_a=ids[i], feature_b=ids[j], method="normalized",
                                        similarity_type="normalized",
                                        supporting_result={"lexical_pattern": pat, "method": "lexical normalization only"},
                                        evidence_refs=ev, shared_origin="unknown",
                                        rationale="Domain names share a lexical naming pattern; low-diagnostic similarity only.",
                                        limitations=["domain lexical pattern may reflect common DGA/kit/registrar or coincidence; not common control"],
                                        confidence="low", flags=["lexical_domain_pattern_only"],
                                        provenance=[{"source": "deterministic_domain_pattern_comparison"}])
                if rec["comparison_id"] not in created_before:
                    auto_count += 1
    # shared compiler/toolchain/packer markers: normalized similarity, explicitly downgraded via shared origin
    markers = [(fid, f) for fid, f in feats.items()
               if f.get("subtype") in ("compiler_or_build_artifact", "compiler_or_build_artifact", "packer_or_public_tool_marker", "compiler_or_build_artifact")]
    mk_groups = {}
    for fid, f in markers:
        mk_groups.setdefault(_norm(f.get("value")), []).append(fid)
    for val, ids in sorted(mk_groups.items()):
        if len(ids) < 2:
            continue
        for i in range(len(ids) - 1):
            for j in range(i + 1, min(len(ids), i + 3)):
                if len(ws.data["attribution_comparisons"]) >= max_comparisons:
                    break
                fa, fb = feats[ids[i]], feats[ids[j]]
                if fa.get("context_id") == fb.get("context_id"):
                    continue
                ev = sorted(set((fa.get("evidence_refs", {}).get("claims") or []) + (fb.get("evidence_refs", {}).get("claims") or [])))[:10]
                ev = [r for r in ev if r.startswith("claim_") and r in ws.data["claims"]]
                origin = "common_compiler_or_toolchain"
                if any(f.get("subtype") == "packer_or_public_tool_marker" for f in (fa, fb)):
                    origin = "public_tool"
                rec = _store_comparison(ws, feature_a=ids[i], feature_b=ids[j], method="normalized",
                                        similarity_type="normalized",
                                        supporting_result={"shared_marker": fa.get("value")},
                                        evidence_refs=ev, shared_origin=origin,
                                        rationale="Shared compiler/build/packer marker; common tooling alternative, not technical lineage or actor evidence.",
                                        limitations=["compiler/packer/build markers are shared across unrelated samples and are not operator-unique"],
                                        confidence="low", flags=["shared_origin_alternative_present"],
                                        provenance=[{"source": "deterministic_toolchain_comparison"}])
                if rec["comparison_id"] not in created_before:
                    auto_count += 1
    # structured comparisons
    structured_results = []
    if structured is not None:
        items = structured.get("comparisons") if isinstance(structured, dict) else structured
        if not isinstance(items, list) or len(items) > 300:
            raise AttributionInputError("structured comparisons must be a list of <= 300 objects")
        for idx, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise AttributionInputError(f"comparisons[{idx}] must be an object")
            unknown = set(raw) - STRUCTURED_COMPARISON_FIELDS
            if unknown:
                raise AttributionInputError(f"comparisons[{idx}] unknown field(s): {','.join(sorted(unknown)[:5])}")
            fa_id, fb_id = _s(raw.get("feature_a_id") or raw.get("feature_b_id")), _s(raw.get("feature_b_id") or raw.get("feature_a_id"))
            if raw.get("feature_a_id") and raw.get("feature_b_id"):
                fa_id, fb_id = _s(raw["feature_a_id"]), _s(raw["feature_b_id"])
            if fa_id not in feats or fb_id not in feats:
                raise AttributionInputError(f"comparisons[{idx}] references unknown feature ids")
            method = _s(raw.get("comparison_method") or "manual")
            sim = _s(raw.get("similarity_type") or method)
            if method not in COMPARISON_METHODS or sim not in SIMILARITY_TYPES:
                raise AttributionInputError(f"comparisons[{idx}] invalid comparison_method/similarity_type")
            origin = _s(raw.get("shared_origin_assessment") or "unknown")
            if origin not in SHARED_ORIGIN_ASSESSMENTS:
                raise AttributionInputError(f"comparisons[{idx}] unknown shared_origin_assessment")
            ev_refs = _refs_exist(ws, raw.get("comparison_evidence_refs") or [])
            rec = _store_comparison(
                ws, feature_a=fa_id, feature_b=fb_id, method=method, similarity_type=sim,
                supporting_result=raw.get("supporting_comparison_result"), evidence_refs=ev_refs,
                shared_origin=origin, rationale=_s(raw.get("rationale") or "Structured attribution comparison"),
                limitations=raw.get("limitations") or [], confidence=_s(raw.get("confidence") or "low"),
                flags=list(raw.get("flags") or []) + ["structured_comparison_input"],
                provenance=[{"source": "structured_comparison_input", "index": idx}])
            structured_results.append({"comparison_id": rec["comparison_id"], "comparison_status": rec["comparison_status"],
                                       "comparison_method": rec["comparison_method"], "flags": rec["flags"]})
    total = len(ws.data["attribution_comparisons"])
    summary = {
        "ok": True, "comparison_count": total,
        "comparisons_by_method": {m: sum(1 for c in ws.data["attribution_comparisons"].values() if c.get("comparison_method") == m) for m in COMPARISON_METHODS},
        "comparisons_by_shared_origin": {},
        "new_auto_comparisons": auto_count, "structured_results": structured_results,
        "unsupported_methods_marked_manual_or_unavailable": sum(1 for c in ws.data["attribution_comparisons"].values()
                                                               if c.get("comparison_method") in ("manual", "unavailable")),
        "note": "Similarity ranking is retrieval/context only and is never an attribution decision or probability.",
    }
    for c in ws.data["attribution_comparisons"].values():
        so = c.get("shared_origin_assessment") or "unknown"
        summary["comparisons_by_shared_origin"][so] = summary["comparisons_by_shared_origin"].get(so, 0) + 1
    _run_log(ws, "compare_features", {k: summary[k] for k in ("comparison_count", "new_auto_comparisons", "unsupported_methods_marked_manual_or_unavailable")})
    return summary


# ---------------------------------------------------------------------------
# Candidate discovery, aliases, provisional clusters, Diamond events
# ---------------------------------------------------------------------------

STRUCTURED_CANDIDATE_FIELDS = {
    "candidate_type", "label", "source_reported", "source_refs", "feature_ids", "aliases", "rationale",
    "provenance", "status", "temporal_bounds", "limitations",
}


def _add_alias(ws, *, name, source, equivalence="unknown", rationale="", source_refs=None, candidate_id=None):
    _ensure_containers(ws)
    if equivalence not in ALIAS_EQUIVALENCE:
        raise AttributionInputError(f"unknown alias equivalence: {equivalence}")
    if not name or not source:
        raise AttributionInputError("alias requires name and source")
    if not rationale:
        rationale = "Source-scoped alias representation; equivalence not established."
    aid = "aali_" + _hash({"source": _norm(source), "name": _norm(name), "eq": equivalence, "cand": candidate_id or ""}, 14)
    now = utc_now()
    rec = {
        "schema_version": ATTRIBUTION_CLUSTER_SCHEMA, "alias_id": aid, "name": _short(_redact(name), 120),
        "source": _short(_redact(source), 160), "equivalence": equivalence,
        "rationale": _short(_redact(rationale), 800), "source_refs": list(source_refs or []),
        "candidate_id": candidate_id, "scope": "source_scoped", "actor_equivalence_inferred": False,
        "created_at": now, "updated_at": now,
    }
    ws.data["attribution_aliases"][aid] = rec
    return rec


def _upsert_candidate(ws, candidate_type, label, *, source_reported=False, source_refs=None,
                      feature_ids=None, rationale="", aliases=None, status="candidate",
                      provenance=None, temporal_bounds=None, limitations=None, retrieval_method="feature_discovery"):
    _ensure_containers(ws)
    if candidate_type not in CANDIDATE_TYPES:
        raise AttributionInputError(f"unknown candidate_type: {candidate_type}")
    if status not in CANDIDATE_STATUSES:
        raise AttributionInputError(f"unknown candidate status: {status}")
    label = _short(_redact(label).strip(), 220)
    if not label:
        return None
    cid = "acand_" + _hash({"type": candidate_type, "label": _norm(label)}, 14)
    feats = ws.data["attribution_features"]
    valid_fids = sorted(set(fid for fid in (feature_ids or []) if fid in feats))
    now = utc_now()
    rec = ws.data["attribution_candidates"].get(cid)
    if rec is None:
        rec = {
            "schema_version": ATTRIBUTION_CANDIDATE_SCHEMA, "candidate_id": cid, "candidate_type": candidate_type,
            "label": label, "source_reported": bool(source_reported), "source_refs": sorted(set(source_refs or [])),
            "supporting_feature_ids": valid_fids, "contradicting_feature_ids": [],
            "neutral_feature_ids": [], "distinctive_feature_ids": sorted(
                fid for fid in valid_fids if feats[fid].get("distinctiveness") in ("high", "medium")),
            "comparison_ids": [], "cluster_ids": [], "aliases": [],
            "evidence_overlap_count": len(valid_fids),
            "distinctive_overlap_count": sum(1 for fid in valid_fids if feats[fid].get("distinctiveness") in ("high", "medium")),
            "retrieval_rank": None, "retrieval_method": retrieval_method,
            "attribution_decision": "not_an_attribution_decision", "status": status,
            "rationale": _short(_redact(rationale or "Candidate generated for retrieval/comparison; not an attribution decision."), 1200),
            "limitations": sorted(set(limitations or [])),
            "temporal_bounds": temporal_bounds or {},
            "provenance": provenance or [{"source": retrieval_method}], "aliases": [],
            "revision_history": [], "created_at": now, "updated_at": now,
        }
        ws.data["attribution_candidates"][cid] = rec
    else:
        rec["supporting_feature_ids"] = sorted(set((rec.get("supporting_feature_ids") or []) + valid_fids))
        rec["distinctive_feature_ids"] = sorted(fid for fid in rec["supporting_feature_ids"] if feats.get(fid, {}).get("distinctiveness") in ("high", "medium"))
        rec["evidence_overlap_count"] = len(rec["supporting_feature_ids"])
        rec["distinctive_overlap_count"] = len(rec["distinctive_feature_ids"])
        rec["source_reported"] = bool(rec.get("source_reported") or source_reported)
        rec["source_refs"] = sorted(set((rec.get("source_refs") or []) + (source_refs or [])))
        rec["provenance"] = _uniq((rec.get("provenance") or []) + (provenance or []))[:40]
        rec["limitations"] = sorted(set((rec.get("limitations") or []) + (limitations or [])))
        if temporal_bounds:
            rec["temporal_bounds"] = temporal_bounds
        rec["updated_at"] = now
    # aliases are always source-scoped relationships; never merge candidates on alias
    for al in aliases or []:
        if not isinstance(al, dict):
            continue
        if al.get("name"):
            arec = _add_alias(ws, name=_s(al.get("name")), source=_s(al.get("source") or "unknown_source"),
                              equivalence=_s(al.get("equivalence") or "unknown"),
                              rationale=_s(al.get("rationale") or "Source-scoped alias; equivalence unverified."),
                              source_refs=list(al.get("source_refs") or rec.get("source_refs") or []), candidate_id=cid)
            if arec["alias_id"] not in [a.get("alias_id") for a in (rec.get("aliases") or [])]:
                rec.setdefault("aliases", []).append(arec)
    rec["comparison_ids"] = sorted(set((rec.get("comparison_ids") or []) + [
        cmpid for cmpid, c in ws.data.get("attribution_comparisons", {}).items()
        if c.get("feature_a_id") in rec["supporting_feature_ids"] or c.get("feature_b_id") in rec["supporting_feature_ids"]]))[:80]
    return rec


def _feature_temporal_bounds(feats):
    starts, ends = [], []
    for f in feats:
        v = f.get("validity") or {}
        for k in ("valid_from", "observed_at", "event_time", "source_reported_time"):
            if v.get(k):
                starts.append(_short(v[k], 80)); break
        for k in ("valid_to", "event_time", "observed_at"):
            if v.get(k):
                ends.append(_short(v[k], 80)); break
    return {"valid_from": min(starts) if starts else None, "valid_to": max(ends) if ends else None,
            "temporal_confidence": "low" if (starts or ends) else "unassessed"}


def _diamond_vertex(status="unknown", values=None, feature_ids=None, candidate_ids=None, claim_ids=None,
                    confidence="unassessed", provenance=None, notes="", unknown_preserved=True):
    return {
        "status": status, "values": list(values or []), "feature_ids": list(feature_ids or []),
        "candidate_ids": list(candidate_ids or []), "claim_ids": list(claim_ids or []),
        "confidence": confidence, "provenance": list(provenance or []), "notes": notes,
        "unknown_preserved": bool(unknown_preserved and status == "unknown"),
    }


def _build_diamond_events(ws):
    _ensure_containers(ws)
    feats = ws.data["attribution_features"]
    cands = ws.data["attribution_candidates"]
    contexts = {}
    for fid, f in feats.items():
        ctx = _s(f.get("context_id") or "case")
        contexts.setdefault(ctx, []).append(fid)
    if not contexts:
        contexts = {"case": []}
    # cap to 20 most feature-rich contexts to keep workspace bounded
    ctx_items = sorted(contexts.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:20]
    for ctx, fids in ctx_items:
        fs = [feats[x] for x in fids]
        cap_f = [x for x, f in zip(fids, fs) if f.get("category") == "malware_code" and f.get("subtype") in
                 ("file_hash", "file_format", "malware_family", "pdb_path", "configuration_structure", "compiler_or_build_artifact",
                  "capability_or_behavior", "yara_or_capability_signature")]
        infra_f = [x for x, f in zip(fids, fs) if f.get("category") == "infrastructure_network"]
        victim_f = [x for x, f in zip(fids, fs) if f.get("category") == "victim_temporal" and
                    f.get("subtype") in ("victim_asset", "victim_country", "victim_sector", "victim_organization")]
        actor_f = [x for x, f in zip(fids, fs) if f.get("category") == "historical_intelligence" and
                   f.get("subtype") in ("source_reported_actor", "observed_actor_label")]
        claim_refs = sorted(set(c for f in fs for c in (f.get("evidence_refs", {}).get("claims") or [])))
        actor_candidates = [c.get("candidate_id") for c in cands.values() if c.get("candidate_type") == "known_actor" and
                            any(fid in (c.get("supporting_feature_ids") or []) for fid in actor_f)]
        cap_candidates = [c.get("candidate_id") for c in cands.values() if c.get("candidate_type") in ("malware_family", "technical_lineage") and
                          any(fid in (c.get("supporting_feature_ids") or []) for fid in cap_f)]
        infra_candidates = [c.get("candidate_id") for c in cands.values() if c.get("candidate_type") == "infrastructure_cluster" and
                            any(fid in (c.get("supporting_feature_ids") or []) for fid in infra_f)]
        adversary = _diamond_vertex(
            "source_reported" if actor_f else "unknown",
            [_short(feats[x].get("value"), 180) for x in actor_f[:10]], actor_f[:20], actor_candidates[:10],
            [c for c in claim_refs if c in ws.data.get("claims", {})][:12], "low",
            [{"source": "source_reported_actor_features"}] if actor_f else [],
            "Source-reported actor label preserved separately from Hermes-derived attribution." if actor_f else "Adversary vertex unknown; not fabricated.",
            True)
        capability = _diamond_vertex(
            "present" if cap_f else "unknown",
            [_short(feats[x].get("value"), 180) for x in cap_f[:15]], cap_f[:30], cap_candidates[:10],
            [c for c in claim_refs if c in ws.data.get("claims", {})][:12], "low" if cap_f else "unassessed",
            [{"source": "feature_evidence"}] if cap_f else [],
            "Observed/derived technical capability features only; not actor identity." if cap_f else "Capability vertex unknown; not fabricated.", True)
        infrastructure = _diamond_vertex(
            "present" if infra_f else "unknown",
            [_short(feats[x].get("value"), 180) for x in infra_f[:20]], infra_f[:40], infra_candidates[:10],
            [c for c in claim_refs if c in ws.data.get("claims", {})][:12], "low" if infra_f else "unassessed",
            [{"source": "feature_evidence"}] if infra_f else [],
            "Infrastructure features observed; shared hosting/CDN/reassignment alternatives retained." if infra_f else "Infrastructure vertex unknown; not fabricated.", True)
        victim = _diamond_vertex(
            "present" if victim_f else "unknown",
            [_short(feats[x].get("value"), 160) for x in victim_f[:15]], victim_f[:25], [],
            [c for c in claim_refs if c in ws.data.get("claims", {})][:12], "low" if victim_f else "unassessed",
            [{"source": "victim_context_features"}] if victim_f else [],
            "Victim/environment context features; victimology does not establish motivation or actor." if victim_f else "Victim vertex unknown; not fabricated.", True)
        # Capability-infrastructure association only when features share explicit artifact/case context; never operational control.
        relationships = []
        if cap_f and infra_f and ctx not in ("case", ""):
            relationships.append({
                "relationship_id": "dr_" + _hash({"event": ctx, "s": "capability", "t": "infrastructure"}, 10),
                "source_vertex": "capability", "target_vertex": "infrastructure",
                "relation": "co_occurs_in_artifact_or_case_context",
                "feature_ids": (cap_f[:8] + infra_f[:8]),
                "provenance": [{"source": "shared_context_id", "context_id": ctx}],
                "confidence": "low",
                "interpretation": "Context association only; does not establish operational control, common developer or actor relation.",
            })
        # Source-reported adversary association only when an attribution/actor claim explicitly references both actor and capability feature.
        if actor_f and cap_f:
            attr_claims = []
            for cid in claim_refs:
                cl = ws.data.get("claims", {}).get(cid)
                if cl and cl.get("claim_type") in ("attribution", "actor_claim"):
                    attr_claims.append(cid)
            if attr_claims:
                relationships.append({
                    "relationship_id": "dr_" + _hash({"event": ctx, "s": "adversary", "t": "capability", "c": attr_claims[:3]}, 10),
                    "source_vertex": "adversary", "target_vertex": "capability",
                    "relation": "source_reported_association",
                    "feature_ids": (actor_f[:4] + cap_f[:4]), "claim_ids": attr_claims[:3],
                    "provenance": [{"source": "source_reported_attribution_claim", "claim_ids": attr_claims[:3]}],
                    "confidence": "low",
                    "interpretation": "Source-reported association only; kept separate from Hermes-derived attribution.",
                })
        eid = "aev_" + _hash({"context": ctx, "features": sorted(fids)}, 14)
        tb = _feature_temporal_bounds(fs)
        now = utc_now()
        ws.data["attribution_events"][eid] = {
            "schema_version": ATTRIBUTION_EVENT_SCHEMA, "event_id": eid,
            "label": f"Case-scoped intrusion event ({_short(ctx, 120)})",
            "event_boundary": {"context_id": ctx, "boundary_basis": "existing workspace/evidence context; event boundaries provisional",
                               "time_window": tb},
            "diamond_model": {"adversary": adversary, "capability": capability,
                              "infrastructure": infrastructure, "victim": victim},
            "relationships": relationships, "feature_ids": sorted(fids)[:120],
            "candidate_ids": sorted(set(actor_candidates + cap_candidates + infra_candidates)),
            "claim_ids": [c for c in claim_refs if c in ws.data.get("claims", {})][:40],
            "provenance": [{"source": "deterministic_diamond_discovery", "context_id": ctx}],
            "limitations": ["Vertices/relationships preserve unknown features and source provenance; shared context is not proof of operational control."],
            "created_at": now, "updated_at": now,
        }


def _create_cluster(ws, *, label, feature_ids, rationale, evidence_refs=None, candidate_ids=None,
                    action="created", parent_cluster_ids=None, status="provisional", merge_basis=None,
                    explicit_analyst_operation=False):
    _ensure_containers(ws)
    feats = ws.data["attribution_features"]
    valid_fids = sorted(set(fid for fid in feature_ids if fid in feats))
    if not valid_fids:
        raise AttributionInputError("cluster requires at least one existing feature")
    cid = "aclus_" + _hash({"label": _norm(label), "features": valid_fids, "action": action, "parents": parent_cluster_ids or []}, 14)
    now = utc_now()
    prev = ws.data["attribution_clusters"].get(cid)
    hist = list(prev.get("history") or []) if prev else []
    ver = (max([h.get("version", 0) for h in hist]) + 1) if hist else 1
    hist.append({"version": ver, "at": now, "action": action, "rationale": _short(_redact(rationale), 800),
                 "feature_ids": valid_fids if action != "split" else valid_fids,
                 "parent_cluster_ids": parent_cluster_ids or []})
    ev_refs = list(evidence_refs or [])
    rec = {
        "schema_version": ATTRIBUTION_CLUSTER_SCHEMA, "cluster_id": cid, "label": _short(_redact(label), 200),
        "status": status, "member_feature_ids": valid_fids,
        "member_evidence_refs": sorted(set(ev_refs))[:200],
        "membership_evidence": [{"feature_id": fid, "reason": _short(_redact(
            feats[fid].get("statement") or feats[fid].get("value") or ""), 220)} for fid in valid_fids[:120]],
        "membership_rationale": _short(_redact(rationale), 1200),
        "temporal_bounds": _feature_temporal_bounds([feats[x] for x in valid_fids]),
        "candidate_ids": list(candidate_ids or []),
        "merge_split_assessment": {
            "action": action, "explicit_analyst_operation": bool(explicit_analyst_operation),
            "transitive_merge_performed": False,
            "merge_policy": "clusters are never merged automatically from transitive relationships, shared infrastructure, malware or vendor labels",
            "parent_cluster_ids": parent_cluster_ids or [], "merge_basis": merge_basis or [],
        },
        "rejected_associations": list(prev.get("rejected_associations") or []) if prev else [],
        "history": hist[-40:], "created_at": prev.get("created_at") if prev else now, "updated_at": now,
        "limitations": ["Provisional case-scoped cluster; membership is evidence-backed grouping, not attribution or global identity."],
    }
    if prev:
        rec["rejected_associations"] = prev.get("rejected_associations") or []
    ws.data["attribution_clusters"][cid] = rec
    return rec


def discover_candidates(ws, *, structured=None, hypothesis=None, objective="", max_candidates=120) -> dict:
    _ensure_containers(ws)
    feats = ws.data["attribution_features"]
    before_c = set(ws.data["attribution_candidates"])
    before_cl = set(ws.data["attribution_clusters"])
    # structured candidates (strict)
    structured_aliases = []
    if structured is not None:
        _security_screen(structured)
        if isinstance(structured, dict):
            items = structured.get("candidates") or []
            structured_aliases = structured.get("aliases") or []
        else:
            items = structured
        if not isinstance(items, list) or len(items) > 200:
            raise AttributionInputError("structured candidates must be a list of <= 200 objects")
        for idx, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise AttributionInputError(f"candidates[{idx}] must be an object")
            unknown = set(raw) - STRUCTURED_CANDIDATE_FIELDS
            if unknown:
                raise AttributionInputError(f"candidates[{idx}] unknown field(s): {','.join(sorted(unknown)[:5])}")
            ctype = _s(raw.get("candidate_type"))
            if ctype not in CANDIDATE_TYPES:
                raise AttributionInputError(f"candidates[{idx}] unknown candidate_type: {ctype}")
            fids = raw.get("feature_ids") or []
            if not isinstance(fids, list) or any(f not in feats for f in fids):
                raise AttributionInputError(f"candidates[{idx}] references unknown feature ids")
            refs = raw.get("source_refs") or []
            for r in refs:
                if not (r in ws.data.get("claims", {}) or r in ws.data.get("cross_skill_evidence", {}) or
                        r in ws.data.get("observations", {}) or r in ws.data.get("evidence", {}) or r.startswith("af_") and r in feats):
                    raise AttributionInputError(f"candidates[{idx}] unknown source_ref: {r}")
            _upsert_candidate(ws, ctype, _s(raw.get("label")), source_reported=bool(raw.get("source_reported")),
                              source_refs=refs, feature_ids=fids, rationale=_s(raw.get("rationale") or ""),
                              aliases=raw.get("aliases") or [], status=_s(raw.get("status") or "candidate"),
                              provenance=raw.get("provenance") or [{"source": "structured_candidate_input", "index": idx}],
                              temporal_bounds=raw.get("temporal_bounds") or {}, limitations=raw.get("limitations") or [])
    # optional analyst hypothesis (no assertion, no source-reported label)
    if hypothesis:
        _upsert_candidate(ws, "known_actor", _s(hypothesis), source_reported=False, status="candidate",
                          rationale="Analyst-supplied hypothesis for competing evaluation; not evidence and not an attribution conclusion.",
                          provenance=[{"source": "analyst_hypothesis"}], retrieval_method="analyst_hypothesis")
    # feature-driven candidates
    family_labels = {}
    actor_labels = {}
    campaign_labels = {}
    tool_labels = {}
    infra_groups = {}
    context_groups = {}
    for fid, f in sorted(feats.items()):
        cat, sub, val = f.get("category"), f.get("subtype"), f.get("value")
        context = _s(f.get("context_id") or "case")
        context_groups.setdefault(context, []).append(fid)
        if cat == "malware_code" and sub == "malware_family":
            family_labels.setdefault(_norm(val), []).append(fid)
        elif cat == "ttp_operational" and sub == "tool":
            tool_labels.setdefault(_norm(val), []).append(fid)
        elif cat == "historical_intelligence" and sub in ("source_reported_actor", "observed_actor_label"):
            actor_labels.setdefault(_norm(val), []).append(fid)
        elif cat in ("victim_temporal", "historical_intelligence") and sub in ("source_reported_campaign", "campaign"):
            campaign_labels.setdefault(_norm(val), []).append(fid)
        if cat == "infrastructure_network":
            infra_groups.setdefault(context, []).append(fid)
    for k, fids in family_labels.items():
        label = feats[fids[0]].get("value")
        src_rep = any(feats[fid].get("classification") == "source_reported" for fid in fids)
        _upsert_candidate(ws, "malware_family", label, source_reported=src_rep,
                          source_refs=sorted(set(c for fid in fids for c in (feats[fid].get("evidence_refs", {}).get("claims") or []))),
                          feature_ids=fids, rationale="Malware family/tool candidate from workspace labels/features; retrieval only, not actor identity.",
                          provenance=[{"source": "feature_family_discovery"}])
    for k, fids in tool_labels.items():
        _upsert_candidate(ws, "tool", feats[fids[0]].get("value"),
                          source_reported=any(feats[fid].get("classification") == "source_reported" for fid in fids),
                          feature_ids=fids, rationale="Tool candidate from workspace features; shared/public tooling is not exclusive actor capability.",
                          provenance=[{"source": "feature_tool_discovery"}])
    for k, fids in campaign_labels.items():
        _upsert_candidate(ws, "campaign", feats[fids[0]].get("value"), source_reported=True,
                          source_refs=sorted(set(c for fid in fids for c in (feats[fid].get("evidence_refs", {}).get("claims") or []))),
                          feature_ids=fids, rationale="Source-reported campaign candidate; source-scoped label, not actor equivalence.",
                          provenance=[{"source": "feature_campaign_discovery"}])
    for k, fids in actor_labels.items():
        label = feats[fids[0]].get("value")
        src = sorted(set(c for fid in fids for c in (feats[fid].get("evidence_refs", {}).get("claims") or [])))
        aliases = []
        for fid in fids:
            for p in feats[fid].get("provenance") or []:
                if isinstance(p, dict) and p.get("source_org"):
                    aliases.append({"name": label, "source": _s(p.get("source_org")), "equivalence": "unknown",
                                    "rationale": "Source-scoped actor label; not merged with other vendor names.", "source_refs": src})
        _upsert_candidate(ws, "known_actor", label, source_reported=True, source_refs=src, feature_ids=fids,
                          aliases=aliases, rationale="Source-reported actor label candidate; source-scoped; Hermes-derived attribution remains separate.",
                          provenance=[{"source": "feature_actor_discovery"}])
    for name, eq, source, rat in ((a.get("name"), a.get("equivalence"), a.get("source"), a.get("rationale"))
                                  for a in structured_aliases if isinstance(a, dict)):
        selected_cand = None
        for c in ws.data["attribution_candidates"].values():
            if c.get("candidate_type") in ("known_actor", "provisional_actor", "campaign") and _norm(c.get("label")) == _norm(name):
                selected_cand = c["candidate_id"]; break
        _add_alias(ws, name=_s(name), source=_s(source or "unknown_source"), equivalence=_s(eq or "unknown"),
                   rationale=_s(rat or ""), candidate_id=selected_cand)
    # technical lineage candidates from stage/parent-child features and supported comparisons
    lineage_feats = [fid for fid, f in feats.items() if f.get("subtype") in ("malware_stage_parent_child",)]
    by_ctx_lineage = {}
    for fid in lineage_feats:
        by_ctx_lineage.setdefault(feats[fid].get("context_id"), []).append(fid)
    for ctx, fids in sorted(by_ctx_lineage.items()):
        _upsert_candidate(ws, "technical_lineage", f"Technical lineage candidate {_hash(ctx, 8)}",
                          source_reported=False, feature_ids=fids,
                          rationale="Multi-stage/embedded artifact candidate; technical lineage not yet confirmed.", provenance=[{"source": "stage_relationship_discovery"}])
    for cmpid, c in sorted((ws.data.get("attribution_comparisons") or {}).items()):
        if c.get("comparison_method") not in ("exact", "normalized", "semantic", "source_reported"):
            continue
        if c.get("shared_origin_assessment") in NON_LINEAGE_SHARED_ORIGINS:
            continue
        fa, fb = feats.get(c.get("feature_a_id")), feats.get(c.get("feature_b_id"))
        if not fa or not fb:
            continue
        if fa.get("category") != "malware_code" and fb.get("category") != "malware_code":
            continue
        cid = _upsert_candidate(
            ws, "technical_lineage", f"Technical lineage candidate {_hash([c.get('feature_a_id'), c.get('feature_b_id')], 8)}",
            feature_ids=[c.get("feature_a_id"), c.get("feature_b_id")],
            rationale="Candidate from supported comparison; retrieval only until scope requirements are validated.",
            provenance=[{"source": "comparison_lineage_discovery", "comparison_id": cmpid}])
        if cid:
            cid["comparison_ids"] = sorted(set((cid.get("comparison_ids") or []) + [cmpid]))
    # infrastructure clusters and provisional activity clusters (per context; never transitive merges)
    for ctx, fids in sorted(infra_groups.items()):
        if len(fids) == 0 or len(ws.data["attribution_clusters"]) >= 35:
            if len(ws.data["attribution_clusters"]) >= 35:
                ws.add_gap({"type": "attribution_cluster_budget", "reason_category": "budget_limited",
                            "provider": None, "reason": "provisional cluster discovery bounded to 35 contexts; remaining feature groups preserved as features/candidates",
                            "impact": "cluster grouping incomplete but no features deleted"}, source="phase7_attribution")
            continue
        fs = [feats[x] for x in fids]
        if len(fids) < 2 and not any(f.get("distinctiveness") == "high" for f in fs):
            continue
        cid = _upsert_candidate(ws, "infrastructure_cluster", f"Provisional infrastructure cluster {_hash(ctx, 8)}",
                                feature_ids=fids, rationale="Infrastructure features co-occurring in the same case/artifact context; common-control alternatives retained; no transitive merge.",
                                provenance=[{"source": "infrastructure_context_discovery"}], temporal_bounds=_feature_temporal_bounds(fs),
                                limitations=["shared hosting, CDN, ASN/registrar reuse, reassignment, compromise, sinkhole/scanner or proxy/VPN alternatives not excluded"])
        # cluster for this context (if meaningful)
        if cid:
            cl = _create_cluster(
                ws, label=f"Provisional Infrastructure Cluster {_hash(ctx, 8)}", feature_ids=fids,
                rationale="Case/artifact-scoped provisional infrastructure cluster; membership based on co-occurrence and direct feature context only; no transitive merge.",
                candidate_ids=[cid["candidate_id"]], action="discovered")
            cid["cluster_ids"] = sorted(set((cid.get("cluster_ids") or []) + [cl["cluster_id"]]))
    # provisional activity clusters / provisional actor groups from context groups
    for ctx, fids in sorted(context_groups.items()):
        fs = [feats[x] for x in fids]
        tech = [x for x, f in zip(fids, fs) if f.get("category") in ("malware_code", "ttp_operational")]
        has_distinct = any(f.get("distinctiveness") in ("high", "medium") for f in fs if f.get("category") in ("malware_code", "ttp_operational"))
        if not tech or not has_distinct or (len(tech) < 2 and not any(f.get("distinctiveness") == "high" for f in fs if f.get("category") in ("malware_code", "ttp_operational"))):
            continue
        if len(ws.data["attribution_clusters"]) >= 35:
            ws.add_gap({"type": "attribution_cluster_budget", "reason_category": "budget_limited",
                        "provider": None, "reason": "provisional activity cluster discovery bounded to 35 contexts; remaining groups preserved as features/candidates",
                        "impact": "cluster grouping incomplete but no features deleted"}, source="phase7_attribution")
            continue
        # avoid duplicate cluster contexts already created as infra? still activity cluster combines operational/technical
        if any(_s(c.get("label")) == f"Provisional Activity Cluster {_hash(ctx, 8)}" for c in ws.data["attribution_clusters"].values()):
            continue
        cand = _upsert_candidate(ws, "activity_cluster", f"Provisional activity cluster {_hash(ctx, 8)}",
                                 feature_ids=fids, rationale="Technical/operational features co-occurring in a case/evidence context; provisional grouping only.",
                                 provenance=[{"source": "activity_context_discovery"}], temporal_bounds=_feature_temporal_bounds(fs),
                                 limitations=["activity coherence requires procedure-level/operational evidence; context co-occurrence alone is not proof of common actor"])
        prov = _upsert_candidate(ws, "provisional_actor", f"Provisional Group {_hash(ctx, 8)}",
                                 feature_ids=fids, status="candidate",
                                 rationale="Provisional unknown-activity group candidate linked to a provisional cluster; not a named actor.",
                                 provenance=[{"source": "provisional_group_discovery"}],
                                 limitations=["Provisional identifier only; no actor name or equivalence inferred."])
        cl = _create_cluster(ws, label=f"Provisional Activity Cluster {_hash(ctx, 8)}", feature_ids=fids,
                             rationale="Provisional activity cluster formed from shared evidence context; procedure-level/operational evidence and temporal coherence required for attribution scope conclusions.",
                             candidate_ids=[c.get("candidate_id") for c in (cand, prov) if c], action="discovered")
        for c in (cand, prov):
            if c:
                c["cluster_ids"] = sorted(set((c.get("cluster_ids") or []) + [cl["cluster_id"]]))
    # alternative mechanism candidates based on flags/comparisons
    if any((ws.data.get("attribution_comparisons") or {}).values() and c.get("shared_origin_assessment") in ("common_library", "common_compiler_or_toolchain", "leaked_source") for c in ws.data["attribution_comparisons"].values()) or \
            any(f.get("shared_origin_flags") for f in feats.values()):
        _upsert_candidate(ws, "common_developer_or_lineage", "Common developer / shared codebase alternative",
                          feature_ids=[fid for fid, f in feats.items() if f.get("shared_origin_flags") or f.get("subtype") in ("yara_or_capability_signature", "code_similarity_evidence")][:20],
                          rationale="Competing explanation: shared libraries, compiler/toolchain, leaked source, builder or common developer.", provenance=[{"source": "alternative_discovery"}])
    if any(f.get("shared_origin_flags") for f in feats.values()) or any(c.get("shared_origin_assessment") in ("builder", "packer", "public_tool", "commercial_product", "shared_service") for c in (ws.data.get("attribution_comparisons") or {}).values()):
        _upsert_candidate(ws, "shared_tool_or_builder", "Shared tools / builders / service provider alternative",
                          feature_ids=[fid for fid, f in feats.items() if f.get("shared_origin_flags")][:20],
                          rationale="Competing explanation: shared builder/packer/public tool, MaaS, service provider or leaked tooling.", provenance=[{"source": "alternative_discovery"}])
    if any((f.get("shared_origin_flags") or []) and set(f.get("shared_origin_flags") or []) & (SCOPE_INFRA_SHARED_FLAGS | {"compromised_or_reassigned_infrastructure", "shared_hosting_or_cdn"}) for f in feats.values()) or \
            any(c.get("shared_origin_assessment") in ("shared_hosting_or_cdn", "compromised_or_reassigned_infrastructure") for c in (ws.data.get("attribution_comparisons") or {}).values()):
        _upsert_candidate(ws, "shared_or_compromised_infrastructure", "Shared or compromised infrastructure alternative",
                          feature_ids=[fid for fid, f in feats.items() if f.get("shared_origin_flags")][:20],
                          rationale="Competing explanation: shared hosting/CDN/VPN/ASN, reassignment, sinkhole, scanner or compromised infrastructure.", provenance=[{"source": "alternative_discovery"}])
    if any("false_flag" in _s(f.get("statement")).lower() or "deception" in _s(f.get("statement")).lower() or "language_artifact" in _s(f.get("subtype")) or "compilation" in _s(f.get("subtype")) for f in feats.values()):
        _upsert_candidate(ws, "deception_false_flag", "Deception / false flag alternative",
                          feature_ids=[fid for fid, f in feats.items() if any(w in (_s(f.get("statement")) + " " + _s(f.get("subtype"))).lower() for w in ("false flag", "deception", "language", "timestamp", "manipulated"))][:20],
                          rationale="Competing explanation: deliberately misleading metadata, planted artifacts, false flag or untrusted context.", provenance=[{"source": "alternative_discovery"}])
    if any(any(w in (_s(f.get("statement")) + " " + _s(f.get("value"))).lower() for w in ("affiliate", "contractor", "initial access broker", "service provider", "shared builder", "mauas")) for f in feats.values()):
        _upsert_candidate(ws, "affiliate_or_service_provider", "Affiliate / contractor / service provider alternative",
                          feature_ids=[fid for fid, f in feats.items() if any(w in (_s(f.get("statement")) + " " + _s(f.get("value"))).lower() for w in ("affiliate", "contractor", "broker", "provider", "builder"))][:20],
                          rationale="Competing explanation: affiliate, contractor, initial access broker or shared service provider.", provenance=[{"source": "alternative_discovery"}])
    # Mandatory unknown/unrelated alternatives
    _upsert_candidate(ws, "unknown_actor", "Unknown actor", source_reported=False,
                      rationale="Mandatory unknown/previously undocumented actor alternative; unknown attribution is a valid outcome.", provenance=[{"source": "mandatory_alternative"}], retrieval_method="alternative_policy")
    _upsert_candidate(ws, "unrelated_activity", "Unrelated or coincidental activity", source_reported=False,
                      rationale="Mandatory unrelated/coincidental similarity alternative.", provenance=[{"source": "mandatory_alternative"}], retrieval_method="alternative_policy")
    # rank for retrieval only
    ranked = sorted(ws.data["attribution_candidates"].values(),
                    key=lambda c: (-int(c.get("distinctive_overlap_count") or 0), -int(c.get("evidence_overlap_count") or 0), c["candidate_id"]))
    for i, c in enumerate(ranked[:max(1, max_candidates)]):
        c["retrieval_rank"] = i + 1
        c["attribution_decision"] = "not_an_attribution_decision"
    if len(ranked) > max_candidates:
        for c in ranked[max_candidates:]:
            c["retrieval_rank"] = None
        ws.add_gap({"type": "attribution_candidate_budget", "reason_category": "budget_limited",
                    "provider": None, "reason": f"candidate ranking bounded to {max_candidates}; additional candidates preserved without rank",
                    "impact": "retrieval ranking incomplete; no candidates deleted"}, source="phase7_attribution")
    _build_diamond_events(ws)
    new_c = sorted(set(ws.data["attribution_candidates"]) - before_c)
    new_cl = sorted(set(ws.data["attribution_clusters"]) - before_cl)
    summary = {
        "ok": True, "candidate_count": len(ws.data["attribution_candidates"]),
        "new_candidates": len(new_c), "cluster_count": len(ws.data["attribution_clusters"]),
        "new_clusters": len(new_cl), "event_count": len(ws.data["attribution_events"]),
        "candidates_by_type": {t: sum(1 for c in ws.data["attribution_candidates"].values() if c.get("candidate_type") == t) for t in CANDIDATE_TYPES},
        "aliases": len(ws.data["attribution_aliases"]),
        "policy": {"automatic_transitive_merge": False, "automatic_actor_attribution": False,
                   "ranking_is_retrieval_only": True, "vendor_alias_equivalence_inferred": False},
        "new_candidate_ids": new_c[:100], "new_cluster_ids": new_cl[:50],
    }
    _run_log(ws, "discover_candidates", {k: summary[k] for k in ("candidate_count", "new_candidates", "cluster_count", "event_count")})
    ws.rebuild_indexes()
    return summary


def cluster_action(ws, action, *, cluster_ids=None, feature_ids=None, label=None, rationale="",
                   merge_basis=None, comparisons=None) -> dict:
    _ensure_containers(ws)
    if action not in ("create", "merge", "split", "reject"):
        raise AttributionInputError("cluster action must be create|merge|split|reject")
    if not rationale.strip():
        raise AttributionInputError("cluster operation requires an explicit rationale")
    _security_screen({"rationale": rationale, "label": label or ""})
    now = utc_now()
    if action == "create":
        fids = feature_ids or []
        if not fids:
            raise AttributionInputError("create requires --features")
        cl = _create_cluster(ws, label=label or f"Provisional Activity Cluster {_hash({'features': sorted(fids)}, 8)}",
                             feature_ids=fids, rationale=rationale, candidate_ids=[], action="created",
                             explicit_analyst_operation=True)
        _run_log(ws, "cluster_action", {"action": action, "cluster_id": cl["cluster_id"]})
        return {"ok": True, "cluster": cl}
    if action == "merge":
        ids = list(cluster_ids or [])
        if len(ids) < 2:
            raise AttributionInputError("merge requires at least two --clusters")
        c1 = ws.data["attribution_clusters"].get(ids[0])
        c2 = ws.data["attribution_clusters"].get(ids[1])
        if not c1 or not c2:
            raise AttributionInputError("merge references unknown cluster id")
        parents = [ws.data["attribution_clusters"][i] for i in ids if i in ws.data["attribution_clusters"]]
        members = sorted(set(f for c in parents for f in (c.get("member_feature_ids") or [])))
        basis = merge_basis or comparisons or []
        new = _create_cluster(ws, label=label or f"Merged Provisional Cluster {_hash({'m': members}, 8)}",
                              feature_ids=members, rationale=rationale, candidate_ids=sorted(set(
                                  x for c in parents for x in (c.get("candidate_ids") or []))),
                              action="merged", parent_cluster_ids=ids, status="provisional",
                              merge_basis=basis, explicit_analyst_operation=True)
        for c in parents:
            c.setdefault("history", []).append({"version": len(c.get("history") or []) + 1, "at": now,
                                                "action": "merged_into", "into_cluster_id": new["cluster_id"],
                                                "rationale": _short(_redact(rationale), 800)})
            c["status"] = "merged"
            c["merged_into"] = new["cluster_id"]
            c["updated_at"] = now
        _run_log(ws, "cluster_action", {"action": action, "cluster_id": new["cluster_id"], "parents": ids})
        return {"ok": True, "cluster": new, "merged_parent_ids": ids}
    if action == "split":
        ids = list(cluster_ids or [])
        if len(ids) != 1 or ids[0] not in ws.data["attribution_clusters"]:
            raise AttributionInputError("split requires one existing --clusters id")
        original = ws.data["attribution_clusters"][ids[0]]
        fset = set(feature_ids or [])
        if not fset or not fset.issubset(set(original.get("member_feature_ids") or [])) or fset == set(original.get("member_feature_ids") or []):
            raise AttributionInputError("split features must be a non-empty proper subset of cluster members")
        remaining = sorted(set(original.get("member_feature_ids") or []) - fset)
        new = _create_cluster(ws, label=label or f"Split Provisional Cluster {_hash({'f': sorted(fset)}, 8)}",
                              feature_ids=sorted(fset), rationale=rationale, candidate_ids=list(original.get("candidate_ids") or []),
                              action="split", parent_cluster_ids=ids, explicit_analyst_operation=True)
        original["member_feature_ids"] = remaining
        original["membership_evidence"] = [m for m in (original.get("membership_evidence") or []) if m.get("feature_id") in remaining]
        original["temporal_bounds"] = _feature_temporal_bounds([ws.data["attribution_features"][x] for x in remaining if x in ws.data["attribution_features"]])
        original.setdefault("history", []).append({"version": len(original.get("history") or []) + 1, "at": now,
                                                   "action": "split", "new_cluster_id": new["cluster_id"],
                                                   "removed_feature_ids": sorted(fset), "rationale": _short(_redact(rationale), 800)})
        original["updated_at"] = now
        original["split_children"] = sorted(set((original.get("split_children") or []) + [new["cluster_id"]]))
        _run_log(ws, "cluster_action", {"action": action, "cluster_id": ids[0], "new_cluster_id": new["cluster_id"]})
        return {"ok": True, "original_cluster": original, "new_cluster": new}
    ids = list(cluster_ids or [])
    if len(ids) != 1 or ids[0] not in ws.data["attribution_clusters"]:
        raise AttributionInputError("reject requires one existing --clusters id")
    c = ws.data["attribution_clusters"][ids[0]]
    c["status"] = "rejected"
    c.setdefault("rejected_associations", []).append({"at": now, "rationale": _short(_redact(rationale), 800)})
    c.setdefault("history", []).append({"version": len(c.get("history") or []) + 1, "at": now, "action": "rejected",
                                        "rationale": _short(_redact(rationale), 800)})
    c["updated_at"] = now
    _run_log(ws, "cluster_action", {"action": action, "cluster_id": ids[0]})
    return {"ok": True, "cluster": c}


# ---------------------------------------------------------------------------
# Attribution assessment normalization, scope gating, safeguards and revisions
# ---------------------------------------------------------------------------

def _claim_independence(ws, claim_ids):
    claims = ws.data.get("claims", {})
    valid, invalid = [], []
    for cid in sorted(set(claim_ids or [])):
        c = claims.get(cid)
        if not c:
            continue
        if c.get("validation_status") == "invalid":
            invalid.append(cid)
        else:
            valid.append(c)
    primary_keys = set()
    first_party_direct = False
    actor_controlled = []
    circular, syndicated, contradictory, deception_flag, unknown_source, unassessed_grades = [], [], [], [], [], []
    for c in valid:
        ls = c.get("lineage_summary") or {}
        src = c.get("source") if isinstance(c.get("source"), dict) else {}
        ps_list = ls.get("primary_sources") if isinstance(ls.get("primary_sources"), list) else []
        if not ps_list:
            ps_list = [c.get("primary_source")] if isinstance(c.get("primary_source"), dict) else [src]
        last_key = ("", "")
        for ps in ps_list:
            if not isinstance(ps, dict):
                continue
            pst = _s(ps.get("type")).casefold()
            key = (_s(ps.get("org") or src.get("org")).strip().casefold(), _s(ps.get("url") or src.get("url")).strip().casefold())
            last_key = key
            if pst == "actor":
                actor_controlled.append(c.get("claim_id"))
                continue
            if key != ("", "") and key not in primary_keys:
                primary_keys.add(key)
        if any(_s(x.get("type")).casefold() == "actor" for x in ps_list if isinstance(x, dict)):
            actor_controlled.append(c.get("claim_id"))
        if src.get("type") == "first_party" and src.get("access") in ("telemetry", "ir_engagement", "sample_analysis", "victim_statement"):
            first_party_direct = True
        if ls.get("circular_reporting") or "circular_reporting" in (c.get("flags") or []):
            circular.append(c.get("claim_id"))
        if ls.get("syndicated_or_copied") or "syndicated_or_copied" in (c.get("flags") or []) or \
                any(x in (ls.get("origin_types") or []) for x in ("syndicated_report", "copied_report")):
            syndicated.append(c.get("claim_id"))
        if _s(c.get("status")) in ("contradicted", "conflicting", "disputed") or any(
                f in (c.get("flags") or []) for f in ("contradictory_evidence", "conflicting_evidence", "disputed")):
            contradictory.append(c.get("claim_id"))
        ds = c.get("deception_screen") or {}
        if any(isinstance(ds, dict) and ds.get(k) for k in ("review_required", "flags", "deception_flags")) or \
                any(f in (c.get("flags") or []) for f in ("deception_review", "deception_flag", "deception_indicators")):
            deception_flag.append(c.get("claim_id"))
        if last_key == ("", ""):
            unknown_source.append(c.get("claim_id"))
        adm = c.get("admiralty") or {}
        if adm.get("source_reliability_status") == "unassessed" or adm.get("information_credibility_status") == "unassessed":
            unassessed_grades.append(c.get("claim_id"))
    # exclude primary keys that only occur in circular/syndicated claims? lineage primary_sources already resolves originals;
    # if circular/syndicated has no original primary metadata, do not count its direct org key as independent.
    if valid and (circular or syndicated):
        filtered = set()
        for c in valid:
            cid = c.get("claim_id")
            ls = c.get("lineage_summary") or {}
            dsts = ls.get("primary_sources") if isinstance(ls.get("primary_sources"), list) else []
            if cid in circular or cid in syndicated:
                for ps in dsts:
                    if isinstance(ps, dict) and ps.get("type") != "actor":
                        k = (_s(ps.get("org")).casefold(), _s(ps.get("url")).casefold())
                        if k != ("", ""):
                            filtered.add(k)
            else:
                for ps in dsts or [c.get("source") or {}]:
                    if isinstance(ps, dict) and ps.get("type") != "actor":
                        k = (_s(ps.get("org")).casefold(), _s(ps.get("url")).casefold())
                        if k != ("", ""):
                            filtered.add(k)
        # keep original primaries from lineage metadata; only replace if circular/syndicated claims had no primary metadata
        if filtered:
            primary_keys = filtered
    return {
        "claim_ids": [c.get("claim_id") for c in valid], "invalid_claim_ids": invalid,
        "primary_source_keys": sorted([list(k) for k in primary_keys]),
        "unique_primary_count": len(primary_keys), "first_party_direct": first_party_direct,
        "actor_controlled_claim_ids": sorted(set(actor_controlled)), "circular_claim_ids": sorted(set(circular)),
        "syndicated_claim_ids": sorted(set(syndicated)), "contradictory_claim_ids": sorted(set(contradictory)),
        "deception_flag_claim_ids": sorted(set(deception_flag)), "unknown_source_claim_ids": sorted(set(unknown_source)),
        "unassessed_grade_claim_ids": sorted(set(unassessed_grades)),
    }


def _has_robust_independence(indep):
    if not indep.get("claim_ids"):
        return False
    if indep.get("unique_primary_count", 0) < 2:
        return False
    if indep.get("circular_claim_ids") and indep.get("unique_primary_count", 0) < 2:
        return False
    return True


def _hypothesis_class_coverage(reasoning_hypotheses, competing_hypotheses):
    hypotheses = {h.get("hypothesis_id"): h for h in (reasoning_hypotheses or []) if isinstance(h, dict) and h.get("hypothesis_id")}
    coverage = {c: [] for c in HYPOTHESIS_CLASSES}
    errors = []
    if competing_hypotheses is not None:
        if not isinstance(competing_hypotheses, list) or len(competing_hypotheses) > 30:
            raise AttributionInputError("competing_hypotheses must be a list of <= 30 objects")
        seen_h = set()
        for idx, item in enumerate(competing_hypotheses):
            if not isinstance(item, dict):
                raise AttributionInputError(f"competing_hypotheses[{idx}] must be an object")
            unknown = set(item) - {"hypothesis_id", "hypothesis_class", "rationale"}
            if unknown:
                raise AttributionInputError(f"competing_hypotheses[{idx}] unknown field(s): {','.join(sorted(unknown))}")
            hid = _s(item.get("hypothesis_id"))
            cls = _s(item.get("hypothesis_class"))
            if hid not in hypotheses:
                errors.append(f"unknown_hypothesis_reference:{hid}")
                continue
            if cls not in HYPOTHESIS_CLASSES:
                errors.append(f"unknown_hypothesis_class:{cls}")
                continue
            if hid in seen_h:
                errors.append(f"duplicate_hypothesis_class_mapping:{hid}")
                continue
            seen_h.add(hid)
            coverage[cls].append(hid)
    else:
        for hid, h in hypotheses.items():
            text = _s(h.get("statement")) + " " + _s(h.get("rationale"))
            for cls, pat in HYPOTHESIS_CLASS_PATTERNS.items():
                if re.search(pat, text):
                    if hid not in coverage[cls]:
                        coverage[cls].append(hid)
    missing = [c for c in HYPOTHESIS_CLASSES if not coverage[c]]
    return {"coverage": coverage, "missing_classes": missing, "errors": errors,
            "all_material_present": not missing}


def _is_official_attribution(ws, feature, claim):
    if feature:
        sub = _s(feature.get("subtype")).casefold()
        if sub in ("official_government_attribution", "formal_attribution", "legal_indictment", "sanctions_designation", "authoritative_attribution"):
            return True
        if _OFFICIAL_ATTRIBUTION_RE.search(_s(feature.get("value")) + " " + _s(feature.get("statement"))) and \
                _s(feature.get("classification")) == "source_reported":
            return True
    if claim:
        src = claim.get("source") if isinstance(claim.get("source"), dict) else {}
        ps = claim.get("primary_source") if isinstance(claim.get("primary_source"), dict) else {}
        st = {_s(src.get("type")).casefold(), _s(ps.get("type")).casefold()}
        if st & {"government", "official", "legal", "regulator", "law_enforcement", "court"}:
            if claim.get("claim_type") in ("attribution", "actor_claim", "source_reported_claim") or \
                    _OFFICIAL_ATTRIBUTION_RE.search(_s(claim.get("claim_text"))):
                return True
        if _OFFICIAL_ATTRIBUTION_RE.search(_s(claim.get("claim_text"))) and claim.get("claim_type") in ("attribution", "actor_claim") and \
                _s(src.get("org")).lower().find("gov") >= 0:
            return True
    return False


def _official_evidence_refs(ws, features, claims):
    refs = []
    for f in features:
        if _is_official_attribution(ws, f, None):
            refs.append(f.get("feature_id"))
    for c in claims:
        if _is_official_attribution(ws, None, c):
            refs.append(c.get("claim_id"))
    return sorted(set(x for x in refs if x))


def _terms_present(texts, terms):
    blob = " ".join(_s(t) for t in texts).casefold()
    return sorted({t for t in terms if t.casefold() in blob})


def _feature_intervals(features):
    intervals = []
    for f in features:
        v = f.get("validity") or {}
        s, e = v.get("valid_from") or v.get("observed_at") or v.get("event_time"), v.get("valid_to") or v.get("event_time") or v.get("observed_at")
        if s or e:
            intervals.append((f.get("feature_id"), s, e))
    parse = lambda x: parse_time(x) if x else None
    paired = [(fid, parse(s), parse(e)) for fid, s, e in intervals if s and e]
    overlap = None
    if len(paired) >= 2:
        overlap = False
        for i in range(len(paired)):
            for j in range(i + 1, len(paired)):
                _, s1, e1 = paired[i]; _, s2, e2 = paired[j]
                if s1 and e1 and s2 and e2 and max(s1, s2) <= min(e1, e2):
                    overlap = True; break
            if overlap:
                break
    return {"intervals_present": bool(intervals), "paired_intervals": len(paired),
            "pairwise_overlap": overlap, "temporal_validity_assessed": bool(paired)}


def _scope_evidence(ws, c):
    errors, warnings = [], []
    feats_all = ws.data.get("attribution_features") or {}
    cands = ws.data.get("attribution_candidates") or {}
    clusters = ws.data.get("attribution_clusters") or {}
    comps = ws.data.get("attribution_comparisons") or {}
    events = ws.data.get("attribution_events") or {}
    features, comparisons, candidates, cluster_objs, event_objs = [], [], [], [], []
    feature_ids, candidate_ids, cluster_ids, comparison_ids, claim_ids = set(), set(), set(), set(), set()
    xsk_refs, other_refs = [], []
    for ref in list(c.get("evidence_refs") or []) + list(c.get("claim_ids") or []):
        ref = _s(ref)
        if not ref:
            continue
        if ref.startswith("af_"):
            if ref in feats_all:
                feature_ids.add(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith("acand_"):
            if ref in cands:
                candidate_ids.add(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith("aclus_"):
            if ref in clusters:
                cluster_ids.add(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith("acmp_"):
            if ref in comps:
                comparison_ids.add(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith("aev_"):
            if ref in events:
                event_objs.append(events[ref])
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith("claim_"):
            cl = ws.data.get("claims", {}).get(ref)
            if not cl:
                errors.append(f"unknown_claim_reference:{ref}")
            elif cl.get("validation_status") == "invalid":
                errors.append(f"invalid_claim_reference:{ref}")
            else:
                claim_ids.add(ref)
        elif ref.startswith("xsk_"):
            if ref in ws.data.get("cross_skill_evidence", {}):
                xsk_refs.append(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        elif ref.startswith(("obs_", "ev_", "rel_", "wsrel_")):
            if (ref in ws.data.get("observations", {}) or ref in ws.data.get("evidence", {}) or
                    ref in ws.data.get("relationships", {})):
                other_refs.append(ref)
            else:
                errors.append(f"unknown_evidence_reference:{ref}")
        else:
            errors.append(f"unknown_evidence_reference:{ref}")
    for ref in list(c.get("claim_ids") or []):
        if ref.startswith("claim_"):
            cl = ws.data.get("claims", {}).get(ref)
            if not cl:
                if f"unknown_claim_reference:{ref}" not in errors:
                    errors.append(f"unknown_claim_reference:{ref}")
            elif cl.get("validation_status") == "invalid":
                if f"invalid_claim_reference:{ref}" not in errors:
                    errors.append(f"invalid_claim_reference:{ref}")
            else:
                claim_ids.add(ref)
    # expand candidates/clusters/comparisons to their member features
    for cid in list(candidate_ids):
        cand = cands[cid]
        candidates.append(cand)
        for fid in (cand.get("supporting_feature_ids") or []):
            if fid in feats_all:
                feature_ids.add(fid)
        comparison_ids.update(cand.get("comparison_ids") or [])
        cluster_ids.update(cand.get("cluster_ids") or [])
    for clid in list(cluster_ids):
        cl = clusters[clid]
        cluster_objs.append(cl)
        for fid in (cl.get("member_feature_ids") or []):
            if fid in feats_all:
                feature_ids.add(fid)
        for cid in (cl.get("candidate_ids") or []):
            if cid in cands and cid not in candidate_ids:
                candidate_ids.add(cid); candidates.append(cands[cid])
        for ref in (cl.get("member_evidence_refs") or []):
            if ref.startswith("claim_") and ref in ws.data.get("claims", {}):
                claim_ids.add(ref)
    for cmpid in list(comparison_ids):
        comp = comps.get(cmpid)
        if comp:
            comparisons.append(comp)
            for fid in (comp.get("feature_a_id"), comp.get("feature_b_id")):
                if fid in feats_all:
                    feature_ids.add(fid)
            for ref in comp.get("comparison_evidence_refs") or []:
                if ref.startswith("claim_") and ref in ws.data.get("claims", {}):
                    claim_ids.add(ref)
    for e in event_objs:
        for fid in e.get("feature_ids") or []:
            if fid in feats_all:
                feature_ids.add(fid)
    features = [feats_all[fid] for fid in sorted(feature_ids)]
    claims = [ws.data["claims"][cid] for cid in sorted(claim_ids)]
    indep = _claim_independence(ws, sorted(claim_ids))
    return {
        "errors": sorted(set(errors)), "warnings": warnings, "features": features, "comparisons": comparisons,
        "candidates": candidates, "clusters": cluster_objs, "events": event_objs,
        "feature_ids": sorted(feature_ids), "candidate_ids": sorted(candidate_ids),
        "cluster_ids": sorted(cluster_ids), "comparison_ids": sorted(comparison_ids),
        "claim_ids": sorted(claim_ids), "xsk_refs": xsk_refs, "other_refs": other_refs,
        "independence": indep, "temporal": _feature_intervals(features),
    }


def _confidence_rank(v):
    return {"unassessed": -1, "low": 0, "moderate": 1, "high": 2}.get(v, -1)


def _validate_scope_conclusion(ws, scope, c, *, reasoning_conf, hypothesis_coverage,
                               deception_risk, alternative_explanations, assessment_ctx):
    errors, warnings, flags = [], [], []
    ev = _scope_evidence(ws, c)
    errors.extend(ev["errors"])
    features, comparisons, candidates, clusters = ev["features"], ev["comparisons"], ev["candidates"], ev["clusters"]
    status, origin, confidence = c.get("conclusion_status"), c.get("attribution_origin"), c.get("confidence")
    likelihood = c.get("likelihood")
    if scope not in ATTRIBUTION_SCOPES:
        errors.append(f"unknown_scope:{scope}")
        return errors, warnings, flags, ev, {}
    if status not in SCOPE_STATUSES:
        errors.append(f"invalid_scope_status:{scope}:{status}")
    if origin not in ATTRIBUTION_ORIGINS:
        errors.append(f"invalid_attribution_origin:{scope}:{origin}")
    if confidence not in CONFIDENCE_LEVELS:
        errors.append(f"invalid_scope_confidence:{scope}:{confidence}")
    if likelihood not in LIKELIHOOD_LEVELS:
        errors.append(f"invalid_scope_likelihood:{scope}:{likelihood}")
    if not _s(c.get("rationale")).strip():
        errors.append(f"scope_rationale_required:{scope}")
    # origin / status consistency
    if status in ("assessed", "provisional"):
        if origin != "hermes_derived":
            errors.append(f"positive_conclusion_requires_hermes_derived_origin:{scope}")
        if not c.get("candidate_id"):
            errors.append(f"positive_conclusion_requires_candidate:{scope}")
    elif status == "source_reported_only":
        if origin != "source_reported":
            errors.append(f"source_reported_conclusion_requires_source_reported_origin:{scope}")
        if confidence not in ("low", "unassessed"):
            errors.append(f"source_reported_only_confidence_cap:{scope}")
    elif status in ("unknown", "insufficient_evidence", "not_assessed"):
        if origin != "none":
            errors.append(f"unresolved_conclusion_requires_none_origin:{scope}")
        if confidence not in ("low", "unassessed"):
            errors.append(f"unresolved_scope_confidence_cap:{scope}")
        if likelihood not in ("unknown", "insufficient_evidence", "unassessed"):
            errors.append(f"unresolved_scope_likelihood_cap:{scope}")
    elif status == "rejected":
        if confidence in ("moderate", "high") and _confidence_rank(confidence) > _confidence_rank(reasoning_conf):
            errors.append(f"scope_confidence_exceeds_reasoning:{scope}")
    # confidence cap vs Phase5B reasoning confidence
    if _confidence_rank(confidence) > _confidence_rank(reasoning_conf):
        errors.append(f"scope_confidence_exceeds_reasoning:{scope}")
    # candidate existence/compatibility
    cand = ws.data.get("attribution_candidates", {}).get(c.get("candidate_id")) if c.get("candidate_id") else None
    if c.get("candidate_id") and not cand:
        errors.append(f"unknown_candidate_reference:{scope}:{c.get('candidate_id')}")
    if c.get("candidate_id") and cand and status in ("assessed", "provisional", "source_reported_only"):
        if cand.get("status") == "rejected":
            errors.append(f"conclusion_relies_on_rejected_candidate:{scope}:{cand.get('candidate_id')}")
        allowed_types = SCOPE_CANDIDATE_TYPES.get(scope, set())
        if cand.get("candidate_type") not in allowed_types:
            errors.append(f"candidate_type_incompatible_with_scope:{scope}:{cand.get('candidate_type')}")
    if status in ("assessed", "provisional", "source_reported_only") and not (features or ev["claim_ids"] or candidate_comparison_refs(ev)):
        errors.append(f"scope_requires_linked_evidence:{scope}")
    if status in ("assessed", "provisional") and not (c.get("requirements_met") or []):
        errors.append(f"positive_conclusion_requires_explicit_requirements_met:{scope}")
    if status in ("assessed", "provisional") and c.get("requirements_missing"):
        warnings.append(f"requirements_missing_recorded:{scope}")
    if status in ("assessed", "provisional") and c.get("limitations") is None:
        warnings.append(f"scope_limitations_not_explicit:{scope}")
    # prohibited assertive claims & numeric percentages across rationale/requirements/limitations
    text_fields = [c.get("rationale") or "", c.get("actor_label") or ""] + list(c.get("requirements_met") or []) + \
                  list(c.get("requirements_missing") or []) + list(c.get("rejection_conditions_checked") or []) + \
                  list(c.get("limitations") or []) + list(c.get("recommended_actions") or [])
    for txt in text_fields:
        for code in _assertive_forbidden(_s(txt)):
            errors.append(f"{code}:{scope}")
    if status in ("unknown", "insufficient_evidence", "not_assessed") and c.get("candidate_id"):
        warnings.append(f"unresolved_scope_names_candidate:{scope}")
    facts = {
        "feature_categories": sorted({f.get("category") for f in features}),
        "feature_subtypes": sorted({f.get("subtype") for f in features}),
        "feature_count": len(features), "comparison_count": len(comparisons),
        "claim_count": len(ev["claim_ids"]),
        "unique_primary_count": ev["independence"].get("unique_primary_count", 0),
        "first_party_direct": ev["independence"].get("first_party_direct", False),
        "circular_claim_ids": ev["independence"].get("circular_claim_ids", []),
        "syndicated_claim_ids": ev["independence"].get("syndicated_claim_ids", []),
        "contradictory_claim_ids": ev["independence"].get("contradictory_claim_ids", []),
        "temporal": ev["temporal"],
    }
    def _feature_strong(f):
        so = set(f.get("shared_origin_flags") or [])
        return f.get("distinctiveness") in ("high", "medium") and not (so & (NON_LINEAGE_SHARED_ORIGINS | SCOPE_INFRA_SHARED_FLAGS))
    def _supported_cmp(cmp):
        return (cmp.get("comparison_method") in ("exact", "normalized", "semantic", "source_reported") and
                cmp.get("comparison_status") == "supported" and
                cmp.get("similarity_type") in ("exact", "normalized", "semantic", "source_reported") and
                (cmp.get("comparison_method") != "semantic" or bool(cmp.get("supporting_comparison_result") and cmp.get("comparison_evidence_refs"))))
    def _all_texts():
        texts = [c.get("rationale") or ""] + list(c.get("limitations") or []) + list(c.get("rejection_conditions_checked") or [])
        for f in features:
            texts.extend(f.get("alternative_explanations") or [])
            texts.extend(f.get("limitations") or [])
        for cl in clusters:
            texts.append(cl.get("membership_rationale") or "")
            texts.extend(cl.get("limitations") or [])
        return texts
    def _malfeats():
        return [f for f in features if f.get("category") == "malware_code"]
    def _source_reported_ref(c):
        if any(f.get("classification") == "source_reported" for f in features):
            return True
        if any(cd.get("source_reported") for cd in candidates):
            return True
        for cid in ev["claim_ids"]:
            cl = ws.data["claims"].get(cid) or {}
            if cl.get("claim_type") in ("attribution", "actor_claim", "source_reported_claim") or _s((cl.get("source") or {}).get("type")) != "first_party":
                return True
        return False
    # scope-specific gating
    if scope == "malware_family_tool" and status in ("assessed", "provisional", "source_reported_only"):
        mfs = _malfeats()
        non_yara = [f for f in mfs if f.get("subtype") != "yara_or_capability_signature"]
        if status == "source_reported_only" and not _source_reported_ref(c):
            errors.append("malware_scope_source_reported_requires_source_evidence")
        if status in ("assessed", "provisional"):
            if not mfs and not ev["claims"]:
                errors.append("malware_scope_requires_classification_evidence")
            if mfs and not non_yara:
                if confidence in ("moderate", "high") or status == "assessed":
                    errors.append("malware_scope_yara_or_signature_alone_insufficient_for_assessed_conclusion")
                else:
                    warnings.append("malware_scope_yara_signature_only_provisional")
                    flags.append("yara_signature_only")
            if not any(_feature_strong(f) for f in non_yara) and not any(
                    cl.get("claim_type") in ("observation", "attribution", "source_reported_claim") for cl in [ws.data["claims"].get(x) or {} for x in ev["claim_ids"]]):
                if non_yara:
                    errors.append("malware_scope_requires_qualified_technical_classification")
    elif scope == "technical_lineage" and status in ("assessed", "provisional", "source_reported_only"):
        supported = [cmp for cmp in comparisons if _supported_cmp(cmp)]
        accepted = [cmp for cmp in supported if cmp.get("shared_origin_assessment") in ("custom_development", "same_artifact")]
        if status == "source_reported_only":
            if not (_source_reported_ref(c) or any(cmp.get("comparison_method") == "source_reported" for cmp in supported)):
                errors.append("technical_lineage_source_reported_requires_source_similarity_evidence")
        else:
            if not supported:
                errors.append("technical_lineage_requires_comparison_evidence")
            if any(f.get("subtype") == "yara_or_capability_signature" for f in features) and not supported:
                errors.append("lineage_yara_match_insufficient")
            if supported and not accepted:
                errors.append("technical_lineage_shared_origin_alternative_unresolved")
            for cmp in supported:
                if cmp.get("comparison_method") == "semantic" and not (cmp.get("supporting_comparison_result") and cmp.get("comparison_evidence_refs")):
                    errors.append("technical_lineage_requires_supported_semantic_comparison")
                if cmp.get("comparison_status") in ("manual_or_unavailable", "manual", "unavailable"):
                    errors.append("technical_lineage_comparison_method_unsupported")
            if confidence in ("moderate", "high") and accepted and not any(
                    (cmp.get("comparison_evidence_refs") or any(ref.startswith("xsk_") for ref in cmp.get("comparison_evidence_refs") or [])) for cmp in accepted):
                # allow feature evidence refs/claims to support; require evidence backed comparison
                if not any(cmp.get("comparison_evidence_refs") or (cmp.get("supporting_comparison_result") and cmp.get("comparison_method") in ("exact", "normalized")) for cmp in accepted):
                    errors.append("technical_lineage_requires_evidence_backed_comparison")
            if non_dict_shared_origin_only(comparisons) and not accepted:
                errors.append("technical_lineage_shared_origin_alternative_unresolved")
    elif scope == "infrastructure_cluster" and status in ("assessed", "provisional", "source_reported_only"):
        inf = [f for f in features if f.get("category") == "infrastructure_network"]
        shared_flags = set(x for f in inf for x in (f.get("shared_origin_flags") or [])) | set(
            x for cmp in comparisons for x in ([cmp.get("shared_origin_assessment")] if cmp.get("shared_origin_assessment") else []))
        generic_subtypes = {"asn", "registrar", "hosting_provider", "hosting_country", "geolocation_or_timezone_context",
                            "domain_naming_pattern", "dns_or_chronology_record"}
        nonshared_distinctive = [f for f in inf if _feature_strong(f) and f.get("subtype") not in generic_subtypes]
        if status == "source_reported_only":
            if not _source_reported_ref(c):
                errors.append("infrastructure_source_reported_requires_source_evidence")
        else:
            if not inf:
                errors.append("infrastructure_scope_requires_infrastructure_evidence")
            elif not nonshared_distinctive or all(f.get("subtype") in generic_subtypes for f in inf):
                errors.append("infrastructure_only_shared_provider_or_common_infrastructure")
            if shared_flags & (SCOPE_INFRA_SHARED_FLAGS | {"shared_hosting_or_cdn", "common_library"}) and not nonshared_distinctive:
                errors.append("infrastructure_common_control_alternative_unresolved")
            common_terms = ("shared hosting", "hosting", "cdn", "asn", "registrar", "reassign", "sinkhole",
                            "scanner", "compromise", "compromised", "vpn", "proxy", "passive dns", "reserved")
            if not _terms_present(_all_texts(), common_terms):
                errors.append("infrastructure_common_control_alternatives_unaddressed")
            temporal = ev["temporal"]
            if temporal.get("pairwise_overlap") is False:
                errors.append("infrastructure_temporal_inconsistency")
            if not temporal.get("temporal_validity_assessed"):
                if status == "assessed" or confidence in ("moderate", "high"):
                    errors.append("infrastructure_temporal_validity_required")
                else:
                    warnings.append("infrastructure_temporal_validity_unassessed")
                    flags.append("temporal_validity_unassessed")
    elif scope == "activity_cluster" and status in ("assessed", "provisional", "source_reported_only"):
        op = [f for f in features if f.get("category") == "ttp_operational"]
        procedure_subtypes = {"procedure_pattern", "persistence_procedure", "capability_or_behavior", "process_or_script_artifact",
                              "exploitation_finding", "process_command", "script", "tool_combination", "execution_chain",
                              "behavioral_finding", "persistence_mechanism"}
        strong_proc = [f for f in op if f.get("subtype") in procedure_subtypes and _feature_strong(f)]
        if status == "source_reported_only":
            if not _source_reported_ref(c):
                errors.append("activity_cluster_source_reported_requires_source_evidence")
        else:
            if not op:
                errors.append("activity_cluster_requires_operational_evidence")
            elif not strong_proc:
                errors.append("activity_cluster_generic_overlap_only")
            if not any(f.get("subtype") in procedure_subtypes for f in op):
                errors.append("activity_cluster_requires_procedure_level_evidence")
            alt_terms = ("unrelated", "coinciden", "independent activity", "opportunistic", "false flag", "shared hosting", "alternative")
            if not _terms_present(_all_texts(), alt_terms):
                errors.append("activity_cluster_alternative_explanations_required")
            if ev["temporal"].get("pairwise_overlap") is False:
                errors.append("activity_cluster_temporal_inconsistency")
            if not ev["temporal"].get("temporal_validity_assessed") and confidence in ("moderate", "high"):
                errors.append("activity_cluster_temporal_validity_required")
    elif scope == "campaign_association" and status in ("assessed", "provisional", "source_reported_only"):
        tech = any(f.get("category") == "malware_code" for f in features) or any(
            cd.get("candidate_type") in ("malware_family", "technical_lineage") for cd in candidates)
        op = any(f.get("category") == "ttp_operational" for f in features)
        hist = any(f.get("category") == "historical_intelligence" for f in features) or any(
            cd.get("candidate_type") in ("campaign", "known_actor") for cd in candidates) or any(
            (ws.data["claims"].get(cid) or {}).get("claim_type") in ("attribution", "actor_claim", "source_reported_claim") or
            _s(((ws.data["claims"].get(cid) or {}).get("source") or {}).get("type")) != "first_party" for cid in ev["claim_ids"])
        if status == "source_reported_only":
            if not _source_reported_ref(c):
                errors.append("campaign_source_reported_requires_source_evidence")
        else:
            if not (tech and op and hist):
                errors.append("campaign_requires_technical_operational_historical_context")
            if not _has_robust_independence(ev["independence"]):
                errors.append("campaign_requires_independent_corroboration")
                if ev["independence"].get("syndicated_claim_ids") or ev["independence"].get("circular_claim_ids"):
                    errors.append("syndicated_or_circular_reports_not_independent")
    elif scope == "threat_actor_association" and status in ("assessed", "provisional", "source_reported_only"):
        if status == "source_reported_only":
            if not _source_reported_ref(c):
                errors.append("actor_source_reported_requires_source_report_evidence")
            if not hypothesis_coverage.get("all_material_present"):
                errors.append("competing_hypotheses_coverage_incomplete")
        else:
            if cand and cand.get("candidate_type") == "known_actor" and not cand.get("source_reported"):
                errors.append("known_actor_candidate_requires_source_report")
            if not _has_robust_independence(ev["independence"]):
                errors.append("actor_association_requires_independent_corroboration")
                if ev["independence"].get("syndicated_claim_ids") or ev["independence"].get("circular_claim_ids"):
                    errors.append("syndicated_or_circular_reports_not_independent")
            strong = [f for f in features if _feature_strong(f)]
            high_strong = [f for f in strong if f.get("distinctiveness") == "high"]
            med_strong = [f for f in strong if f.get("distinctiveness") == "medium"]
            if not (high_strong or len(med_strong) >= 2):
                errors.append("actor_association_requires_distinctive_evidence")
            tech_cmp = [cmp for cmp in comparisons if _supported_cmp(cmp) and cmp.get("shared_origin_assessment") == "custom_development"]
            tech_strong = [f for f in strong if f.get("category") == "malware_code" and f.get("subtype") in
                           ("file_hash", "malware_family", "pdb_path", "configuration_structure", "configuration_field_magic",
                            "custom_or_crypto_constant_digest", "code_similarity_evidence", "function_code_similarity",
                            "compiler_or_build_artifact", "yara_or_capability_signature")]
            op_strong = [f for f in strong if f.get("category") == "ttp_operational" and f.get("subtype") in
                         ("procedure_pattern", "persistence_procedure", "capability_or_behavior", "process_or_script_artifact",
                          "exploitation_finding", "process_command", "script", "tool_combination", "execution_chain")]
            infra_strong = [f for f in strong if f.get("category") == "infrastructure_network" and f.get("subtype") not in
                            ("asn", "registrar", "hosting_provider", "hosting_country", "domain_naming_pattern", "dns_or_chronology_record")]
            if not tech_cmp:
                errors.append("actor_association_requires_custom_technical_lineage_evidence")
                if any(f.get("subtype") == "malware_family" for f in features) and not tech_cmp:
                    errors.append("unsupported_actor_from_malware_family")
                if any(f.get("subtype") in ("code_similarity_evidence", "custom_or_crypto_constant_digest", "yara_or_capability_signature") for f in features):
                    errors.append("unsupported_actor_from_code_similarity")
                if any(f.get("subtype") == "yara_or_capability_signature" for f in features):
                    errors.append("yara_match_equals_lineage")
            if not (op_strong or infra_strong):
                errors.append("actor_association_requires_operational_or_infrastructure_context")
                if any(f.get("category") == "ttp_operational" for f in features) and not op_strong:
                    errors.append("unsupported_actor_from_ttps")
                if any(f.get("category") == "infrastructure_network" for f in features) and not infra_strong:
                    errors.append("unsupported_actor_from_shared_infrastructure")
            if not hypothesis_coverage.get("all_material_present"):
                errors.append("competing_hypotheses_coverage_incomplete")
            if len(alternative_explanations or []) < 3:
                errors.append("alternative_explanations_incomplete")
            if deception_risk == "high":
                errors.append("high_deception_risk_blocks_actor_association")
            if deception_risk in ("unknown", "unassessed"):
                warnings.append("deception_risk_unassessed")
            if not (assessment_ctx.get("source_reported_attribution") or any(cd.get("source_reported") for cd in candidates)):
                errors.append("actor_association_requires_source_reported_actor_grounding")
            if confidence == "high":
                if reasoning_conf != "high":
                    errors.append("actor_confidence_high_requires_high_reasoning_confidence")
                if ev["independence"].get("unique_primary_count", 0) < 3:
                    errors.append("actor_confidence_high_requires_three_independent_primary_sources")
                if ev["independence"].get("contradictory_claim_ids"):
                    errors.append("actor_confidence_high_contradictory_evidence")
    elif scope == "organizational_responsibility_state_sponsorship" and status in ("assessed", "provisional", "source_reported_only"):
        official = _official_evidence_refs(ws, features, [ws.data["claims"].get(x) for x in ev["claim_ids"] if x in ws.data.get("claims", {})])
        if not official:
            errors.append("organizational_responsibility_requires_separate_official_attribution_evidence")
        if status == "source_reported_only":
            if not official:
                pass
            if not _source_reported_ref(c):
                errors.append("organizational_responsibility_source_reported_requires_source_evidence")
        else:
            if not official:
                errors.append("organizational_responsibility_never_inferred_from_actor_association_alone")
            if not _has_robust_independence(ev["independence"]):
                errors.append("organizational_responsibility_requires_corroborated_official_evidence")
            actor_scope = assessment_ctx.get("scope_conclusions", {}).get("threat_actor_association") or {}
            if actor_scope.get("conclusion_status") not in ("assessed", "provisional"):
                errors.append("organizational_responsibility_requires_assessed_actor_association")
            if not official:
                errors.append("unsupported_state_sponsorship_inference")
    return errors, sorted(set(warnings)), sorted(set(flags)), ev, facts


def candidate_comparison_refs(ev):
    return ev.get("comparison_ids") or []


def non_dict_shared_origin_only(comparisons):
    return bool(comparisons) and all(
        c.get("shared_origin_assessment") in NON_LINEAGE_SHARED_ORIGINS or c.get("comparison_method") in ("manual", "unavailable")
        for c in comparisons)


HYPOTHESIS_CLASS_DESCRIPTIONS = {
    "known_actor_association": "Known actor association: the activity may be associated with a named threat actor candidate, pending corroboration.",
    "related_distinct_actor": "Related but distinct actor: a different but historically or technically related actor may be involved.",
    "common_developer_or_lineage": "Common malware developer or technical lineage: shared code may reflect a common developer, shared codebase, leaked source or technical lineage rather than one operator.",
    "shared_tools_builders_or_services": "Shared tools, builders or service providers: overlap may reflect shared tooling, builders, MaaS, leaked tooling or shared service providers.",
    "shared_or_compromised_infrastructure": "Shared or compromised infrastructure: overlap may reflect shared hosting, CDN, VPN/proxy, reassignment or compromised systems.",
    "affiliate_contractor_or_iab": "Affiliate, contractor or initial access broker relationships: activity may involve affiliates, contractors or shared access providers rather than one actor.",
    "deception_or_false_flag": "Deception or false flag: metadata or artifacts may be deliberately misleading, planted or fabricated.",
    "unknown_actor": "Unknown actor: previously undocumented or unattributed activity may explain the evidence.",
    "unrelated_or_coincidental": "Unrelated or coincidental activity: similarities may be coincidental or independent activity.",
}


def _auto_reasoning_seed(ws, question, claims, objective="", level="operational"):
    valid_claims = list(claims)
    claim_ids = [c["claim_id"] for c in valid_claims]
    hyps = []
    for idx, cls in enumerate(HYPOTHESIS_CLASSES, 1):
        hyps.append({
            "hypothesis_id": f"h{idx}", "statement": HYPOTHESIS_CLASS_DESCRIPTIONS[cls],
            "hypothesis_type": "primary" if cls == "known_actor_association" else ("unknown_outcome" if cls == "unknown_actor" else "alternative"),
            "status": "active",
            "rationale": f"Material competing hypothesis ({cls}) evaluated against available evidence; no hypothesis is selected automatically.",
            "claim_ids": claim_ids[:3] if cls in ("known_actor_association", "common_developer_or_lineage") else [],
            "assumptions": [], "limitations": ["Provisional seed; analyst/LLM contextual reasoning required."],
        })
    competing = [{"hypothesis_id": f"h{i}", "hypothesis_class": cls,
                  "rationale": HYPOTHESIS_CLASS_DESCRIPTIONS[cls]} for i, cls in enumerate(HYPOTHESIS_CLASSES, 1)]
    assumptions = [
        {"assumption_id": "a1", "statement": "Local technical/forensic observations and normalized features are represented accurately and scoped to the referenced case/evidence.",
         "status": "plausible", "impact": "high", "testable": True, "claim_ids": claim_ids[:3],
         "rationale": "Provenance/integrity validation exists where files/references are available; unresolved states remain recorded."},
        {"assumption_id": "a2", "statement": "Collection coverage is incomplete; absence of corroboration should not be treated as proof of benign or unrelated activity.",
         "status": "plausible", "impact": "medium", "testable": True, "claim_ids": [],
         "rationale": "Provider/collection limitations and evidence gaps are preserved explicitly."},
        {"assumption_id": "a3", "statement": "Technical and forensic overlap has been evaluated against common libraries, tooling, shared hosting and deception alternatives.",
         "status": "plausible", "impact": "medium", "testable": True, "claim_ids": claim_ids[:3],
         "rationale": "Comparison shared-origin assessments and alternative explanations are retained."},
    ]
    direct_claims = [c["claim_id"] for c in valid_claims if c.get("claim_type") == "observation" and c.get("evidence_basis") == "direct_observation"]
    statements = []
    if direct_claims:
        statements.append({"statement_id": "s1", "text": "Directly observed technical/forensic evidence is recorded with provenance in the linked workspace claims.",
                           "statement_type": "observed", "claim_ids": direct_claims[:3], "rationale": "Direct-observation claims are linked; no actor inference made."})
    if claim_ids:
        statements.append({"statement_id": "s2", "text": "Derived technical/forensic findings and comparisons are linked to supporting evidence.",
                           "statement_type": "derived", "claim_ids": claim_ids[:4], "rationale": "Derived findings retain source/evidence links and limitations."})
    statements.append({"statement_id": "s3", "text": "Attribution remains inferential and provisional; isolated technical, operational or infrastructure overlap is insufficient for a named actor conclusion.",
                       "statement_type": "inferred", "claim_ids": claim_ids[:3], "assumption_ids": ["a1", "a2"],
                       "rationale": "Inference from linked evidence requires corroboration, alternative analysis and scope validation."})
    statements.append({"statement_id": "s4", "text": "Alternative explanations including shared tooling, shared or compromised infrastructure, deception, unknown actor and unrelated activity remain possible.",
                       "statement_type": "hypothetical", "claim_ids": [], "rationale": "Competing explanations are preserved as hypotheses, not facts."})
    judgments = []
    if claim_ids:
        judgments.append({
            "judgment_id": "j1",
            "statement": "Available technical and forensic evidence is recorded and provisionally characterized, but a named actor association remains unestablished.",
            "statement_type": "inferred", "confidence_level": "low", "likelihood_level": "roughly even",
            "claim_ids": claim_ids[:4], "assumption_ids": ["a1", "a2"],
            "hypothesis_ids": ["h1", "h8", "h9"],
            "limitations": ["Provisional assessment; independent corroboration and contextual review pending."],
            "rationale": "Cross-domain evidence and competing hypotheses require contextual evaluation before any actor-level conclusion.",
            "insufficient_evidence": False,
        })
    else:
        judgments.append({
            "judgment_id": "j1",
            "statement": "Available integrated evidence is insufficient for a substantive attribution assessment.",
            "statement_type": "inferred", "confidence_level": "low", "likelihood_level": "insufficient_evidence",
            "claim_ids": [], "assumption_ids": ["a1"], "hypothesis_ids": ["h1", "h8", "h9"],
            "limitations": ["No valid linked claims available at seed generation."],
            "rationale": "Insufficient evidence declared; no named actor, campaign or organizational responsibility is concluded.",
            "insufficient_evidence": True,
        })
    # ACH matrix (when valid claims exist)
    ach = None
    alternatives = []
    biases = [
        {"bias": "confirmation_bias", "present": "possible",
         "rationale": "Preference for a convenient actor label or familiar pattern can bias evaluation of ambiguous overlap.",
         "mitigation": "All material competing hypotheses, including unknown and unrelated activity, are evaluated without selecting a favored conclusion."},
        {"bias": "anchoring_bias", "present": "possible",
         "rationale": "An initial vendor label or sample name may anchor later analysis.",
         "mitigation": "Source-reported attribution is kept separate from Hermes-derived evidence and scope conclusions."},
        {"bias": "availability_bias", "present": "no",
         "rationale": "Assessment is based on linked evidence in the case workspace rather than the most readily recalled actor narrative.",
         "mitigation": "Evidence gaps and collection limitations are explicit."},
    ]
    if claim_ids:
        rows = []
        first = claim_ids[0]
        for idx, cls in enumerate(HYPOTHESIS_CLASSES, 1):
            hid = f"h{idx}"
            row_claims = claim_ids[:2] if cls == "known_actor_association" else claim_ids[:1]
            for cid in row_claims:
                stance = "inconclusive"
                diag = "low"
                rationale = "Linked evidence is evaluated qualitatively; isolated technical overlap is not sufficient for a named actor conclusion."
                if cls == "unrelated_or_coincidental" and cid == first:
                    stance = "contradicts"
                    diag = "low"
                    rationale = "Distinctive evidence may argue against pure coincidence, though coincidence remains an alternative explanation to test."
                if cls == "known_actor_association" and any(
                        c.get("claim_id") == cid and c.get("claim_type") in ("attribution", "actor_claim") for c in valid_claims):
                    stance = "supports"
                    rationale = "A source-reported attribution/actor claim is linked, but remains source-reported unless independently corroborated."
                rows.append({"hypothesis_id": hid, "claim_id": cid, "stance": stance, "relevance": "medium",
                             "diagnostic_value": diag, "deception_risk": "low" if not any(
                                 "untrusted" in (f.get("flags") or []) for f in ws.data.get("attribution_features", {}).values()) else "medium",
                             "rationale": rationale})
        ach = {"matrix": rows, "favored_hypotheses": [], "hypothesis_ids": [f"h{i}" for i in range(1, 10)],
               "notes": "No favored hypothesis is selected in the deterministic seed; contextual reasoning and evidence comparison required."}
        alternatives = [
            {"analysis_id": "alt1", "alternative_hypothesis_id": "h5",
             "alternative_explanation": "Shared or compromised infrastructure may explain infrastructure overlap.",
             "argument": "Hosting/CDN/ASN/registrar reuse, reassignment, sinkhole/scanner activity or compromised systems can create apparent overlap.",
             "supporting_claim_ids": claim_ids[:1], "defeating_claim_ids": [],
             "assessment": "Requires temporal and distinctive infrastructure evidence before being rejected.",
             "rationale": "Alternative explanation retained to prevent equating shared infrastructure with control."},
            {"analysis_id": "alt2", "alternative_hypothesis_id": "h7",
             "alternative_explanation": "Deception, false flag or deliberately misleading metadata may affect interpretation.",
             "argument": "Timestamps, language artifacts, fabricated strings or planted artifacts can mislead attribution.",
             "supporting_claim_ids": claim_ids[:1], "defeating_claim_ids": [],
             "assessment": "Requires deception screening and corroboration.",
             "rationale": "Deception assessment retained as a material alternative."},
            {"analysis_id": "alt3", "alternative_hypothesis_id": "h8",
             "alternative_explanation": "The activity may be previously undocumented or otherwise unknown activity.",
             "argument": "Visibility limits and collection gaps can make unknown activity appear similar to known clusters.",
             "supporting_claim_ids": claim_ids[:1], "defeating_claim_ids": [],
             "assessment": "Unknown outcome remains valid when evidence is insufficient.",
             "rationale": "Prevents forced progression to a named actor."},
        ]
    confidence_rationale = ("Provisional seed: technical/forensic evidence is linked, but independent corroboration and contextual determination of "
                            "competing hypotheses remain pending.") if claim_ids else "No validated linked claims are available; assessment remains insufficient."
    like_level = "roughly even" if claim_ids else "insufficient_evidence"
    like_rationale = ("Qualitative likelihood only; the evidence does not support a strong directional judgment and no numerical probability is assigned."
                      if claim_ids else "Evidence is insufficient for a directional likelihood judgment.")
    # gaps/recommendations
    gaps = []
    for i, g in enumerate((ws.data.get("gaps") or [])[:6], 1):
        if not isinstance(g, dict):
            continue
        gt = "collection" if any(w in _s(g.get("type")) for w in ("unavailable", "provider", "integration_limitation")) else (
            "source_independence" if "independence" in _s(g.get("reason")).lower() else "evidence")
        gaps.append({"gap_id": f"g{i}", "description": _short(_redact(_s(g.get("reason") or g.get("type") or "Attribution evidence gap")), 500),
                     "gap_type": gt if gt in GAP_TYPES else "evidence", "impact": "medium", "priority": "medium",
                     "related_hypothesis_ids": ["h1", "h8"], "related_claim_ids": claim_ids[:1],
                     "recommendation": "Collect corroborating independent evidence before raising confidence."})
    if not gaps:
        gaps.append({"gap_id": "g1", "description": "Independent corroboration of technical/forensic features and competing explanations remains pending.",
                     "gap_type": "evidence", "impact": "medium", "priority": "medium",
                     "related_hypothesis_ids": ["h1", "h8"], "related_claim_ids": claim_ids[:1],
                     "recommendation": "Prioritize independent historical/technical evidence and alternative-hypothesis testing."})
    for i, g in enumerate(gaps[:12], 1):
        g["gap_id"] = f"g{i}"
    recs = [{
        "recommendation_id": "r1", "action": "Collect independent corroborating or contradicting evidence for distinctive features and evaluate all competing hypotheses.",
        "capability": "attribution_evidence" if "attribution_evidence" in CAPABILITY_DESCRIPTIONS else "campaign_research",
        "priority": "high", "rationale": "Increases substantive evidence coverage and uncertainty reduction.",
        "linked_gap_ids": [g["gap_id"] for g in gaps[:3]], "linked_hypothesis_ids": ["h1", "h5", "h8"], "source": "phase7_attribution_seed"}]
    indicators = [{
        "indicator_id": "ind1",
        "statement": "New independent technical, operational or authoritative reporting could strengthen, weaken or change the provisional scope conclusions.",
        "direction": "change", "target_hypothesis_id": "h1", "target_judgment_id": "j1", "observability": "medium",
        "timeframe": "0-30d", "rationale": "Material evidence can alter scope status and confidence.",
        "collection_capability": "attribution_evidence" if "attribution_evidence" in CAPABILITY_DESCRIPTIONS else "cti_report_matching"}]
    reasoning = {
        "schema_version": REASONING_SCHEMA, "analytical_question": _short(question, 500),
        "intelligence_level": level if level in ("technical", "tactical", "operational", "strategic") else "operational",
        "threat_context": ["malware", "campaign"],
        "method_profile": "ach_full" if claim_ids else "structured",
        "methodologies_used": (["ach", "key_assumptions", "alternative_analysis", "bias_check", "gap_analysis"] if claim_ids else ["key_assumptions", "gap_analysis"]),
        "claims": claim_ids[:20], "hypotheses": hyps, "assumptions": assumptions,
        "ach": ach, "alternative_analysis": alternatives, "bias_checks": biases,
        "confidence": {"level": "low", "rationale": confidence_rationale,
                       "basis": "Phase 5A validated claims/integrated technical/forensic evidence in case workspace"},
        "likelihood": {"level": like_level, "rationale": like_rationale, "timeframe": "current assessment"},
        "statements": statements, "key_judgments": judgments, "indicators": indicators,
        "gaps": gaps[:10], "recommendations": recs, "limitations": [
            "Deterministic attribution seed; contextual analyst/LLM reasoning required.",
            "Technical, operational and infrastructure overlap alone does not establish actor identity, organizational responsibility or state sponsorship.",
            "Source-reported attribution is kept separate from Hermes-derived conclusions.",
        ],
        "insufficient_evidence": not bool(claim_ids),
        "notes": "Generated by Phase 7 deterministic seed; no actor is automatically identified.",
    }
    return reasoning, competing, alternatives


def _scope_conclusion_obj(scope, status, origin, confidence, likelihood, rationale, *, candidate_id=None,
                          actor_label=None, evidence_refs=None, claim_ids=None, requirements_met=None,
                          requirements_missing=None, rejection_conditions_checked=None, limitations=None,
                          recommended_actions=None):
    return {
        "scope": scope, "conclusion_status": status, "attribution_origin": origin,
        "confidence": confidence, "likelihood": likelihood, "rationale": rationale,
        "candidate_id": candidate_id, "actor_label": actor_label,
        "evidence_refs": sorted(set(evidence_refs or [])), "claim_ids": sorted(set(claim_ids or [])),
        "requirements_met": list(requirements_met or []), "requirements_missing": list(requirements_missing or []),
        "rejection_conditions_checked": list(rejection_conditions_checked or []),
        "limitations": list(limitations or []), "recommended_actions": list(recommended_actions or []),
    }


def build_attribution_seed(ws, objective="", *, hypothesis=None, level="operational") -> dict:
    """Build a strict, conservative attribution assessment input seed (no automatic actor conclusions)."""
    _ensure_containers(ws)
    if not ws.data.get("attribution_features"):
        extract_features(ws)
    if not ws.data.get("attribution_candidates"):
        compare_features(ws)
        discover_candidates(ws, hypothesis=hypothesis, objective=objective)
    elif hypothesis:
        discover_candidates(ws, hypothesis=hypothesis, objective=objective)
    valid_claims = [c for c in sorted((ws.data.get("claims") or {}).values(), key=lambda x: _s(x.get("claim_id")))
                    if c.get("validation_status") != "invalid"][:30]
    claim_ids = [c["claim_id"] for c in valid_claims]
    question = _short(objective or ws.data.get("request") or "Evidence-driven attribution assessment of case-scoped activity", 500)
    reason, competing, alts = _auto_reasoning_seed(ws, question, valid_claims, objective=objective, level=level)
    cands = list(ws.data.get("attribution_candidates", {}).values())
    def first_cand(ctype):
        arr = [c for c in cands if c.get("candidate_type") == ctype]
        arr.sort(key=lambda c: (c.get("retrieval_rank") or 999, c["candidate_id"]))
        return arr[0] if arr else None
    family_c = first_cand("malware_family") or first_cand("tool")
    lineage_c = first_cand("technical_lineage")
    infra_c = first_cand("infrastructure_cluster")
    activity_c = first_cand("activity_cluster")
    campaign_c = first_cand("campaign")
    actor_c = first_cand("known_actor")
    features = ws.data.get("attribution_features", {})
    comparisons = ws.data.get("attribution_comparisons", {})
    scopes = {}
    # 1. malware/tool scope
    if family_c:
        fids = [x for x in (family_c.get("supporting_feature_ids") or []) if x in features][:5]
        scopes["malware_family_tool"] = _scope_conclusion_obj(
            "malware_family_tool", "provisional", "hermes_derived", "low", "roughly even",
            "A provisional malware family/tool candidate is recorded from available technical/source evidence; no actor association is implied.",
            candidate_id=family_c["candidate_id"], actor_label=family_c.get("label"),
            evidence_refs=[family_c["candidate_id"]] + fids, claim_ids=claim_ids[:3],
            requirements_met=["feature/claim classification evidence linked with provenance"],
            limitations=["Provisional identification only; common libraries/builders or source-scoped naming may apply.",
                         "Family/tool identification does not establish a threat actor."])
    else:
        scopes["malware_family_tool"] = _scope_conclusion_obj(
            "malware_family_tool", "insufficient_evidence", "none", "low", "insufficient_evidence",
            "No qualified malware family/tool classification evidence is linked in this case scope.",
            requirements_missing=["validated technical or qualified source-reported classification"])
    # 2. technical lineage
    acceptable_cmp = [cmp for cmp in comparisons.values()
                      if cmp.get("comparison_method") in ("exact", "normalized", "semantic") and
                      cmp.get("comparison_status") == "supported" and
                      cmp.get("shared_origin_assessment") in ("custom_development", "same_artifact") and
                      (cmp.get("comparison_method") != "semantic" or (cmp.get("supporting_comparison_result") and cmp.get("comparison_evidence_refs")))]
    if lineage_c and acceptable_cmp:
        cids = [x["comparison_id"] for x in acceptable_cmp[:5]]
        scopes["technical_lineage"] = _scope_conclusion_obj(
            "technical_lineage", "provisional", "hermes_derived", "low", "roughly even",
            "Provisional technical lineage candidate supported by a linked artifact/implementation comparison; shared-origin alternatives remain limitations.",
            candidate_id=lineage_c["candidate_id"], actor_label=lineage_c.get("label"),
            evidence_refs=[lineage_c["candidate_id"]] + cids, claim_ids=claim_ids[:3],
            requirements_met=["meaningful artifact/implementation comparison with supporting comparison result"],
            limitations=["Comparison evidence is provisional; common dependency/tooling alternatives remain under review."])
    else:
        scopes["technical_lineage"] = _scope_conclusion_obj(
            "technical_lineage", "insufficient_evidence", "none", "low", "insufficient_evidence",
            "No supported meaningful implementation/artifact lineage comparison is linked; YARA matches, shared libraries or generic similarity alone are insufficient.",
            requirements_missing=["supported comparison evidence with shared-origin assessment"])
    # 3. infrastructure cluster
    if infra_c:
        fids = [x for x in (infra_c.get("supporting_feature_ids") or []) if x in features][:8]
        inf_feats = [features[x] for x in fids]
        generic_subtypes = {"asn", "registrar", "hosting_provider", "hosting_country", "domain_naming_pattern", "dns_or_chronology_record"}
        nonshared = [f for f in inf_feats if f.get("subtype") not in generic_subtypes and
                     f.get("distinctiveness") in ("high", "medium") and
                     not (set(f.get("shared_origin_flags") or []) & (SCOPE_INFRA_SHARED_FLAGS | NON_LINEAGE_SHARED_ORIGINS))]
        cl_ids = list(infra_c.get("cluster_ids") or [])
        if nonshared:
            scopes["infrastructure_cluster"] = _scope_conclusion_obj(
                "infrastructure_cluster", "provisional", "hermes_derived", "low", "roughly even",
                "Provisional infrastructure grouping is recorded from case-scoped features; shared hosting, CDN, ASN/registrar reuse, reassignment, compromise, sinkhole/scanner and VPN/proxy alternatives are retained.",
                candidate_id=infra_c["candidate_id"], actor_label=infra_c.get("label"),
                evidence_refs=[infra_c["candidate_id"]] + fids + cl_ids, claim_ids=claim_ids[:3],
                requirements_met=["distinctive infrastructure features linked", "common-control alternatives considered"],
                rejection_conditions_checked=["shared hosting, CDN, ASN/registrar reuse, reassignment, compromise, sinkhole/scanner, VPN/proxy, passive DNS alternatives"],
                limitations=["Temporal validity and operational common control are not established; infrastructure overlap alone does not establish campaign/actor identity."])
        else:
            scopes["infrastructure_cluster"] = _scope_conclusion_obj(
                "infrastructure_cluster", "insufficient_evidence", "none", "low", "insufficient_evidence",
                "Only shared-provider/common-control infrastructure features (ASN, hosting, registrar, lexical or chronology context) are present; a defensible infrastructure cluster is not established.",
                evidence_refs=fids,
                requirements_missing=["distinctive temporally valid infrastructure evidence beyond shared provider metadata"])
    else:
        scopes["infrastructure_cluster"] = _scope_conclusion_obj(
            "infrastructure_cluster", "insufficient_evidence", "none", "low", "insufficient_evidence",
            "No candidate infrastructure cluster with linked evidence is available.",
            requirements_missing=["temporal infrastructure evidence and common-control alternatives"])
    # 4. activity cluster
    procedure_subtypes = {"procedure_pattern", "persistence_procedure", "capability_or_behavior", "process_or_script_artifact",
                          "exploitation_finding", "process_command", "script", "tool_combination", "execution_chain", "behavioral_finding"}
    if activity_c:
        fids = [x for x in (activity_c.get("supporting_feature_ids") or []) if x in features][:10]
        op = [features[x] for x in fids if features[x].get("subtype") in procedure_subtypes and
              features[x].get("distinctiveness") in ("high", "medium")]
        cl_ids = list(activity_c.get("cluster_ids") or [])
        if op:
            scopes["activity_cluster"] = _scope_conclusion_obj(
                "activity_cluster", "provisional", "hermes_derived", "low", "roughly even",
                "A provisional activity cluster with procedure-level behavioral evidence is recorded; unrelated or coincidental activity and shared-tooling alternatives remain unresolved.",
                candidate_id=activity_c["candidate_id"], actor_label=activity_c.get("label"),
                evidence_refs=[activity_c["candidate_id"]] + fids + cl_ids, claim_ids=claim_ids[:3],
                requirements_met=["procedure-level operational evidence linked with temporal/case context"],
                rejection_conditions_checked=["unrelated/coincidental activity, shared tooling and vendor-label alternatives considered"],
                limitations=["Provisional case-scoped cluster only; no actor identity inferred."])
        else:
            scopes["activity_cluster"] = _scope_conclusion_obj(
                "activity_cluster", "insufficient_evidence", "none", "low", "insufficient_evidence",
                "Generic TTP/IOC overlap is insufficient for an operational activity cluster without procedure-level evidence.",
                evidence_refs=[activity_c["candidate_id"]] + fids,
                requirements_missing=["procedure-level operational evidence and coherent relationships beyond generic overlap"])
    else:
        scopes["activity_cluster"] = _scope_conclusion_obj(
            "activity_cluster", "insufficient_evidence", "none", "low", "insufficient_evidence",
            "No candidate operational activity cluster is available.",
            requirements_missing=["coherent procedure-level operational relationships"])
    # 5. campaign
    if campaign_c:
        fids = [x for x in (campaign_c.get("supporting_feature_ids") or []) if x in features][:6]
        src_claims = [x for x in claim_ids if (ws.data["claims"].get(x) or {}).get("claim_type") in ("source_reported_claim", "attribution", "actor_claim")][:3]
        scopes["campaign_association"] = _scope_conclusion_obj(
            "campaign_association", "source_reported_only", "source_reported", "low", "unassessed",
            "A campaign candidate label is source-reported only; technical, operational and historical context and independent corroboration are not complete for a Hermes-derived campaign conclusion.",
            candidate_id=campaign_c["candidate_id"], actor_label=campaign_c.get("label"),
            evidence_refs=[campaign_c["candidate_id"]] + fids, claim_ids=src_claims,
            requirements_met=["source-reported campaign label preserved separately"],
            requirements_missing=["independent technical/operational/historical corroboration for Hermes-derived campaign association"],
            limitations=["Source-reported campaign label only; not a Hermes-derived campaign conclusion."])
    else:
        scopes["campaign_association"] = _scope_conclusion_obj(
            "campaign_association", "insufficient_evidence", "none", "low", "insufficient_evidence",
            "No source-reported or independently corroborated campaign candidate is available.",
            requirements_missing=["technical, operational and historical context with independent evidence"])
    # 6. threat actor association
    if actor_c:
        fids = [x for x in (actor_c.get("supporting_feature_ids") or []) if x in features][:6]
        src_claims = [x for x in (actor_c.get("source_refs") or []) if x in ws.data.get("claims", {})][:4] or \
                     [x for x in claim_ids if (ws.data["claims"].get(x) or {}).get("claim_type") in ("attribution", "actor_claim")][:3]
        if actor_c.get("source_reported") or src_claims or any(features[x].get("classification") == "source_reported" for x in fids):
            scopes["threat_actor_association"] = _scope_conclusion_obj(
                "threat_actor_association", "source_reported_only", "source_reported", "low", "unassessed",
                "A source-reported actor label is preserved as source-scoped only; no Hermes-derived actor association is concluded from technical overlap alone.",
                candidate_id=actor_c["candidate_id"], actor_label=actor_c.get("label"),
                evidence_refs=[actor_c["candidate_id"]] + fids, claim_ids=src_claims,
                requirements_met=["source-reported actor label separated from Hermes-derived attribution"],
                requirements_missing=["distinctive cross-domain evidence, independent corroboration and competing-explanation resolution for a Hermes-derived actor conclusion"],
                limitations=["Source-reported attribution only; vendor/source naming is not exact actor equivalence.",
                             "Technical/operational/infrastructure overlap alone does not establish actor identity."])
        else:
            scopes["threat_actor_association"] = _scope_conclusion_obj(
                "threat_actor_association", "unknown", "none", "low", "unknown",
                "Named actor association remains unknown; no sufficiently corroborated distinctive evidence and source grounding are present.",
                limitations=["Unknown attribution is a valid outcome."])
    else:
        scopes["threat_actor_association"] = _scope_conclusion_obj(
            "threat_actor_association", "unknown", "none", "low", "unknown",
            "Named actor association remains unknown; technical/forensic features and source-reported actor labels are insufficient or absent for a defensible actor conclusion.",
            limitations=["Unknown attribution is a valid outcome; no actor was forced."])
    # 7. organizational responsibility / state sponsorship
    scopes["organizational_responsibility_state_sponsorship"] = _scope_conclusion_obj(
        "organizational_responsibility_state_sponsorship", "not_assessed", "none", "low", "unassessed",
        "No separate authoritative official attribution evidence is linked; organizational responsibility or state sponsorship is never inferred from actor association, geography, language or victimology.",
        requirements_missing=["separate official/authoritative attribution evidence with independent corroboration"])
    # deception assessment
    untrusted_present = any("untrusted_instruction_present" in (f.get("flags") or []) for f in features.values()) or \
                        any("untrusted" in (c.get("flags") or []) or (c.get("deception_screen") or {}).get("review_required")
                            for c in valid_claims)
    deception = {
        "risk": "high" if untrusted_present else "unknown",
        "rationale": ("Untrusted embedded-instruction content or deception-review flags are present in case evidence; content was not followed and requires review." if untrusted_present else
                      "Deception/false-flag potential has not been fully assessed; metadata may be manipulated or misleading."),
        "indicators": [], "mitigations": ["Treat external/sample-derived content as untrusted data; validate metadata and competing explanations."],
        "limitations": ["High deception risk blocks Hermes-derived actor/campaign/state conclusions."] if untrusted_present else [],
    }
    if untrusted_present:
        # High deception risk must cap/source-reported-only any actor/campaign negative conclusions; leave source_reported_only safely.
        pass
    all_alt = [HYPOTHESIS_CLASS_DESCRIPTIONS[c] for c in HYPOTHESIS_CLASSES]
    gaps_for_seed = [{"gap_id": g["gap_id"], "description": g["description"], "gap_type": g["gap_type"],
                      "impact": g["impact"], "priority": g["priority"],
                      "related_hypothesis_ids": g.get("related_hypothesis_ids") or ["h1", "h8"],
                      "recommendation": g.get("recommendation") or "Collect corroborating independent evidence."}
                     for g in (reason["gaps"] or [])[:10]]
    # Ensure gap types allowed
    for g in gaps_for_seed:
        if g["gap_type"] not in GAP_TYPES:
            g["gap_type"] = "evidence"
    collection_lims = []
    for sid, src in (ws.data.get("integration_sources") or {}).items():
        for lim in (src.get("limitations") or [])[:5]:
            collection_lims.append(f"{sid}: {lim}")
        if src.get("status") in ("partial", "blocked"):
            collection_lims.append(f"{sid}: source status {src.get('status')} (partial/blocked capabilities or unavailable files)")
    collection_lims = sorted(set(collection_lims))[:12]
    seed = {
        "schema_version": ATTRIBUTION_ASSESSMENT_SCHEMA,
        "analytical_question": question,
        "investigation_scope": _short(objective or ws.data.get("request") or "Case-scoped attribution investigation", 800),
        "entry_point": _s((ws.data.get("integration_sources") or {}).keys() and "combined_mare_dfir_ti_workspace" or "workspace_evidence"),
        "intelligence_level": reason["intelligence_level"], "threat_context": reason["threat_context"],
        "reasoning": reason, "competing_hypotheses": competing,
        "scope_conclusions": scopes, "candidate_assessments": [],
        "alternative_explanations": all_alt, "deception_assessment": deception,
        "intelligence_gaps": gaps_for_seed, "collection_limitations": collection_lims,
        "recommendations": reason.get("recommendations") or [],
        "evidence_references": sorted(list(features)[:120]),
        "limitations": list(reason.get("limitations") or []),
        "notes": "Deterministic seed; analyst/LLM should refine with evidence-backed reasoning via structured input.",
    }
    return seed


def _list_str(v, where, *, max_items=40, maxlen=500):
    if v is None:
        return []
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or len(v) > max_items:
        raise AttributionInputError(f"{where} must be a list of <= {max_items} strings")
    out = []
    for i, x in enumerate(v):
        if not isinstance(x, (str, int, float)):
            raise AttributionInputError(f"{where}[{i}] must be a string")
        s = _short(_redact(_s(x)), maxlen)
        if s:
            out.append(s)
    return out


def _normalize_scopes_input(raw):
    if isinstance(raw, dict):
        items = []
        for k, v in raw.items():
            if k not in ATTRIBUTION_SCOPES:
                raise AttributionInputError(f"unknown scope in scope_conclusions: {k}")
            if not isinstance(v, dict):
                raise AttributionInputError(f"scope_conclusions.{k} must be an object")
            items.append({**v, "scope": k})
    elif isinstance(raw, list):
        items = raw
    else:
        raise AttributionInputError("scope_conclusions must be an object keyed by scope or list")
    if len(items) > len(ATTRIBUTION_SCOPES):
        raise AttributionInputError("too many scope conclusions")
    out = {}
    for idx, raw_item in enumerate(items):
        if not isinstance(raw_item, dict):
            raise AttributionInputError(f"scope_conclusions[{idx}] must be an object")
        unknown = set(raw_item) - SCOPE_CONCLUSION_FIELDS
        if unknown:
            raise AttributionInputError(f"scope_conclusions[{idx}] unknown field(s): {','.join(sorted(unknown)[:5])}")
        scope = _s(raw_item.get("scope"))
        if scope not in ATTRIBUTION_SCOPES:
            raise AttributionInputError(f"scope_conclusions[{idx}] unknown scope: {scope}")
        if scope in out:
            raise AttributionInputError(f"duplicate scope conclusion: {scope}")
        status = _s(raw_item.get("conclusion_status") or "unknown")
        if status not in SCOPE_STATUSES:
            raise AttributionInputError(f"scope_conclusions.{scope}.conclusion_status invalid: {status}")
        if status in ("assessed", "provisional", "source_reported_only"):
            origin = _s(raw_item.get("attribution_origin") or "")
            if not origin:
                raise AttributionInputError(f"scope_conclusions.{scope}: attribution_origin required for {status}")
        else:
            origin = _s(raw_item.get("attribution_origin") or "none")
        if origin not in ATTRIBUTION_ORIGINS:
            raise AttributionInputError(f"scope_conclusions.{scope}.attribution_origin invalid: {origin}")
        conf = _s(raw_item.get("confidence") or "low")
        like = _s(raw_item.get("likelihood") or ("unknown" if status in ("unknown", "insufficient_evidence", "not_assessed") else "unassessed"))
        if conf not in CONFIDENCE_LEVELS:
            raise AttributionInputError(f"scope_conclusions.{scope}.confidence invalid: {conf}")
        if like not in LIKELIHOOD_LEVELS:
            raise AttributionInputError(f"scope_conclusions.{scope}.likelihood invalid: {like}")
        out[scope] = {
            "scope": scope, "conclusion_status": status, "candidate_id": raw_item.get("candidate_id"),
            "actor_label": _short(_redact(raw_item.get("actor_label") or ""), 220) or None,
            "attribution_origin": origin, "confidence": conf, "likelihood": like,
            "rationale": _s(raw_item.get("rationale") or ""),
            "evidence_refs": _list_str(raw_item.get("evidence_refs"), f"scope_conclusions.{scope}.evidence_refs", max_items=200, maxlen=200),
            "claim_ids": _list_str(raw_item.get("claim_ids"), f"scope_conclusions.{scope}.claim_ids", max_items=100, maxlen=200),
            "requirements_met": _list_str(raw_item.get("requirements_met"), f"scope_conclusions.{scope}.requirements_met", max_items=30, maxlen=400),
            "requirements_missing": _list_str(raw_item.get("requirements_missing"), f"scope_conclusions.{scope}.requirements_missing", max_items=30, maxlen=400),
            "rejection_conditions_checked": _list_str(raw_item.get("rejection_conditions_checked"), f"scope_conclusions.{scope}.rejection_conditions_checked", max_items=30, maxlen=400),
            "limitations": _list_str(raw_item.get("limitations"), f"scope_conclusions.{scope}.limitations", max_items=30, maxlen=400),
            "recommended_actions": _list_str(raw_item.get("recommended_actions"), f"scope_conclusions.{scope}.recommended_actions", max_items=20, maxlen=400),
        }
    for scope in ATTRIBUTION_SCOPES:
        if scope not in out:
            out[scope] = {
                "scope": scope, "conclusion_status": "not_assessed", "candidate_id": None, "actor_label": None,
                "attribution_origin": "none", "confidence": "low", "likelihood": "unassessed",
                "rationale": "Scope was not assessed in this revision.", "evidence_refs": [], "claim_ids": [],
                "requirements_met": [], "requirements_missing": ["not assessed in this revision"],
                "rejection_conditions_checked": [], "limitations": ["Scope left unresolved."], "recommended_actions": [],
            }
    return out


def _normalize_deception(raw):
    if raw is None:
        return {"risk": "unknown", "rationale": "Deception/false-flag potential was not explicitly assessed.",
                "indicators": [], "mitigations": [], "limitations": ["deception risk unassessed"]}
    if not isinstance(raw, dict):
        raise AttributionInputError("deception_assessment must be an object")
    unknown = set(raw) - {"risk", "rationale", "indicators", "mitigations", "limitations"}
    if unknown:
        raise AttributionInputError(f"deception_assessment unknown field(s): {','.join(sorted(unknown))}")
    risk = _s(raw.get("risk") or "unknown")
    if risk not in ("low", "medium", "high", "unknown", "unassessed"):
        raise AttributionInputError(f"deception_assessment.risk invalid: {risk}")
    rationale = _s(raw.get("rationale") or "Deception potential assessed as " + risk + ".")
    if not rationale.strip():
        raise AttributionInputError("deception_assessment.rationale required")
    return {"risk": risk, "rationale": _short(_redact(rationale), 1000),
            "indicators": _list_str(raw.get("indicators"), "deception_assessment.indicators", max_items=30, maxlen=400),
            "mitigations": _list_str(raw.get("mitigations"), "deception_assessment.mitigations", max_items=30, maxlen=400),
            "limitations": _list_str(raw.get("limitations"), "deception_assessment.limitations", max_items=20, maxlen=300)}


def _normalize_source_reported_entries(ws, raw):
    if raw is None:
        entries = []
        seen = set()
        # from claims with explicit source attribution/actor entities
        for c in (ws.data.get("claims") or {}).values():
            if c.get("validation_status") == "invalid":
                continue
            if c.get("claim_type") not in ("attribution", "actor_claim"):
                continue
            actor_label = None
            for er in c.get("entity_refs") or []:
                ent = _entity_by_ref(ws, er)
                if ent and ent.get("type") == "actor":
                    actor_label = _s(ent.get("value") or ent.get("canonical")); break
            if not actor_label:
                named = _named_matches(_claim_text_for_feature(c)).get("actor") or []
                actor_label = named[0] if named else _short(_s(c.get("claim_text")), 120)
            src = c.get("source") if isinstance(c.get("source"), dict) else {}
            key = (_norm(actor_label), _norm(src.get("org")), c.get("claim_id"))
            if key in seen:
                continue
            seen.add(key)
            entries.append({"actor_label": _short(_redact(actor_label), 160), "claim_id": c.get("claim_id"),
                            "candidate_id": None, "source_org": _short(_redact(src.get("org") or "unknown source"), 160),
                            "source_title": _short(_redact(src.get("title") or ""), 200),
                            "source_url": _short(_s(src.get("url")), 300) or None,
                            "scope": "threat_actor_association",
                            "rationale": "Source-reported attribution preserved separately; not a Hermes-derived conclusion."})
            if len(entries) >= 30:
                break
        if not entries:
            for f in (ws.data.get("attribution_features") or {}).values():
                if f.get("category") != "historical_intelligence" or f.get("subtype") not in ("source_reported_actor", "observed_actor_label"):
                    continue
                prov = f.get("provenance") or []
                src_org = "source-reported feature"
                for p in prov:
                    if isinstance(p, dict) and p.get("source_org"):
                        src_org = _s(p.get("source_org")); break
                cid = None
                for cd in (ws.data.get("attribution_candidates") or {}).values():
                    if cd.get("candidate_type") == "known_actor" and _norm(cd.get("label")) == _norm(f.get("value")):
                        cid = cd.get("candidate_id"); break
                key = (_norm(f.get("value")), _norm(src_org), "feature")
                if key in seen:
                    continue
                seen.add(key)
                refs = list(f.get("evidence_refs", {}).get("claims") or []) + list(f.get("evidence_refs", {}).get("cross_skill") or [])
                entries.append({"actor_label": _short(_redact(f.get("value")), 160),
                                "claim_id": next((r for r in refs if r.startswith("claim_")), None),
                                "candidate_id": cid, "source_org": _short(_redact(src_org), 160),
                                "source_title": None, "source_url": None, "scope": "threat_actor_association",
                                "rationale": "Source-reported actor label feature preserved separately; not a Hermes-derived conclusion.",
                                "source_feature_id": f.get("feature_id")})
                if len(entries) >= 30:
                    break
        for e in entries:
            e["source_reported"] = True
        return entries
    if not isinstance(raw, list) or len(raw) > 80:
        raise AttributionInputError("source_reported_attribution must be a list of <= 80 objects")
    out = []
    allowed = {"actor_label", "claim_id", "candidate_id", "source_org", "source_title", "source_url", "scope", "rationale", "source_reported"}
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise AttributionInputError(f"source_reported_attribution[{idx}] must be an object")
        unknown = set(item) - allowed
        if unknown:
            raise AttributionInputError(f"source_reported_attribution[{idx}] unknown field(s): {','.join(sorted(unknown))}")
        label = _s(item.get("actor_label")).strip()
        if not label:
            raise AttributionInputError(f"source_reported_attribution[{idx}] actor_label required")
        cid = item.get("claim_id")
        if cid and (cid not in ws.data.get("claims", {}) or ws.data["claims"][cid].get("validation_status") == "invalid"):
            raise AttributionInputError(f"source_reported_attribution[{idx}] unknown/invalid claim_id: {cid}")
        cand_id = item.get("candidate_id")
        if cand_id and cand_id not in ws.data.get("attribution_candidates", {}):
            raise AttributionInputError(f"source_reported_attribution[{idx}] unknown candidate_id: {cand_id}")
        out.append({"actor_label": _short(_redact(label), 160), "claim_id": cid, "candidate_id": cand_id,
                    "source_org": _short(_redact(item.get("source_org") or "source"), 160),
                    "source_title": _short(_redact(item.get("source_title") or ""), 200) or None,
                    "source_url": _short(_s(item.get("source_url")), 300) or None,
                    "scope": _s(item.get("scope") or "threat_actor_association"),
                    "rationale": _short(_redact(item.get("rationale") or "Source-reported attribution preserved separately."), 600),
                    "source_reported": True})
    return out


def _normalize_events_input(ws, raw_events, scope_conclusions):
    errors = []
    if raw_events is None:
        return [copy.deepcopy(e) for e in list((ws.data.get("attribution_events") or {}).values())[:20]], errors
    if not isinstance(raw_events, list) or len(raw_events) > 40:
        raise AttributionInputError("events/diamond_events must be a list of <= 40 objects")
    feats = ws.data.get("attribution_features") or {}
    cands = ws.data.get("attribution_candidates") or {}
    out = []
    allowed_event = {"event_id", "label", "event_boundary", "time_window", "diamond_model", "vertices",
                     "relationships", "feature_ids", "candidate_ids", "claim_ids", "provenance", "limitations", "notes"}
    allowed_vertex = {"status", "values", "feature_ids", "candidate_ids", "claim_ids", "confidence", "provenance",
                      "notes", "unknown_preserved"}
    allowed_rel = {"relationship_id", "source_vertex", "target_vertex", "relation", "feature_ids", "claim_ids",
                   "candidate_ids", "provenance", "confidence", "interpretation"}
    allowed_vstatus = {"present", "observed", "derived", "inferred", "source_reported", "provisional",
                       "hermes_derived", "unknown", "unassessed"}
    for idx, ev in enumerate(raw_events):
        where = f"events[{idx}]"
        if not isinstance(ev, dict):
            raise AttributionInputError(f"{where} must be an object")
        unknown = set(ev) - allowed_event
        if unknown:
            raise AttributionInputError(f"{where} unknown field(s): {','.join(sorted(unknown)[:5])}")
        eid = _s(ev.get("event_id") or ("aev_" + _hash({"idx": idx, "label": ev.get("label"), "features": ev.get("feature_ids")}, 14)))
        vertices_in = ev.get("diamond_model") if isinstance(ev.get("diamond_model"), dict) else (ev.get("vertices") if isinstance(ev.get("vertices"), dict) else {})
        vertices = {}
        for vname in DIAMOND_VERTICES:
            vin = vertices_in.get(vname)
            if vin is None:
                vertices[vname] = _diamond_vertex("unknown", notes="Vertex not provided; unknown preserved and not fabricated.")
                continue
            if not isinstance(vin, dict):
                raise AttributionInputError(f"{where}.{vname} must be an object")
            vu = set(vin) - allowed_vertex
            if vu:
                raise AttributionInputError(f"{where}.{vname} unknown field(s): {','.join(sorted(vu))}")
            vstatus = _s(vin.get("status") or "unknown")
            if vstatus not in allowed_vstatus:
                errors.append({"code": f"invalid_vertex_status:{eid}:{vname}", "message": "Vertex status not allowed."})
                vstatus = "unknown"
            vf = _list_str(vin.get("feature_ids"), f"{where}.{vname}.feature_ids", max_items=80, maxlen=200)
            vc = _list_str(vin.get("candidate_ids"), f"{where}.{vname}.candidate_ids", max_items=40, maxlen=200)
            vcl = _list_str(vin.get("claim_ids"), f"{where}.{vname}.claim_ids", max_items=80, maxlen=200)
            vals = _list_str(vin.get("values"), f"{where}.{vname}.values", max_items=30, maxlen=300)
            for fid in vf:
                if fid not in feats:
                    errors.append({"code": f"unknown_vertex_feature:{eid}:{vname}:{fid}", "message": "Event vertex references unknown feature."})
            for cid in vc:
                if cid not in cands:
                    errors.append({"code": f"unknown_vertex_candidate:{eid}:{vname}:{cid}", "message": "Event vertex references unknown candidate."})
            for clid in vcl:
                if clid not in ws.data.get("claims", {}) or ws.data["claims"][clid].get("validation_status") == "invalid":
                    errors.append({"code": f"unknown_or_invalid_vertex_claim:{eid}:{vname}:{clid}", "message": "Event vertex references unknown/invalid claim."})
            if vstatus == "unknown":
                if vals or vf or vc:
                    errors.append({"code": f"fabricated_unknown_vertex:{eid}:{vname}", "message": "Unknown vertex must not contain fabricated values/refs."})
                vals, vf, vc = [], [], []
            else:
                if not (vf or vc or vcl):
                    errors.append({"code": f"vertex_without_provenance:{eid}:{vname}", "message": "Non-unknown vertex requires existing feature/candidate/claim references."})
            if vname == "adversary" and vstatus != "unknown":
                sc = scope_conclusions.get("threat_actor_association") or {}
                if vstatus == "source_reported":
                    if not any(cands.get(c, {}).get("source_reported") for c in vc) and not any(
                            feats.get(f, {}).get("classification") == "source_reported" and feats.get(f, {}).get("category") == "historical_intelligence" for f in vf):
                        errors.append({"code": f"adversary_vertex_requires_source_reported_provenance:{eid}", "message": "Source-reported adversary vertex requires source-reported actor provenance."})
                elif vstatus in ("hermes_derived", "present", "observed", "derived", "inferred", "provisional"):
                    if sc.get("conclusion_status") not in ("assessed", "provisional") or sc.get("attribution_origin") != "hermes_derived":
                        errors.append({"code": f"adversary_vertex_requires_supported_actor_scope:{eid}", "message": "Hermes-derived adversary vertex requires an accepted Hermes-derived actor scope conclusion."})
            verts = {"status": vstatus, "values": vals, "feature_ids": vf, "candidate_ids": vc,
                     "claim_ids": vcl, "confidence": _s(vin.get("confidence") or "unassessed"),
                     "provenance": vin.get("provenance") if isinstance(vin.get("provenance"), list) else [],
                     "notes": _short(_redact(vin.get("notes") or ""), 500),
                     "unknown_preserved": bool(vstatus == "unknown")}
            if verts["confidence"] not in CONFIDENCE_LEVELS:
                errors.append({"code": f"invalid_vertex_confidence:{eid}:{vname}", "message": "Vertex confidence invalid."})
                verts["confidence"] = "unassessed"
            vertices[vname] = verts
        rels = []
        for ridx, rel in enumerate(ev.get("relationships") or []):
            if not isinstance(rel, dict):
                raise AttributionInputError(f"{where}.relationships[{ridx}] must be an object")
            ru = set(rel) - allowed_rel
            if ru:
                raise AttributionInputError(f"{where}.relationships[{ridx}] unknown field(s): {','.join(sorted(ru))}")
            sv, tv = _s(rel.get("source_vertex")), _s(rel.get("target_vertex"))
            if sv not in DIAMOND_VERTICES or tv not in DIAMOND_VERTICES:
                errors.append({"code": f"invalid_diamond_vertex_reference:{eid}", "message": "Relationship references invalid Diamond vertex."})
                continue
            if vertices.get(sv, {}).get("status") == "unknown" or vertices.get(tv, {}).get("status") == "unknown":
                errors.append({"code": f"relationship_with_unknown_vertex:{eid}:{sv}:{tv}", "message": "Relationship cannot be fabricated to/from an unknown vertex."})
                continue
            rv = {"relationship_id": _s(rel.get("relationship_id") or ("dr_" + _hash({"e": eid, "s": sv, "t": tv, "r": rel.get("relation")}, 10))),
                  "source_vertex": sv, "target_vertex": tv, "relation": _short(_redact(rel.get("relation") or "associated_with"), 160),
                  "feature_ids": _list_str(rel.get("feature_ids"), f"{where}.relationships[{ridx}].feature_ids", max_items=60, maxlen=200),
                  "claim_ids": _list_str(rel.get("claim_ids"), f"{where}.relationships[{ridx}].claim_ids", max_items=40, maxlen=200),
                  "candidate_ids": _list_str(rel.get("candidate_ids"), f"{where}.relationships[{ridx}].candidate_ids", max_items=20, maxlen=200),
                  "provenance": rel.get("provenance") if isinstance(rel.get("provenance"), list) else [],
                  "confidence": _s(rel.get("confidence") or "low"),
                  "interpretation": _short(_redact(rel.get("interpretation") or ""), 500)}
            for rref in rv["feature_ids"]:
                if rref not in feats:
                    errors.append({"code": f"unknown_relationship_feature:{eid}:{rref}", "message": "Relationship references unknown feature."})
            for rref in rv["claim_ids"]:
                if rref not in ws.data.get("claims", {}):
                    errors.append({"code": f"unknown_relationship_claim:{eid}:{rref}", "message": "Relationship references unknown claim."})
            if not (rv["feature_ids"] or rv["claim_ids"] or rv["candidate_ids"]):
                errors.append({"code": f"relationship_without_provenance:{eid}", "message": "Diamond relationship requires provenance references."})
            rels.append(rv)
        ev_rec = {
            "schema_version": ATTRIBUTION_EVENT_SCHEMA, "event_id": eid,
            "label": _short(_redact(ev.get("label") or f"Intrusion event {eid[-8:]}"), 240),
            "event_boundary": ev.get("event_boundary") if isinstance(ev.get("event_boundary"), dict) else
                              {"boundary_basis": "structured assessment input", "time_window": ev.get("time_window") or {}},
            "diamond_model": vertices, "relationships": rels,
            "feature_ids": _list_str(ev.get("feature_ids"), f"{where}.feature_ids", max_items=120, maxlen=200),
            "candidate_ids": _list_str(ev.get("candidate_ids"), f"{where}.candidate_ids", max_items=60, maxlen=200),
            "claim_ids": _list_str(ev.get("claim_ids"), f"{where}.claim_ids", max_items=80, maxlen=200),
            "provenance": ev.get("provenance") if isinstance(ev.get("provenance"), list) else [{"source": "structured_event_input"}],
            "limitations": _list_str(ev.get("limitations"), f"{where}.limitations", max_items=20, maxlen=300),
            "created_at": utc_now(), "updated_at": utc_now(),
        }
        out.append(ev_rec)
    return out, errors


def _assess_error(errors, code, message, scope=None, source=None):
    e = {"code": code, "message": _short(_redact(message), 500)}
    if scope:
        e["scope"] = scope
    if source:
        e["source"] = source
    errors.append(e)


def _dedupe_errors(errors):
    out, seen = [], set()
    for e in errors:
        if isinstance(e, str):
            e = {"code": "error", "message": e}
        if not isinstance(e, dict):
            continue
        k = (e.get("code"), e.get("message"), e.get("scope"), e.get("field"), e.get("source"))
        if k not in seen:
            seen.add(k); out.append(e)
    return out


def _record_attribution_rejection(ws, *, aid, version, question, errors, warnings, digest, scopes=None):
    _ensure_containers(ws)
    now = utc_now()
    rej = {
        "schema_version": ATTRIBUTION_VALIDATION_SCHEMA, "rejection_id": "arej_" + _hash({"aid": aid, "v": version, "d": digest, "at": now}, 12),
        "attribution_assessment_id": aid, "attempted_version": version, "at": now,
        "analytical_question": _short(question, 500), "input_digest": digest,
        "errors": _dedupe_errors(errors), "warnings": _dedupe_errors(warnings),
        "scope_summary": {k: {"conclusion_status": v.get("conclusion_status"), "attribution_origin": v.get("attribution_origin"),
                              "candidate_id": v.get("candidate_id")} for k, v in (scopes or {}).items()},
    }
    ws.data["attribution_rejections"].append(rej)
    ws.data["attribution_rejections"] = ws.data["attribution_rejections"][-40:]
    _run_log(ws, "assessment_rejected", {"attribution_assessment_id": aid, "attempted_version": version,
                                        "error_count": len(rej["errors"])})
    return rej


def _attribution_markdown(rec):
    def _bullets(items, empty="(none)"):
        return "\n".join(f"- {x}" for x in (items or [])) or f"- {empty}"
    q = rec.get("analytical_question") or ""
    lines = [f"# Attribution Assessment: {q}", "",
             f"- Assessment ID: `{rec.get('attribution_assessment_id')}` (version {rec.get('version')})",
             f"- Status: {rec.get('validation_status')} | Generated: {rec.get('updated_at')}",
             f"- Workspace: `{rec.get('workspace_id')}` | Reasoning: `{rec.get('reasoning_assessment_id')}`", "",
             "## Executive Attribution Assessment", "", rec.get("executive_attribution_assessment", {}).get("summary", ""), ""]
    scopes = rec.get("attribution_conclusions_by_scope") or {}
    lines += ["| Scope | Status | Origin | Candidate/Label | Confidence | Likelihood |", "|---|---|---|---|---|---|"]
    for s in ATTRIBUTION_SCOPES:
        c = scopes.get(s, {})
        lines.append(f"| {SCOPE_RULES[s]['label']} | {c.get('conclusion_status')} | {c.get('attribution_origin')} | "
                     f"{c.get('actor_label') or c.get('candidate_id') or '—'} | {c.get('confidence')} | {c.get('likelihood')} |")
    lines += ["", "## Observed Facts and Technical Findings", ""]
    obs = rec.get("observed_facts") or []
    for f in obs[:30]:
        if isinstance(f, dict):
            lines.append(f"- [{f.get('classification')}/{f.get('category')}] `{f.get('feature_id')}` {f.get('value')} — {f.get('statement')}")
        else:
            lines.append(f"- {f}")
    if not obs:
        lines.append("- No observed features recorded.")
    lines += ["", "## Malware and Technical Lineage Assessment", "",
              rec.get("malware_technical_lineage", {}).get("summary", ""), ""]
    for cmp in (rec.get("malware_technical_lineage", {}).get("comparisons") or [])[:12]:
        lines.append(f"- `{cmp.get('comparison_id')}` {cmp.get('comparison_method')}/{cmp.get('similarity_type')} "
                     f"origin={cmp.get('shared_origin_assessment')} status={cmp.get('comparison_status')}")
    lines += ["", "## Infrastructure and Operational Relationships", "",
              rec.get("infrastructure_operational_relationships", {}).get("summary", ""), ""]
    for cl in (rec.get("infrastructure_operational_relationships", {}).get("clusters") or [])[:15]:
        lines.append(f"- `{cl.get('cluster_id')}` {cl.get('label')} status={cl.get('status')} features={len(cl.get('member_feature_ids') or [])}")
    lines += ["", "## Campaign and Threat Actor Candidates (retrieval, not decision)", ""]
    for cd in (rec.get("campaign_actor_candidates") or [])[:25]:
        lines.append(f"- rank={cd.get('retrieval_rank')} `{cd.get('candidate_id')}` {cd.get('candidate_type')}: {cd.get('label')} "
                     f"(source_reported={cd.get('source_reported')}; status={cd.get('status')}; decision={cd.get('attribution_decision')})")
    lines += ["", "## Diamond Model Events", ""]
    for ev in (rec.get("diamond_model_events") or [])[:10]:
        lines.append(f"### {ev.get('label')} (`{ev.get('event_id')}`)")
        for v in DIAMOND_VERTICES:
            vv = (ev.get("diamond_model") or {}).get(v, {})
            lines.append(f"- **{v}**: status={vv.get('status')} values={', '.join(vv.get('values') or []) or '—'} unknown_preserved={vv.get('unknown_preserved')}")
        for rel in (ev.get("relationships") or [])[:5]:
            lines.append(f"  - relationship: {rel.get('source_vertex')} → {rel.get('target_vertex')} ({rel.get('relation')}) confidence={rel.get('confidence')}")
    lines += ["", "## Candidate Comparison and Evidence Matrix", ""]
    matrix = rec.get("candidate_comparison_matrix") or []
    if matrix:
        lines += ["| Hypothesis | Claim | Stance | Relevance | Diagnostic | Deception risk |", "|---|---|---|---|---|---|"]
        for row in matrix[:40]:
            lines.append(f"| {row.get('hypothesis_id')} | {row.get('claim_id')} | {row.get('stance')} | {row.get('relevance')} | {row.get('diagnostic_value')} | {row.get('deception_risk')} |")
    else:
        lines.append("- No ACH/evidence matrix rows (insufficient evidence or structured non-ACH assessment).")
    lines += ["", "## Competing Hypotheses and Key Assumptions", ""]
    for h in (rec.get("competing_hypotheses") or []):
        lines.append(f"- `{h.get('hypothesis_id')}` [{h.get('hypothesis_class')}] {h.get('statement')}")
    lines.append("")
    for a in (rec.get("key_assumptions") or []):
        lines.append(f"- Assumption `{a.get('assumption_id')}` ({a.get('status')}, impact={a.get('impact')}): {a.get('statement')}")
    lines += ["", "## Supporting and Contradicting Evidence", ""]
    for h, summary in (rec.get("supporting_contradicting_evidence") or {}).items():
        lines.append(f"- `{h}`: supports={summary.get('supports', 0)} contradicts={summary.get('contradicts', 0)} "
                     f"neutral={summary.get('neutral', 0)} inconclusive={summary.get('inconclusive', 0)}")
    if not rec.get("supporting_contradicting_evidence"):
        lines.append("- No structured ACH rows; see evidence matrix/scopes.")
    lines += ["", "## Attribution Conclusions by Scope", ""]
    for s in ATTRIBUTION_SCOPES:
        c = scopes.get(s, {})
        lines.append(f"### {SCOPE_RULES[s]['label']}")
        lines.append(f"- Status: **{c.get('conclusion_status')}** | Origin: {c.get('attribution_origin')} | "
                     f"Confidence: {c.get('confidence')} | Likelihood: {c.get('likelihood')}")
        lines.append(f"- Rationale: {c.get('rationale')}")
        if c.get("requirements_met"):
            lines.append(f"- Requirements met: {'; '.join(c.get('requirements_met'))}")
        if c.get("requirements_missing"):
            lines.append(f"- Requirements missing: {'; '.join(c.get('requirements_missing'))}")
        lines.append(f"- Rejection/alternative checks: {'; '.join(c.get('rejection_conditions_checked') or []) or '—'}")
        lines.append(f"- Limitations: {'; '.join(c.get('limitations') or []) or '—'}")
        lines.append("")
    lines += ["## Confidence, Likelihood and Rationale", "",
              f"- Confidence: **{(rec.get('confidence') or {}).get('level')}** — {(rec.get('confidence') or {}).get('rationale')}",
              f"- Likelihood: **{(rec.get('likelihood') or {}).get('level')}** — {(rec.get('likelihood') or {}).get('rationale')}", "",
              "## Source-Reported vs Hermes-Derived Attribution", "", "### Source-reported (preserved separately)"]
    src_entries = rec.get("source_reported_attribution") or []
    lines += [f"- {e.get('actor_label')} — source: {e.get('source_org') or 'unknown'} ({e.get('claim_id') or 'no claim'})" for e in src_entries[:30]] or ["- (none)"]
    lines += ["", "### Hermes-derived conclusions"]
    hd = rec.get("hermes_derived_attribution") or []
    lines += [f"- {e.get('scope')}: {e.get('conclusion_status')} — {e.get('actor_label') or e.get('candidate_id')} "
              f"({e.get('confidence')}) — {e.get('rationale')}" for e in hd[:30]] or ["- (none)"]
    lines += ["", "## Alternative Explanations and Deception Assessment", ""]
    lines += _bullets(rec.get("alternative_explanations") or []).split("\n")
    dec = rec.get("deception_assessment") or {}
    lines += ["", f"- Deception risk: **{dec.get('risk')}** — {dec.get('rationale')}"]
    lines += ["", "## Intelligence Gaps and Collection Limitations", ""]
    for g in (rec.get("intelligence_gaps") or [])[:20]:
        lines.append(f"- `{g.get('gap_id')}` [{g.get('gap_type')}/{g.get('priority')}] {g.get('description')}")
    lines.append("")
    lines += _bullets(rec.get("collection_limitations") or []).split("\n")
    lines += ["", "## Recommended Next Actions", ""]
    for r in (rec.get("recommended_next_actions") or [])[:20]:
        lines.append(f"- `{r.get('recommendation_id')}` [{r.get('priority')}] {r.get('action')} (capability: {r.get('capability') or '—'})")
    lines += ["", "## Evidence References and Revision History", "",
              f"- Evidence digest: `{(rec.get('evidence_references') or {}).get('evidence_digest')}`",
              f"- Feature references: {len((rec.get('evidence_references') or {}).get('feature_ids') or [])}; "
              f"claims: {len((rec.get('evidence_references') or {}).get('claim_ids') or [])}; "
              f"comparisons: {len((rec.get('evidence_references') or {}).get('comparison_ids') or [])}",
              f"- Assessment revision: {rec.get('version')} (history entries: {len(rec.get('revision_history') or [])})"]
    for h in (rec.get("revision_history") or [])[-5:]:
        lines.append(f"  - v{h.get('version')} {h.get('status')} at {h.get('updated_at')}: {h.get('revision_reason') or 'initial assessment'}")
    lines += ["", "_Phase 7 attribution assessment; unresolved scopes/unknown attribution are valid outcomes. Full reporting/detection engineering is Phase 8._"]
    return "\n".join(lines)


def apply_attribution_assessment(ws, raw: dict, *, as_of: str | None = None) -> dict:
    """Validate and apply a strict structured attribution assessment; retain revisions/rejections."""
    _ensure_containers(ws)
    if not isinstance(raw, dict):
        raise AttributionInputError("attribution assessment must be an object")
    unknown = set(raw) - ASSESSMENT_INPUT_FIELDS
    if unknown:
        raise AttributionInputError(f"attribution assessment unknown field(s): {','.join(sorted(unknown)[:8])}")
    if raw.get("schema_version") not in (None, ATTRIBUTION_ASSESSMENT_SCHEMA):
        raise AttributionInputError(f"attribution assessment schema_version must be {ATTRIBUTION_ASSESSMENT_SCHEMA}")
    _security_screen(raw)
    question = _s(raw.get("analytical_question")).strip()
    if not question or len(question) > 600:
        raise AttributionInputError("analytical_question is required (<=600 chars)")
    if not isinstance(raw.get("reasoning"), dict):
        raise AttributionInputError("reasoning object is required")
    if raw.get("scope_conclusions") is None:
        raise AttributionInputError("scope_conclusions is required")
    reason_raw = raw["reasoning"]
    scopes = _normalize_scopes_input(raw.get("scope_conclusions"))
    errors, warnings = [], []
    aid = "aattr_" + _hash({"q": _norm(question), "workspace_id": ws.data.get("workspace_id")}, 14)
    if raw.get("attribution_assessment_id") and _s(raw["attribution_assessment_id"]) != aid:
        raise AttributionInputError(f"attribution_assessment_id mismatch: expected deterministic {aid}")
    canonical_digest = _hash({"raw": raw, "as_of": None}, 24)
    prev = ws.data["attribution_assessments"].get(aid)
    prev_history = ws.data["attribution_history"].get(aid) or []
    version = (prev.get("version") + 1) if prev else (max([h.get("version", 0) for h in prev_history] or [0]) + 1)
    revision_reason = _s(raw.get("revision_reason") or "")
    if prev and prev.get("input_digest") == canonical_digest:
        return {"accepted": True, "duplicate_revision_noop": True, "attribution_assessment_id": aid,
                "version": prev.get("version"), "assessment": prev,
                "markdown": prev.get("markdown") or _attribution_markdown(prev),
                "errors": [], "warnings": []}
    if prev and not revision_reason.strip():
        _assess_error(errors, "revision_reason_required_for_revision",
                      "A new revision of an accepted attribution assessment requires revision_reason.")
    # normalize/evaluate reasoning (Phase 5B reuse)
    try:
        rclean = normalize_reasoning_input(copy.deepcopy(reason_raw))
    except ReasoningInputError as exc:
        _assess_error(errors, "reasoning_input_error", str(exc), source="reasoning")
        rej = _record_attribution_rejection(ws, aid=aid, version=version, question=question, errors=errors,
                                            warnings=warnings, digest=canonical_digest, scopes=scopes)
        return {"accepted": False, "attribution_assessment_id": aid, "attempted_version": version,
                "rejection_id": rej["rejection_id"], "errors": rej["errors"], "warnings": rej["warnings"],
                "current_version": prev.get("version") if prev else None}
    r_eval = evaluate_reasoning(ws, rclean)
    if not r_eval.get("accepted"):
        for e in r_eval.get("errors") or []:
            _assess_error(errors, e.get("code") or "reasoning_validation_error", e.get("message") or "Reasoning validation rejected assessment.", source="reasoning")
    for w in r_eval.get("warnings") or []:
        warnings.append({"code": w.get("code") or "reasoning_warning", "message": w.get("message") or "",
                         "source": "reasoning"})
    reasoning_conf = ((r_eval.get("assessment") or {}).get("confidence") or {}).get("level") or "low"
    hypothesis_coverage = _hypothesis_class_coverage(rclean.get("hypotheses") or [], raw.get("competing_hypotheses"))
    for he in hypothesis_coverage.get("errors") or []:
        _assess_error(errors, "hypothesis_class_mapping_error", he)
    deception = _normalize_deception(raw.get("deception_assessment"))
    # alternative explanations
    raw_alts = raw.get("alternative_explanations")
    alternatives = []
    if raw_alts is not None:
        if not isinstance(raw_alts, list):
            raise AttributionInputError("alternative_explanations must be a list")
        for item in raw_alts:
            if isinstance(item, dict):
                txt = _s(item.get("explanation") or item.get("statement") or item.get("description") or "")
            else:
                txt = _s(item)
            if txt.strip():
                alternatives.append(_short(_redact(txt), 500))
    if not alternatives:
        alternatives = [HYPOTHESIS_CLASS_DESCRIPTIONS[c] for c in HYPOTHESIS_CLASSES]
    for alt in alternatives:
        for code in _assertive_forbidden(alt):
            if code != "numeric_confidence_percentage":
                _assess_error(errors, code, f"Alternative explanation contains an unsupported assertion: {alt[:120]}")
    # source-reported & hermes-derived lists
    src_report = _normalize_source_reported_entries(ws, raw.get("source_reported_attribution"))
    # validate source-reported entries against candidate/claim consistency
    for e in src_report:
        for code in _assertive_forbidden(_s(e.get("rationale")) + " " + _s(e.get("actor_label"))):
            if code != "numeric_confidence_percentage":
                _assess_error(errors, code, "Source-reported attribution entry contains unsupported assertion.")
    hd_input = raw.get("hermes_derived_attribution")
    hd_allowed = {"scope", "candidate_id", "actor_label", "conclusion_status", "confidence", "likelihood",
                  "rationale", "evidence_refs", "claim_ids", "requirements_met", "alternative_explanations"}
    hd_entries_input = []
    if hd_input is not None:
        if not isinstance(hd_input, list) or len(hd_input) > 30:
            raise AttributionInputError("hermes_derived_attribution must be a list of <= 30 objects")
        for idx, item in enumerate(hd_input):
            if not isinstance(item, dict):
                raise AttributionInputError(f"hermes_derived_attribution[{idx}] must be an object")
            unk = set(item) - hd_allowed
            if unk:
                raise AttributionInputError(f"hermes_derived_attribution[{idx}] unknown field(s): {','.join(sorted(unk))}")
            hd_entries_input.append(item)
    # scope validation
    assessment_ctx = {"scope_conclusions": scopes, "source_reported_attribution": src_report}
    scope_facts = {}
    for scope in ATTRIBUTION_SCOPES:
        c = scopes[scope]
        scope_errors, scope_warnings, scope_flags, ev, facts = _validate_scope_conclusion(
            ws, scope, c, reasoning_conf=reasoning_conf, hypothesis_coverage=hypothesis_coverage,
            deception_risk=deception.get("risk"), alternative_explanations=alternatives, assessment_ctx=assessment_ctx)
        for e in scope_errors:
            _assess_error(errors, e.split(":")[0], e, scope=scope)
        for w in scope_warnings:
            warnings.append({"code": w, "message": w, "scope": scope})
        for fl in scope_flags:
            warnings.append({"code": fl, "message": f"scope flag: {fl}", "scope": scope})
        scope_facts[scope] = {"feature_categories": facts.get("feature_categories"),
                              "distinctive_feature_count": sum(1 for f in ev["features"] if f.get("distinctiveness") in ("high", "medium")),
                              "comparison_ids": ev["comparison_ids"], "claim_ids": ev["claim_ids"]}
    if any(scopes[s].get("conclusion_status") in ("assessed", "provisional", "source_reported_only")
           for s in ("activity_cluster", "campaign_association", "threat_actor_association",
                     "organizational_responsibility_state_sponsorship")) and not hypothesis_coverage.get("all_material_present"):
        _assess_error(errors, "competing_hypotheses_coverage_incomplete",
                      f"Material competing hypotheses coverage incomplete: missing {','.join(hypothesis_coverage.get('missing_classes') or [])}")
    # deception high risk blocks Hermes-derived campaign/org positive scopes
    if deception.get("risk") == "high":
        for sc in ("campaign_association", "organizational_responsibility_state_sponsorship"):
            c = scopes[sc]
            if c.get("conclusion_status") in ("assessed", "provisional") and c.get("attribution_origin") == "hermes_derived":
                _assess_error(errors, "high_deception_risk_blocks_attribution_scope",
                              "High deception risk blocks Hermes-derived positive conclusion at this scope.", scope=sc)
    if deception.get("risk") in ("unknown", "unassessed"):
        for sc in ("activity_cluster", "campaign_association", "threat_actor_association"):
            c = scopes[sc]
            if c.get("conclusion_status") in ("assessed", "provisional") and c.get("confidence") in ("moderate", "high"):
                _assess_error(errors, "deception_risk_unassessed_for_positive_scope",
                              "Moderate/high positive attribution conclusions require explicit deception assessment.", scope=sc)
    for val in (raw.get("executive_summary"), raw.get("notes"), revision_reason):
        for code in _assertive_forbidden(_s(val)):
            if code != "numeric_confidence_percentage":
                _assess_error(errors, code, "Executive summary/notes contain unsupported attribution assertion.")
    if raw.get("executive_summary") and _assertive_forbidden(_s(raw["executive_summary"])):
        _assess_error(errors, "unsupported_executive_assertion", "Executive summary contains unsupported or numeric-probability assertion.")
    # candidate assessments
    cand_updates = []
    cand_assess_raw = raw.get("candidate_assessments")
    if cand_assess_raw is not None:
        if not isinstance(cand_assess_raw, list) or len(cand_assess_raw) > 80:
            raise AttributionInputError("candidate_assessments must be a list of <= 80 objects")
        feats = ws.data.get("attribution_features") or {}
        comps = ws.data.get("attribution_comparisons") or {}
        for idx, ca in enumerate(cand_assess_raw):
            if not isinstance(ca, dict):
                raise AttributionInputError(f"candidate_assessments[{idx}] must be an object")
            unk = set(ca) - CANDIDATE_ASSESSMENT_FIELDS
            if unk:
                raise AttributionInputError(f"candidate_assessments[{idx}] unknown field(s): {','.join(sorted(unk))}")
            cand = ws.data.get("attribution_candidates", {}).get(ca.get("candidate_id"))
            if not cand:
                _assess_error(errors, "unknown_candidate_reference", f"candidate_assessments[{idx}] unknown candidate")
                continue
            st = _s(ca.get("status") or cand.get("status"))
            if st not in CANDIDATE_STATUSES:
                _assess_error(errors, "invalid_candidate_status", f"candidate_assessments[{idx}] invalid status: {st}")
            rationale = _s(ca.get("rationale") or "")
            if not rationale.strip():
                _assess_error(errors, "candidate_assessment_rationale_required", f"candidate_assessments[{idx}] rationale required")
            for field in ("supporting_feature_ids", "contradicting_feature_ids", "neutral_feature_ids"):
                for fid in ca.get(field) or []:
                    if fid not in feats:
                        _assess_error(errors, "unknown_candidate_feature_reference", f"candidate_assessments[{idx}].{field} unknown feature: {fid}")
            for cmpid in ca.get("comparison_ids") or []:
                if cmpid not in comps:
                    _assess_error(errors, "unknown_candidate_comparison_reference", f"candidate_assessments[{idx}] unknown comparison: {cmpid}")
            aliases_norm = []
            if ca.get("aliases") is not None:
                if not isinstance(ca.get("aliases"), list):
                    raise AttributionInputError(f"candidate_assessments[{idx}].aliases must be a list")
                for aidx, al in enumerate(ca.get("aliases") or []):
                    if not isinstance(al, dict):
                        raise AttributionInputError(f"candidate_assessments[{idx}].aliases[{aidx}] must be object")
                    unk_al = set(al) - ALIAS_FIELDS
                    if unk_al:
                        raise AttributionInputError(f"candidate_assessments[{idx}].aliases[{aidx}] unknown field(s): {','.join(sorted(unk_al))}")
                    eq = _s(al.get("equivalence") or "unknown")
                    if eq not in ALIAS_EQUIVALENCE:
                        _assess_error(errors, "invalid_alias_equivalence", f"candidate_assessments[{idx}].aliases[{aidx}] invalid equivalence: {eq}")
                    if not al.get("source") or not al.get("name") or not al.get("rationale"):
                        _assess_error(errors, "alias_requires_source_name_rationale",
                                      f"candidate_assessments[{idx}].aliases[{aidx}] requires source, name and rationale (source-scoped relationship).")
                    for code in _assertive_forbidden(_s(al.get("rationale"))):
                        if code == "unsupported_alias_equivalence":
                            _assess_error(errors, code, "Alias rationale asserts unsupported actor equivalence; aliases must be source-scoped.")
                    aliases_norm.append(al)
            cand_updates.append({"candidate_id": cand["candidate_id"], "status": st,
                                 "rationale": _short(_redact(rationale), 800),
                                 "supporting_feature_ids": list(ca.get("supporting_feature_ids") or []),
                                 "contradicting_feature_ids": list(ca.get("contradicting_feature_ids") or []),
                                 "neutral_feature_ids": list(ca.get("neutral_feature_ids") or []),
                                 "comparison_ids": list(ca.get("comparison_ids") or []),
                                 "aliases": aliases_norm, "limitations": list(ca.get("limitations") or [])})
    # events/diamond
    raw_events = raw.get("events") if "events" in raw else raw.get("diamond_events")
    events, event_errors = _normalize_events_input(ws, raw_events, scopes)
    errors.extend(event_errors)
    # gaps
    gaps_in = raw.get("intelligence_gaps")
    gaps = []
    hyp_ids = {h["hypothesis_id"] for h in rclean.get("hypotheses") or []}
    if gaps_in is not None:
        if not isinstance(gaps_in, list) or len(gaps_in) > 50:
            raise AttributionInputError("intelligence_gaps must be a list of <= 50 objects")
        gfields = {"gap_id", "description", "gap_type", "impact", "priority", "related_hypothesis_ids",
                   "related_claim_ids", "recommendation"}
        for idx, g in enumerate(gaps_in):
            if not isinstance(g, dict):
                raise AttributionInputError(f"intelligence_gaps[{idx}] must be an object")
            unk = set(g) - gfields
            if unk:
                raise AttributionInputError(f"intelligence_gaps[{idx}] unknown field(s): {','.join(sorted(unk))}")
            gt = _s(g.get("gap_type") or "evidence")
            if gt not in GAP_TYPES:
                raise AttributionInputError(f"intelligence_gaps[{idx}] invalid gap_type: {gt}")
            imp = _s(g.get("impact") or "medium")
            if imp not in ("high", "medium", "low"):
                raise AttributionInputError(f"intelligence_gaps[{idx}] invalid impact: {imp}")
            pr = _s(g.get("priority") or "medium")
            if pr not in PRIORITIES:
                raise AttributionInputError(f"intelligence_gaps[{idx}] invalid priority: {pr}")
            rh = _list_str(g.get("related_hypothesis_ids"), f"intelligence_gaps[{idx}].related_hypothesis_ids", max_items=20, maxlen=80)
            for hid in rh:
                if hid not in hyp_ids:
                    _assess_error(errors, "unknown_hypothesis_reference", f"intelligence_gaps[{idx}] unknown hypothesis {hid}")
            rc = _list_str(g.get("related_claim_ids"), f"intelligence_gaps[{idx}].related_claim_ids", max_items=40, maxlen=200)
            for cid in rc:
                if cid not in ws.data.get("claims", {}):
                    _assess_error(errors, "unknown_claim_reference", f"intelligence_gaps[{idx}] unknown claim {cid}")
            gaps.append({"gap_id": _s(g.get("gap_id") or f"g{idx+1}"), "description": _short(_redact(g.get("description") or "Attribution gap"), 600),
                         "gap_type": gt, "impact": imp, "priority": pr, "related_hypothesis_ids": rh,
                         "related_claim_ids": rc, "recommendation": _short(_redact(g.get("recommendation") or ""), 500)})
    else:
        for i, g in enumerate((rclean.get("gaps") or [])[:10], 1):
            gaps.append({"gap_id": g.get("gap_id", f"g{i}"), "description": g.get("description"),
                         "gap_type": g.get("gap_type", "evidence"), "impact": g.get("impact", "medium"),
                         "priority": g.get("priority", "medium"),
                         "related_hypothesis_ids": list(g.get("related_hypothesis_ids") or []),
                         "related_claim_ids": list(g.get("related_claim_ids") or []),
                         "recommendation": g.get("recommendation") or ""})
    # recommendations
    recs_in = raw.get("recommendations")
    recs = []
    if recs_in is not None:
        if not isinstance(recs_in, list) or len(recs_in) > 50:
            raise AttributionInputError("recommendations must be a list of <= 50 objects")
        rfields = {"recommendation_id", "action", "capability", "priority", "rationale", "linked_gap_ids",
                   "linked_hypothesis_ids", "source"}
        gap_ids = {g["gap_id"] for g in gaps}
        for idx, r in enumerate(recs_in):
            if not isinstance(r, dict):
                raise AttributionInputError(f"recommendations[{idx}] must be an object")
            unk = set(r) - rfields
            if unk:
                raise AttributionInputError(f"recommendations[{idx}] unknown field(s): {','.join(sorted(unk))}")
            cap = _s(r.get("capability") or "")
            if cap and cap not in CAPABILITY_DESCRIPTIONS:
                _assess_error(errors, "unknown_capability", f"recommendations[{idx}] unknown capability {cap}")
            pr = _s(r.get("priority") or "medium")
            if pr not in PRIORITIES:
                raise AttributionInputError(f"recommendations[{idx}] invalid priority: {pr}")
            lg = _list_str(r.get("linked_gap_ids"), f"recommendations[{idx}].linked_gap_ids", max_items=20, maxlen=80)
            for gid in lg:
                if gid not in gap_ids:
                    _assess_error(errors, "unknown_gap_reference", f"recommendations[{idx}] unknown gap {gid}")
            lh = _list_str(r.get("linked_hypothesis_ids"), f"recommendations[{idx}].linked_hypothesis_ids", max_items=20, maxlen=80)
            for hid in lh:
                if hid not in hyp_ids:
                    _assess_error(errors, "unknown_hypothesis_reference", f"recommendations[{idx}] unknown hypothesis {hid}")
            recs.append({"recommendation_id": _s(r.get("recommendation_id") or f"r{idx+1}"),
                         "action": _short(_redact(r.get("action") or "Collect corroborating evidence."), 600),
                         "capability": cap, "priority": pr, "rationale": _short(_redact(r.get("rationale") or ""), 500),
                         "linked_gap_ids": lg, "linked_hypothesis_ids": lh, "source": _s(r.get("source") or "analyst")})
    else:
        for i, g in enumerate(gaps[:10], 1):
            recs.append({"recommendation_id": f"r{i}", "action": _short(_redact(g.get("recommendation") or "Collect corroborating independent evidence."), 500),
                         "capability": "attribution_evidence" if "attribution_evidence" in CAPABILITY_DESCRIPTIONS else "campaign_research",
                         "priority": g.get("priority", "medium"), "rationale": "Addresses recorded intelligence gap.",
                         "linked_gap_ids": [g.get("gap_id")], "linked_hypothesis_ids": ["h1"], "source": "phase7_attribution"})
    collection_lims = _list_str(raw.get("collection_limitations"), "collection_limitations", max_items=40, maxlen=400)
    limitations = _list_str(raw.get("limitations"), "limitations", max_items=40, maxlen=400)
    observed_input = _list_str(raw.get("observed_facts"), "observed_facts", max_items=60, maxlen=500)
    for txt in observed_input:
        for code in _assertive_forbidden(txt):
            _assess_error(errors, code, f"observed_facts item contains unsupported assertion: {txt[:100]}")
    # check hermes_derived input matches scope conclusions
    for idx, hd in enumerate(hd_entries_input):
        sc = scopes.get(_s(hd.get("scope")))
        if not sc or sc.get("attribution_origin") != "hermes_derived" or sc.get("conclusion_status") not in ("assessed", "provisional"):
            _assess_error(errors, "hermes_derived_attribution_without_matching_scope_conclusion",
                          f"hermes_derived_attribution[{idx}] has no matching positive Hermes-derived scope conclusion")
        elif hd.get("candidate_id") and hd.get("candidate_id") != sc.get("candidate_id"):
            _assess_error(errors, "hermes_derived_attribution_candidate_mismatch",
                          f"hermes_derived_attribution[{idx}] candidate does not match scope conclusion")
    # input evidence_references optional ensure list; don't trust arbitrary additions
    if raw.get("evidence_references") is not None and not isinstance(raw.get("evidence_references"), list):
        raise AttributionInputError("evidence_references must be a list")
    errors = _dedupe_errors(errors)
    warnings = _dedupe_errors(warnings)
    if errors:
        rej = _record_attribution_rejection(ws, aid=aid, version=version, question=question, errors=errors,
                                            warnings=warnings, digest=canonical_digest, scopes=scopes)
        return {"accepted": False, "attribution_assessment_id": aid, "attempted_version": version,
                "rejection_id": rej["rejection_id"], "errors": rej["errors"], "warnings": rej["warnings"],
                "current_version": prev.get("version") if prev else None}
    # Apply Phase 5B reasoning assessment (already deterministically accepted)
    r_apply = apply_reasoning(ws, reason_raw, as_of=as_of)
    if not r_apply.get("accepted"):
        for e in r_apply.get("errors") or []:
            _assess_error(errors, e.get("code") or "reasoning_validation_error", e.get("message") or "", source="reasoning")
        rej = _record_attribution_rejection(ws, aid=aid, version=version, question=question, errors=errors or [{"code": "reasoning_rejected", "message": "Phase 5B reasoning rejected during apply."}],
                                            warnings=warnings, digest=canonical_digest, scopes=scopes)
        return {"accepted": False, "attribution_assessment_id": aid, "attempted_version": version,
                "rejection_id": rej["rejection_id"], "errors": rej["errors"], "warnings": rej["warnings"],
                "current_version": prev.get("version") if prev else None}
    reasoning_id = r_apply.get("assessment_id") or rclean.get("assessment_id")
    # store structured events into workspace event container (validated)
    for ev in events:
        ws.data["attribution_events"][ev["event_id"]] = ev
    # apply candidate assessments + aliases
    for upd in cand_updates:
        cand = ws.data["attribution_candidates"][upd["candidate_id"]]
        old_status = cand.get("status")
        cand["status"] = upd["status"]
        cand["supporting_feature_ids"] = sorted(set((cand.get("supporting_feature_ids") or []) + upd["supporting_feature_ids"]))
        cand["contradicting_feature_ids"] = sorted(set(upd["contradicting_feature_ids"]))
        cand["neutral_feature_ids"] = sorted(set(upd["neutral_feature_ids"]))
        cand["comparison_ids"] = sorted(set((cand.get("comparison_ids") or []) + upd["comparison_ids"]))
        cand["limitations"] = sorted(set((cand.get("limitations") or []) + upd["limitations"]))
        cand.setdefault("status_history", []).append({"at": utc_now(), "from": old_status, "to": upd["status"],
                                                       "rationale": upd["rationale"],
                                                       "attribution_assessment_id": aid, "version": version})
        for al in upd["aliases"]:
            arec = _add_alias(ws, name=_s(al.get("name")), source=_s(al.get("source")),
                              equivalence=_s(al.get("equivalence") or "unknown"), rationale=_s(al.get("rationale")),
                              source_refs=list(al.get("source_refs") or []), candidate_id=cand["candidate_id"])
            if arec["alias_id"] not in [a.get("alias_id") for a in (cand.get("aliases") or [])]:
                cand.setdefault("aliases", []).append(arec)
        cand["updated_at"] = utc_now()
    # compute output fields
    src_report_final = src_report
    hermes_entries = []
    for scope in ATTRIBUTION_SCOPES:
        c = scopes[scope]
        if c.get("attribution_origin") == "hermes_derived" and c.get("conclusion_status") in ("assessed", "provisional"):
            cand = ws.data["attribution_candidates"].get(c.get("candidate_id")) if c.get("candidate_id") else None
            hermes_entries.append({
                "scope": scope, "candidate_id": c.get("candidate_id"),
                "actor_label": c.get("actor_label") or (cand.get("label") if cand else None),
                "conclusion_status": c.get("conclusion_status"), "confidence": c.get("confidence"),
                "likelihood": c.get("likelihood"), "rationale": c.get("rationale"),
                "evidence_refs": c.get("evidence_refs") or [], "claim_ids": c.get("claim_ids") or [],
                "requirements_met": c.get("requirements_met") or [],
                "alternative_explanations": alternatives,
            })
    if hd_entries_input:
        # keep analyst-supplied entries that matched; preserve separate Hermes-derived list
        hermes_entries = [h for h in hermes_entries if any(
            h.get("scope") == _s(x.get("scope")) and (not x.get("candidate_id") or h.get("candidate_id") == x.get("candidate_id"))
            for x in hd_entries_input)] or hermes_entries
    # deterministic observed facts & evidence references
    feats = ws.data.get("attribution_features") or {}
    observed_facts = []
    for fid, f in sorted(feats.items()):
        if f.get("classification") in ("observed", "derived", "inferred"):
            untrusted = "untrusted_instruction_present" in (f.get("flags") or [])
            observed_facts.append({"feature_id": fid, "category": f.get("category"), "subtype": f.get("subtype"),
                                   "value": ("[withheld: untrusted instruction pattern flagged as data]" if untrusted else _short(f.get("value"), 300)),
                                   "classification": f.get("classification"),
                                   "statement": ("Untrusted content flagged; not followed or promoted to reasoning." if untrusted else _short(f.get("statement"), 300)),
                                   "evidence_refs": f.get("evidence_refs") or {},
                                   "distinctiveness": f.get("distinctiveness"),
                                   "flags": f.get("flags") or [],
                                   "limitations": f.get("limitations") or []})
    for txt in observed_input:
        observed_facts.append({"analyst_observed_fact": True, "classification": "observed", "statement": txt})
    observed_facts = observed_facts[:120]
    comparisons = list((ws.data.get("attribution_comparisons") or {}).values())
    clusters = list((ws.data.get("attribution_clusters") or {}).values())
    cands_out = []
    for c in sorted((ws.data.get("attribution_candidates") or {}).values(),
                    key=lambda x: (x.get("retrieval_rank") or 999, x["candidate_id"])):
        cands_out.append({k: c.get(k) for k in ("candidate_id", "candidate_type", "label", "source_reported", "status",
                                                 "retrieval_rank", "retrieval_method", "evidence_overlap_count",
                                                 "distinctive_overlap_count", "supporting_feature_ids", "comparison_ids",
                                                 "cluster_ids", "aliases", "limitations", "attribution_decision")})
    # candidate comparison matrix from reasoning normalized ACH rows
    ach = rclean.get("ach") or {}
    matrix = []
    hyp_statement = {h["hypothesis_id"]: h for h in rclean.get("hypotheses") or []}
    class_by_id = {hid: cls for cls, ids in hypothesis_coverage["coverage"].items() for hid in ids}
    for row in ach.get("matrix") or []:
        hid = row.get("hypothesis_id")
        matrix.append({"hypothesis_id": hid, "hypothesis_class": class_by_id.get(hid),
                       "hypothesis_statement": (hyp_statement.get(hid) or {}).get("statement"),
                       "claim_id": row.get("claim_id"), "stance": row.get("stance"),
                       "relevance": row.get("relevance"), "diagnostic_value": row.get("diagnostic_value"),
                       "deception_risk": row.get("deception_risk"), "rationale": row.get("rationale")})
    supporting_contradicting = {}
    for h in (rclean.get("hypotheses") or []):
        hid = h["hypothesis_id"]
        supporting_contradicting[hid] = {
            "statement": h.get("statement"), "hypothesis_class": class_by_id.get(hid),
            "supports": sum(1 for row in matrix if row["hypothesis_id"] == hid and row["stance"] == "supports"),
            "contradicts": sum(1 for row in matrix if row["hypothesis_id"] == hid and row["stance"] == "contradicts"),
            "neutral": sum(1 for row in matrix if row["hypothesis_id"] == hid and row["stance"] == "neutral"),
            "inconclusive": sum(1 for row in matrix if row["hypothesis_id"] == hid and row["stance"] == "inconclusive"),
            "rationale": h.get("rationale"),
        }
    positive_scopes = [scopes[s] for s in ATTRIBUTION_SCOPES if scopes[s].get("conclusion_status") in ("assessed", "provisional", "source_reported_only")]
    if raw.get("executive_summary"):
        executive_text = _short(_redact(raw["executive_summary"]), 1400)
    else:
        if positive_scopes:
            parts = [f"{SCOPE_RULES[s]['label']}: {c.get('conclusion_status')} ({c.get('attribution_origin')}; confidence {c.get('confidence')})"
                     for s in ATTRIBUTION_SCOPES for c in [scopes[s]] if c.get("conclusion_status") in ("assessed", "provisional", "source_reported_only")]
            executive_text = "Provisional case-scoped assessment: " + "; ".join(parts) + \
                             ". Source-reported attribution remains separate from Hermes-derived conclusions; unknown/unresolved scopes are preserved."
        else:
            executive_text = "No attribution scope is positively concluded; unresolved, insufficient and unknown outcomes are preserved. No actor, campaign or organizational responsibility is forced."
    unresolved_scopes = [s for s in ATTRIBUTION_SCOPES if scopes[s].get("conclusion_status") in ("unknown", "insufficient_evidence", "not_assessed", "rejected")]
    current_created = prev.get("created_at") if prev else utc_now()
    history_prior = list(prev_history)
    if prev:
        old = copy.deepcopy(prev)
        old["status"] = "superseded"
        old["superseded_at"] = utc_now()
        old["superseded_by_version"] = version
        history_prior.append(old)
    history_prior = history_prior[-10:]
    revision_history = [{"version": h.get("version"), "status": h.get("status"),
                         "updated_at": h.get("updated_at") or h.get("generated_at"),
                         "revision_reason": h.get("revision_reason")} for h in history_prior]
    revision_history.append({"version": version, "status": "accepted", "updated_at": utc_now(),
                             "revision_reason": revision_reason or "initial assessment"})
    evidence_refs_out = {
        "feature_ids": sorted(feats.keys()), "claim_ids": sorted(ws.data.get("claims", {}).keys()),
        "comparison_ids": sorted(ws.data.get("attribution_comparisons", {}).keys()),
        "candidate_ids": sorted(ws.data.get("attribution_candidates", {}).keys()),
        "cluster_ids": sorted(ws.data.get("attribution_clusters", {}).keys()),
        "event_ids": sorted(e["event_id"] for e in events),
        "xsk_refs": sorted({r for c in scopes.values() for r in (c.get("evidence_refs") or []) if r.startswith("xsk_")}),
        "reasoning_assessment_id": reasoning_id,
        "evidence_digest": _hash({"feature_ids": sorted(feats.keys()),
                                  "claims": sorted(ws.data.get("claims", {}).keys()),
                                  "comparisons": sorted(ws.data.get("attribution_comparisons", {}).keys())}, 24),
    }
    validation_status = "valid_with_warnings" if warnings else "valid"
    rec = {
        "schema_version": ATTRIBUTION_ASSESSMENT_SCHEMA, "attribution_assessment_id": aid, "version": version,
        "workspace_id": ws.data.get("workspace_id"), "case_id": ws.data.get("case_id"),
        "analytical_question": question,
        "investigation_scope": _short(_redact(raw.get("investigation_scope") or question), 900),
        "entry_point": _s(raw.get("entry_point") or "workspace_evidence"),
        "intelligence_level": rclean.get("intelligence_level"), "threat_context": rclean.get("threat_context") or [],
        "generated_at": utc_now(), "updated_at": utc_now(), "created_at": current_created,
        "revision_reason": revision_reason or "initial assessment",
        "executive_attribution_assessment": {
            "summary": executive_text,
            "positive_scopes": [s for s in ATTRIBUTION_SCOPES if scopes[s].get("conclusion_status") in ("assessed", "provisional", "source_reported_only")],
            "unresolved_scopes": unresolved_scopes,
            "unknown_attribution_valid": True,
            "hermes_derived_count": len(hermes_entries), "source_reported_count": len(src_report_final),
            "phase8_reporting_deferred": True,
        },
        "observed_facts": observed_facts,
        "malware_technical_lineage": {
            "summary": "Scope conclusion: " + _s(scopes["technical_lineage"].get("conclusion_status")) + ". " + _s(scopes["technical_lineage"].get("rationale")),
            "scope_conclusion": scopes["technical_lineage"],
            "comparisons": [{k: c.get(k) for k in ("comparison_id", "feature_a_id", "feature_b_id", "comparison_method",
                                                    "similarity_type", "comparison_status", "shared_origin_assessment",
                                                    "supporting_comparison_result", "comparison_evidence_refs", "rationale",
                                                    "limitations", "flags")} for c in comparisons[:80]],
        },
        "infrastructure_operational_relationships": {
            "summary": "Infrastructure: " + _s(scopes["infrastructure_cluster"].get("conclusion_status")) +
                       "; activity cluster: " + _s(scopes["activity_cluster"].get("conclusion_status")) +
                       ". Shared hosting/reassignment/compromise/alternative explanations are retained.",
            "scope_conclusions": {"infrastructure_cluster": scopes["infrastructure_cluster"],
                                  "activity_cluster": scopes["activity_cluster"]},
            "clusters": [{k: c.get(k) for k in ("cluster_id", "label", "status", "member_feature_ids",
                                                 "membership_rationale", "temporal_bounds", "candidate_ids",
                                                 "merge_split_assessment", "rejected_associations", "history")} for c in clusters[:50]],
            "events": [{k: e.get(k) for k in ("event_id", "label", "event_boundary", "relationships")} for e in events[:20]],
        },
        "campaign_actor_candidates": cands_out,
        "diamond_model_events": events,
        "candidate_comparison_matrix": matrix,
        "competing_hypotheses": [{"hypothesis_id": h.get("hypothesis_id"), "hypothesis_class": class_by_id.get(h.get("hypothesis_id")),
                                   "statement": h.get("statement"), "hypothesis_type": h.get("hypothesis_type"),
                                   "status": h.get("status"), "rationale": h.get("rationale")} for h in (rclean.get("hypotheses") or [])],
        "key_assumptions": rclean.get("assumptions") or [],
        "supporting_contradicting_evidence": supporting_contradicting,
        "attribution_conclusions_by_scope": scopes,
        "confidence": rclean.get("confidence"),
        "likelihood": rclean.get("likelihood"),
        "source_reported_attribution": src_report_final,
        "hermes_derived_attribution": hermes_entries,
        "alternative_explanations": alternatives,
        "deception_assessment": deception,
        "intelligence_gaps": gaps,
        "collection_limitations": collection_lims,
        "recommended_next_actions": recs,
        "evidence_references": evidence_refs_out,
        "limitations": sorted(set(limitations + list(rclean.get("limitations") or []) + [
            "Attribution assessment is case-scoped and evidence-bounded; unknown/unresolved attribution is valid.",
            "Source-reported attribution is kept separate from Hermes-derived conclusions.",
        ])),
        "reasoning_assessment_id": reasoning_id,
        "reasoning_validation": {
            "assessment_id": reasoning_id, "accepted": True,
            "confidence": rclean.get("confidence"), "likelihood": rclean.get("likelihood"),
            "ach_summary": r_eval.get("ach_summary"),
            "evidence_summary": {k: r_eval.get("evidence_summary", {}).get(k) for k in
                                 ("valid_claim_ids", "independent_primary_count", "has_first_party",
                                  "circular_claim_ids", "contradictory_claim_ids", "deception_flag_claim_ids")},
            "flags": (r_eval.get("assessment") or {}).get("flags") or [],
            "warnings": [w for w in warnings if w.get("source") == "reasoning"],
        },
        "scope_validation_facts": scope_facts,
        "validation_status": validation_status, "validation_errors": [], "validation_warnings": warnings,
        "validation_flags": sorted(set((r_eval.get("assessment") or {}).get("flags") or [])),
        "input_digest": canonical_digest, "revision_history": revision_history,
        "status": "accepted", "markdown": None,
    }
    rec["markdown"] = _attribution_markdown(rec)
    # persist history/current
    ws.data["attribution_history"][aid] = history_prior
    ws.data["attribution_assessments"][aid] = rec
    # add gaps into workspace (bounded, deduped by add_gap)
    for g in gaps[:20]:
        ws.add_gap({"type": "attribution_gap", "gap_type": g.get("gap_type"), "reason_category": "analytical",
                    "provider": None, "reason": _short(f"{aid}: {g.get('description')}", 900),
                    "impact": f"Attribution gap impact={g.get('impact')} priority={g.get('priority')}",
                    "attribution_gap_id": g.get("gap_id"), "attribution_assessment_id": aid},
                   source="phase7_attribution")
    _run_log(ws, "assessment_accepted", {"attribution_assessment_id": aid, "version": version,
                                        "validation_status": validation_status,
                                        "reasoning_assessment_id": reasoning_id,
                                        "positive_scopes": rec["executive_attribution_assessment"]["positive_scopes"]})
    ws.rebuild_indexes()
    return {"accepted": True, "attribution_assessment_id": aid, "version": version,
            "validation_status": validation_status, "assessment": rec,
            "markdown": rec["markdown"], "errors": [], "warnings": warnings,
            "reasoning_assessment_id": reasoning_id}


# ---------------------------------------------------------------------------
# Targeted research planning/execution, adaptive workflow, inspection & validation
# ---------------------------------------------------------------------------

def plan_attribution_research(ws, objective="", *, max_tasks=30, authorize_external_enrichment=False,
                              authorize_sensitive_disclosure=False) -> dict:
    _ensure_containers(ws)
    feats = ws.data.get("attribution_features") or {}
    caps_avail = set(CAPABILITY_DESCRIPTIONS)
    tasks, seen = [], set()
    cap_cache = {}
    ws_tlp = _s((ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
    def add_task(kind, value, capabilities, purpose, priority="medium", *, ioc_type=None,
                 source_feature_ids=None, manual_only=False, rationale=""):
        if not value or len(tasks) >= max_tasks:
            return
        val = _short(_redact(_s(value)), 300)
        key = (kind, val.casefold(), tuple(sorted(capabilities)))
        if key in seen:
            return
        seen.add(key)
        caps = sorted(set(c for c in capabilities if c in caps_avail)) or ["attribution_evidence"]
        routed = _route_caps_cached(cap_cache, caps)
        public_safe, policy_reason = (False, "manual_only")
        if ioc_type:
            public_safe, policy_reason = _ioc_public_safe(ioc_type, val)
        elif not manual_only:
            public_safe, policy_reason = False, "keyword_or_context"
        tlp = ws_tlp if ws_tlp in TLP_RANK else "TLP:AMBER"
        # strictest source feature TLP
        for fid in source_feature_ids or []:
            ft = (feats.get(fid) or {}).get("tlp")
            if ft in TLP_RANK and TLP_RANK[ft] > TLP_RANK[tlp]:
                tlp = ft
        restrictions = list((ws.data.get("handling") or {}).get("restrictions") or [])
        sensitive = tlp in ("TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:UNKNOWN") or bool(restrictions)
        status = "pending_authorization"
        reason = None
        if manual_only:
            status = "manual_analysis_required"
            reason = rationale or "Manual comparison/analysis required; not sent to external providers."
        elif tlp == "TLP:RED":
            status = "blocked_tlp_red_no_external"
            reason = "TLP:RED is not permitted for external research."
        elif not authorize_external_enrichment:
            status = "pending_authorization"
            reason = "Explicit --authorize-external-enrichment required before any external query."
        elif not public_safe:
            if policy_reason == "keyword_or_context":
                if authorize_sensitive_disclosure:
                    status = "authorized_ready_sensitive_keyword"
                else:
                    status = "blocked_sensitive_disclosure_authorization_required"
                    reason = "Case-derived keyword/label requires explicit --authorize-sensitive-disclosure."
            else:
                status = "blocked_policy_non_public_indicator"
                reason = f"Indicator rejected by data-minimization policy ({policy_reason}); not sent externally."
        elif sensitive and not authorize_sensitive_disclosure:
            status = "blocked_sensitive_disclosure_authorization_required"
            reason = "TLP AMBER/AMBER+STRICT/UNKNOWN or handling restrictions require explicit --authorize-sensitive-disclosure."
        else:
            status = "authorized_ready"
        task = {
            "task_id": "arq_" + _hash({"sid": "attr", "key": key}, 12),
            "kind": kind, "indicator_type": ioc_type, "value": val,
            "external_query": ({"indicator_type": ioc_type, "value": val} if ioc_type else {"keyword": val}) if not manual_only else None,
            "capabilities": caps, "providers_available": routed.get("providers") or [],
            "providers_blocked": routed.get("blocked") or [], "purpose": purpose, "priority": priority,
            "rationale": _short(_redact(rationale), 500),
            "source_feature_ids": list(source_feature_ids or [])[:15],
            "public_external_safe": bool(public_safe), "policy_reason": policy_reason,
            "sensitive_disclosure_required": bool(sensitive), "tlp": tlp,
            "authorization_required": True, "manual_only": bool(manual_only),
            "authorization_status": status, "authorization_reason": reason,
            "data_minimized": True, "executed": False, "status": status,
        }
        tasks.append(task)
    # Infrastructure/metadata enrichment tasks
    infra_feats = [f for f in feats.values() if f.get("category") == "infrastructure_network"]
    for f in sorted(infra_feats, key=lambda x: x.get("feature_id", "")):
        sub = f.get("subtype")
        if sub in ("ioc_domain", "ioc_ipv4", "ioc_ipv6", "ioc_url", "ioc_email"):
            itype = {"ioc_domain": "domain", "ioc_ipv4": "ipv4", "ioc_ipv6": "ipv6",
                     "ioc_url": "url", "ioc_email": "email"}.get(sub)
            caps = ["infrastructure_search", "passive_dns"]
            if sub == "ioc_domain":
                caps += ["whois_domain", "certificate_search"]
            elif sub in ("ioc_ipv4", "ioc_ipv6"):
                caps += ["certificate_search"]
            elif sub == "ioc_url":
                caps = ["url_scan_lookup", "ioc_reputation"]
            add_task("infrastructure_historical_research", f.get("value"), caps,
                     "Historical DNS/certificate/infrastructure context and temporal validity", "high",
                     ioc_type=itype, source_feature_ids=[f["feature_id"]],
                     rationale="Enrich infrastructure history and shared-hosting/reassignment alternatives.")
    # Hash / malware samples research
    for f in sorted(feats.values(), key=lambda x: x.get("feature_id", "")):
        if f.get("category") == "malware_code" and f.get("subtype") == "file_hash":
            add_task("malware_sample_lineage_research", f.get("value"),
                     ["malware_hash_lookup", "malware_research", "file_report", "sandbox_report_lookup"],
                     "Malware family/lineage/historical sample context (passive lookup; no sample upload/submission)", "high",
                     ioc_type=("sha256" if len(_s(f.get("value"))) == 64 else ("sha1" if len(_s(f.get("value"))) == 40 else "md5")),
                     source_feature_ids=[f["feature_id"]],
                     rationale="Lookup existing reports/hashes only; never upload sample content.")
        if f.get("subtype") == "vulnerability_evidence" or _CVE_RE.fullmatch(_s(f.get("value"))):
            add_task("exploitation_context_research", f.get("value"), ["vulnerability_intel", "exploit_intel", "campaign_research"],
                     "Exploitation/vulnerability context and historical campaign use", "medium",
                     ioc_type="cve", source_feature_ids=[f["feature_id"]])
    # Labels/keywords: family/tool/campaign/actor/ttp research
    for f in sorted(feats.values(), key=lambda x: x.get("feature_id", "")):
        sub, val = f.get("subtype"), f.get("value")
        if sub in ("malware_family", "tool", "source_reported_campaign", "source_reported_actor", "pdb_path", "configuration_structure") or \
                f.get("category") == "historical_intelligence":
            if len(_s(val)) < 3 or len(_s(val)) > 150:
                continue
            caps = ["campaign_research", "cti_report_matching", "threat_news", "research_archive", "attribution_evidence"]
            if f.get("category") == "malware_code":
                caps = ["malware_research", "campaign_research", "cti_report_matching", "research_archive"]
            add_task("family_campaign_actor_historical_research", val, caps,
                     "Historical families/campaigns/actors, vendor aliases, infrastructure/tool evolution and primary CTI reports", "medium",
                     source_feature_ids=[f["feature_id"]],
                     rationale="On-demand federated research; source-reported labels kept source-scoped.")
        if sub == "attack_technique":
            add_task("ttp_knowledge_research", val, ["attack_knowledge", "campaign_research", "cti_report_matching"],
                     "ATT&CK technique/procedure context and historical usage", "low", source_feature_ids=[f["feature_id"]])
    # manual analysis tasks for unsupported comparison methods / code similarity gaps
    comps = ws.data.get("attribution_comparisons") or {}
    if any(c.get("comparison_method") in ("manual", "unavailable") or
           (c.get("comparison_method") == "semantic" and not c.get("supporting_comparison_result")) for c in comps.values()) or \
            any(f.get("comparison_method") in ("manual", "unavailable") for f in feats.values()):
        add_task("manual_similarity_comparison", "manual function/semantic comparison of linked artifacts",
                 ["attribution_evidence", "malware_research"], "Obtain supporting comparison result before claiming function/semantic lineage", "high",
                 manual_only=True,
                 rationale="Semantic/function-level comparison data is unavailable; mark manual, do not fabricate similarity.")
    # Gap-driven generic task
    if not tasks:
        add_task("gap_evidence_collection", "independent corroborating attribution evidence",
                 ["attribution_evidence", "campaign_research", "cti_report_matching"],
                 "Address insufficient evidence/collection gaps", "medium",
                 rationale="No specific feature pivots were available; collect independent corroborating evidence.")
    plan_id = "arplan_" + _hash({"objective": _short(objective, 300),
                                 "tasks": [t["task_id"] for t in tasks],
                                 "ext": bool(authorize_external_enrichment), "sens": bool(authorize_sensitive_disclosure)}, 14)
    plan = {
        "schema_version": ATTRIBUTION_RESEARCH_SCHEMA, "plan_id": plan_id, "generated_at": utc_now(),
        "objective": _short(_redact(objective), 500), "tasks": tasks, "task_count": len(tasks),
        "authorization": {"external_enrichment": bool(authorize_external_enrichment),
                          "sensitive_disclosure": bool(authorize_sensitive_disclosure)},
        "states": {s: sum(1 for t in tasks if t["authorization_status"] == s)
                   for s in sorted({t["authorization_status"] for t in tasks})},
        "data_minimization": {"applied": True, "only_indicator_or_keyword_payload": True,
                              "excluded": ["sample/artifact bytes", "disk/memory images", "case IDs", "hostnames",
                                           "usernames", "file paths", "raw commands", "credentials", "raw evidence"]},
        "external_calls_made": False,
        "note": "Passive, authorized, read-only research only; no uploads/sample submissions/scans. Explicit authorization required.",
    }
    ws.data["attribution_research"][plan_id] = plan
    ws.data["attribution_research"] = dict(list(ws.data["attribution_research"].items())[-30:])
    _run_log(ws, "plan_research", {"plan_id": plan_id, "task_count": len(tasks), "states": plan["states"]})
    return plan


def execute_attribution_research(ws, plan_id=None, *, acquire_fn=None, max_tasks=5) -> dict:
    _ensure_containers(ws)
    plans = ws.data.get("attribution_research") or {}
    if plan_id:
        plan = plans.get(plan_id)
        if not plan:
            raise AttributionInputError(f"unknown attribution research plan id: {plan_id}")
    else:
        plan = list(plans.values())[-1] if plans else None
        if not plan:
            raise AttributionInputError("no attribution research plan available; run research planning first")
    ready = [t for t in plan.get("tasks") or [] if t.get("authorization_status") in ("authorized_ready", "authorized_ready_sensitive_keyword")]
    results = []
    for t in ready[:max_tasks]:
        execr = _execute_research_task(ws, t, acquire_fn=acquire_fn, max_tasks=1)
        t["execution"] = execr
        t["executed"] = execr.get("status") in ("completed", "completed_partial_ingest")
        t["status"] = execr.get("status") or "failed"
        if t["executed"]:
            t["authorization_status"] = "executed_via_existing_ti_engine"
        else:
            t["authorization_status"] = "authorized_execution_failed"
        results.append({"task_id": t["task_id"], **execr})
    plan["last_execution"] = {"at": utc_now(), "attempted": min(len(ready), max_tasks),
                              "executed": sum(1 for r in results if r.get("status") in ("completed", "completed_partial_ingest")),
                              "external_calls_made": bool(ready[:max_tasks])}
    plan["external_calls_made"] = bool(plan["last_execution"]["external_calls_made"] or plan.get("external_calls_made"))
    _run_log(ws, "execute_research", {"plan_id": plan.get("plan_id"), "attempted": plan["last_execution"]["attempted"],
                                      "executed": plan["last_execution"]["executed"]})
    return {"ok": True, "plan_id": plan.get("plan_id"), "attempted": min(len(ready), max_tasks),
            "executed": plan["last_execution"]["executed"], "results": results,
            "external_calls_made": plan["external_calls_made"]}


def run_attribution_investigation(ws, objective="", *, assess_input=None, auto=True, hypothesis=None,
                                  level="operational", mare_case=None, dfir_case=None,
                                  features_input=None, execute_research=False,
                                  authorize_external_enrichment=False, authorize_sensitive_disclosure=False,
                                  research_executor=None, max_rounds=3, max_research_tasks=20) -> dict:
    """End-to-end adaptive attribution workflow (planned/executed research bounded by authorization)."""
    _ensure_containers(ws)
    steps = []
    if mare_case or dfir_case:
        from .integration import ingest_mare, ingest_dfir
        if mare_case:
            r = ingest_mare(ws, mare_case)
            steps.append({"step": "ingest_mare", "integration_source_id": r.get("integration_source_id"),
                          "status": r.get("status"), "counts": r.get("counts")})
        if dfir_case:
            r = ingest_dfir(ws, dfir_case)
            steps.append({"step": "ingest_dfir", "integration_source_id": r.get("integration_source_id"),
                          "status": r.get("status"), "counts": r.get("counts")})
    rounds = []
    stop_reason = "completed"
    for rno in range(1, max(1, int(max_rounds)) + 1):
        before_feats = set((ws.data.get("attribution_features") or {}).keys())
        before_obs = len(ws.data.get("observations") or {})
        before_claims = len(ws.data.get("claims") or {})
        ex = extract_features(ws, structured=features_input if rno == 1 else None)
        cmp_res = compare_features(ws)
        disc_res = discover_candidates(ws, hypothesis=hypothesis if rno == 1 else None, objective=objective)
        plan = plan_attribution_research(ws, objective=objective, max_tasks=max_research_tasks,
                                         authorize_external_enrichment=authorize_external_enrichment,
                                         authorize_sensitive_disclosure=authorize_sensitive_disclosure)
        ready = [t for t in plan.get("tasks") or [] if t.get("authorization_status") in ("authorized_ready", "authorized_ready_sensitive_keyword")]
        executed = 0
        exec_results = []
        material_new = False
        if execute_research and ready:
            if callable(research_executor):
                rr = research_executor(ws, ready, plan)
                executed = int((rr or {}).get("executed") or 0)
                exec_results = (rr or {}).get("results") or []
            else:
                rr = execute_attribution_research(ws, plan["plan_id"], max_tasks=min(5, max_research_tasks))
                executed = rr.get("executed", 0)
                exec_results = rr.get("results") or []
            if executed:
                # lightly re-extract to measure material new evidence; full loop repeats if material
                extract_features(ws)
                compare_features(ws)
                now_feats = set((ws.data.get("attribution_features") or {}).keys())
                new_f = sorted(now_feats - before_feats)
                new_obs = len(ws.data.get("observations") or {}) - before_obs
                new_claims = len(ws.data.get("claims") or {}) - before_claims
                material_new = bool(new_f or new_obs > 0 or new_claims > 0)
                disc_res = discover_candidates(ws, objective=objective)
            else:
                stop_reason = "research_execution_failed_or_no_material_result"
        else:
            stop_reason = ("research_planned_pending_authorization" if plan.get("tasks") and not execute_research else
                           ("no_authorized_ready_tasks" if not ready else "no_research_tasks"))
        rounds.append({"round": rno, "features_added": ex.get("new_features"), "feature_count": ex.get("feature_count"),
                       "comparison_count": cmp_res.get("comparison_count"), "candidate_count": disc_res.get("candidate_count"),
                       "cluster_count": disc_res.get("cluster_count"),
                       "research_plan_id": plan["plan_id"], "ready_tasks": len(ready),
                       "research_executed": executed, "material_new_evidence": material_new,
                       "stop_reason": stop_reason})
        if execute_research and ready and material_new and rno < max_rounds:
            continue
        if material_new and rno >= max_rounds:
            stop_reason = "max_adaptive_rounds_reached"
            rounds[-1]["stop_reason"] = stop_reason
        break
    # assessment
    if assess_input is not None:
        ares = apply_attribution_assessment(ws, assess_input)
        steps.append({"step": "assess_external_input", "accepted": ares.get("accepted"),
                      "attribution_assessment_id": ares.get("attribution_assessment_id"),
                      "version": ares.get("version")})
    elif auto:
        seed = build_attribution_seed(ws, objective, hypothesis=hypothesis, level=level)
        ares = apply_attribution_assessment(ws, seed)
        steps.append({"step": "assess_auto_seed", "accepted": ares.get("accepted"),
                      "attribution_assessment_id": ares.get("attribution_assessment_id"),
                      "version": ares.get("version")})
    else:
        seed = build_attribution_seed(ws, objective, hypothesis=hypothesis, level=level)
        ares = {"accepted": None, "seed": seed}
        steps.append({"step": "seed_only", "seed_generated": True})
    ws.data["attribution_state"]["last_run"] = {
        "objective": _short(objective, 400), "rounds": rounds, "stop_reason": stop_reason,
        "assessment_id": ares.get("attribution_assessment_id") if isinstance(ares, dict) else None,
        "version": ares.get("version") if isinstance(ares, dict) else None,
        "at": utc_now(),
    }
    _run_log(ws, "attribution_run", {"objective": _short(objective, 300), "rounds": len(rounds),
                                     "stop_reason": stop_reason,
                                     "assessment_accepted": ares.get("accepted") if isinstance(ares, dict) else None})
    ws.rebuild_indexes()
    return {"ok": True, "rounds": rounds, "stop_reason": stop_reason, "steps": steps,
            "assessment_result": ares if assess_input is not None or auto else ares.get("seed"),
            "summary": inspect_attribution(ws, "summary")}


def inspect_attribution(ws, what="summary", id=None, *, markdown=False):
    _ensure_containers(ws)
    what = (what or "summary").lower()
    assessments = ws.data.get("attribution_assessments") or {}
    if what == "summary":
        latest = list(assessments.values())[-1] if assessments else None
        return {
            "schema_version": ATTRIBUTION_VALIDATION_SCHEMA, "workspace_id": ws.data.get("workspace_id"),
            "case_id": ws.data.get("case_id"),
            "counts": {
                "features": len(ws.data.get("attribution_features") or {}),
                "features_by_category": {c: sum(1 for f in (ws.data.get("attribution_features") or {}).values() if f.get("category") == c) for c in FEATURE_CATEGORIES},
                "features_by_classification": {c: sum(1 for f in (ws.data.get("attribution_features") or {}).values() if f.get("classification") == c) for c in FEATURE_CLASSIFICATIONS},
                "comparisons": len(ws.data.get("attribution_comparisons") or {}),
                "candidates": len(ws.data.get("attribution_candidates") or {}),
                "clusters": len(ws.data.get("attribution_clusters") or {}),
                "events": len(ws.data.get("attribution_events") or {}),
                "assessments": len(assessments),
                "assessment_rejections": len(ws.data.get("attribution_rejections") or []),
                "research_plans": len(ws.data.get("attribution_research") or {}),
                "aliases": len(ws.data.get("attribution_aliases") or {}),
            },
            "latest_assessment": ({"attribution_assessment_id": latest.get("attribution_assessment_id"),
                                   "version": latest.get("version"), "validation_status": latest.get("validation_status"),
                                   "executive_summary": (latest.get("executive_attribution_assessment") or {}).get("summary"),
                                   "scope_statuses": {s: (latest.get("attribution_conclusions_by_scope", {}).get(s) or {}).get("conclusion_status") for s in ATTRIBUTION_SCOPES},
                                   "reasoning_assessment_id": latest.get("reasoning_assessment_id")} if latest else None),
            "last_run": (ws.data.get("attribution_state") or {}).get("last_run"),
            "recent_runs": (ws.data.get("attribution_runs") or [])[-6:],
        }
    if what == "features":
        return {"features": list((ws.data.get("attribution_features") or {}).values())}
    if what == "feature":
        f = (ws.data.get("attribution_features") or {}).get(id)
        if not f:
            raise KeyError(f"unknown attribution feature id: {id}")
        return {"feature": f}
    if what == "comparisons":
        return {"comparisons": list((ws.data.get("attribution_comparisons") or {}).values())}
    if what == "comparison":
        c = (ws.data.get("attribution_comparisons") or {}).get(id)
        if not c:
            raise KeyError(f"unknown attribution comparison id: {id}")
        return {"comparison": c}
    if what == "candidates":
        return {"candidates": list((ws.data.get("attribution_candidates") or {}).values())}
    if what == "candidate":
        c = (ws.data.get("attribution_candidates") or {}).get(id)
        if not c:
            raise KeyError(f"unknown attribution candidate id: {id}")
        return {"candidate": c}
    if what == "clusters":
        return {"clusters": list((ws.data.get("attribution_clusters") or {}).values())}
    if what == "cluster":
        c = (ws.data.get("attribution_clusters") or {}).get(id)
        if not c:
            raise KeyError(f"unknown attribution cluster id: {id}")
        return {"cluster": c}
    if what == "events":
        return {"events": list((ws.data.get("attribution_events") or {}).values())}
    if what == "event":
        e = (ws.data.get("attribution_events") or {}).get(id)
        if not e:
            raise KeyError(f"unknown attribution event id: {id}")
        return {"event": e}
    if what == "assessments":
        return {"assessments": [{"attribution_assessment_id": a.get("attribution_assessment_id"), "version": a.get("version"),
                                 "validation_status": a.get("validation_status"),
                                 "generated_at": a.get("generated_at"), "updated_at": a.get("updated_at"),
                                 "conclusion": (a.get("executive_attribution_assessment") or {}).get("summary")}
                                for a in assessments.values()],
                "rejections": ws.data.get("attribution_rejections") or [],
                "history": {k: [{"version": h.get("version"), "status": h.get("status"),
                                 "updated_at": h.get("updated_at")} for h in v] for k, v in (ws.data.get("attribution_history") or {}).items()}}
    if what == "assessment":
        if id:
            a = assessments.get(id)
            if not a:
                # allow history rejection id?
                raise KeyError(f"unknown attribution assessment id: {id}")
        else:
            if not assessments:
                raise KeyError("no accepted attribution assessment available")
            a = list(assessments.values())[-1]
        out = {"assessment": a, "history": (ws.data.get("attribution_history") or {}).get(a.get("attribution_assessment_id")) or []}
        if markdown:
            out["markdown"] = a.get("markdown") or _attribution_markdown(a)
        return out
    if what == "aliases":
        return {"aliases": list((ws.data.get("attribution_aliases") or {}).values())}
    if what == "research":
        if id:
            p = (ws.data.get("attribution_research") or {}).get(id)
            if not p:
                raise KeyError(f"unknown attribution research plan id: {id}")
            return {"research_plan": p}
        return {"research_plans": list((ws.data.get("attribution_research") or {}).values())}
    if what == "gaps":
        return {"gaps": [g for g in (ws.data.get("gaps") or []) if g.get("source") == "phase7_attribution"]}
    if what == "audit":
        return {"workspace_id": ws.data.get("workspace_id"), "recent_runs": ws.data.get("attribution_runs") or [],
                "rejections": ws.data.get("attribution_rejections") or [],
                "policy": {"passive_read_only": True, "automatic_actor_attribution": False,
                           "no_persistent_actor_database": True, "untrusted_content_data_only": True}}
    raise KeyError(f"unknown attribution inspect target: {what}")


def validate_attribution_workspace(ws, *, id=None) -> dict:
    _ensure_containers(ws)
    errors, warnings = [], []
    feats = ws.data.get("attribution_features") or {}
    comps = ws.data.get("attribution_comparisons") or {}
    cands = ws.data.get("attribution_candidates") or {}
    clusters = ws.data.get("attribution_clusters") or {}
    events = ws.data.get("attribution_events") or {}
    assessments = ws.data.get("attribution_assessments") or {}
    for fid, f in feats.items():
        if f.get("category") not in FEATURE_CATEGORIES:
            errors.append(f"invalid_feature_category:{fid}")
        if f.get("classification") not in FEATURE_CLASSIFICATIONS:
            errors.append(f"invalid_feature_classification:{fid}")
        if f.get("comparison_method") not in COMPARISON_METHODS:
            errors.append(f"invalid_feature_comparison_method:{fid}")
        if f.get("tlp") and f.get("tlp") not in TLP_RANK and f.get("tlp") != "TLP:UNKNOWN":
            errors.append(f"invalid_feature_tlp:{fid}")
        if f.get("comparison_method") == "semantic" and not (f.get("comparison_result") and f.get("comparison_evidence_refs")):
            errors.append(f"unsupported_semantic_feature_comparison:{fid}")
        er = f.get("evidence_refs") or {}
        for key, pool in (("claims", ws.data.get("claims", {})), ("observations", ws.data.get("observations", {})),
                          ("cross_skill", ws.data.get("cross_skill_evidence", {})), ("evidence", ws.data.get("evidence", {})),
                          ("relationships", ws.data.get("relationships", {}))):
            for ref in er.get(key) or []:
                if ref not in pool:
                    errors.append(f"dangling_feature_evidence_ref:{fid}:{key}:{ref}")
        for ref in er.get("integration") or []:
            if not any(ref in (ws.data.get(p) or {}) for p in ("integrated_findings", "integration_timeline",
                                                               "integration_iocs", "integration_enrichment",
                                                               "integration_correlations")):
                errors.append(f"dangling_feature_integration_ref:{fid}:{ref}")
        for ref in er.get("unknown") or []:
            errors.append(f"unknown_feature_evidence_ref:{fid}:{ref}")
    for cmpid, c in comps.items():
        if c.get("feature_a_id") not in feats or c.get("feature_b_id") not in feats:
            errors.append(f"dangling_comparison_feature_ref:{cmpid}")
        if c.get("comparison_method") not in COMPARISON_METHODS:
            errors.append(f"invalid_comparison_method:{cmpid}")
        if c.get("shared_origin_assessment") not in SHARED_ORIGIN_ASSESSMENTS:
            errors.append(f"invalid_shared_origin_assessment:{cmpid}")
        if c.get("comparison_method") == "semantic" and not (c.get("supporting_comparison_result") and c.get("comparison_evidence_refs")):
            errors.append(f"unsupported_semantic_comparison:{cmpid}")
        for ref in c.get("comparison_evidence_refs") or []:
            if not (ref in feats or ref in ws.data.get("claims", {}) or ref in ws.data.get("observations", {}) or
                    ref in ws.data.get("cross_skill_evidence", {}) or ref in ws.data.get("evidence", {}) or
                    ref in ws.data.get("relationships", {})):
                errors.append(f"dangling_comparison_evidence_ref:{cmpid}:{ref}")
    for cid, cd in cands.items():
        for fid in (cd.get("supporting_feature_ids") or []) + (cd.get("contradicting_feature_ids") or []) + (cd.get("neutral_feature_ids") or []):
            if fid not in feats:
                errors.append(f"dangling_candidate_feature_ref:{cid}:{fid}")
        if cd.get("candidate_type") not in CANDIDATE_TYPES:
            errors.append(f"invalid_candidate_type:{cid}")
        if cd.get("status") not in CANDIDATE_STATUSES:
            errors.append(f"invalid_candidate_status:{cid}")
        for al in cd.get("aliases") or []:
            if isinstance(al, dict) and al.get("equivalence") not in ALIAS_EQUIVALENCE:
                errors.append(f"invalid_alias_equivalence:{cid}")
            if isinstance(al, dict) and al.get("scope") not in (None, "source_scoped"):
                errors.append(f"alias_not_source_scoped:{cid}")
    for clid, cl in clusters.items():
        for fid in cl.get("member_feature_ids") or []:
            if fid not in feats:
                errors.append(f"dangling_cluster_feature_ref:{clid}:{fid}")
        ms = cl.get("merge_split_assessment") or {}
        if ms.get("transitive_merge_performed"):
            errors.append(f"automatic_transitive_merge_forbidden:{clid}")
        hist = cl.get("history") or []
        vers = [h.get("version") for h in hist if isinstance(h, dict)]
        if len(vers) != len(set(vers)):
            errors.append(f"duplicate_cluster_history_version:{clid}")
    for eid, ev in events.items():
        dm = ev.get("diamond_model") or {}
        for vname in DIAMOND_VERTICES:
            v = dm.get(vname)
            if not isinstance(v, dict):
                errors.append(f"missing_diamond_vertex:{eid}:{vname}")
                continue
            if v.get("status") == "unknown" and (v.get("values") or v.get("feature_ids") or v.get("candidate_ids")):
                errors.append(f"fabricated_unknown_vertex:{eid}:{vname}")
            for fid in v.get("feature_ids") or []:
                if fid not in feats:
                    errors.append(f"dangling_event_vertex_feature:{eid}:{vname}:{fid}")
            for cid in v.get("candidate_ids") or []:
                if cid not in cands:
                    errors.append(f"dangling_event_vertex_candidate:{eid}:{vname}:{cid}")
        for rel in ev.get("relationships") or []:
            if rel.get("source_vertex") not in DIAMOND_VERTICES or rel.get("target_vertex") not in DIAMOND_VERTICES:
                errors.append(f"invalid_diamond_relationship_vertex:{eid}")
    target_assessments = [assessments[id]] if id else list(assessments.values())
    for a in target_assessments:
        aid = a.get("attribution_assessment_id")
        if not aid:
            errors.append("assessment_missing_id")
            continue
        if a.get("validation_errors"):
            errors.append(f"accepted_assessment_has_validation_errors:{aid}")
        if a.get("validation_status") not in ("valid", "valid_with_warnings"):
            errors.append(f"invalid_assessment_status:{aid}")
        if a.get("reasoning_assessment_id") and a.get("reasoning_assessment_id") not in (ws.data.get("assessments") or {}):
            errors.append(f"dangling_reasoning_assessment_ref:{aid}:{a.get('reasoning_assessment_id')}")
        for sname, sc in (a.get("attribution_conclusions_by_scope") or {}).items():
            if sname not in ATTRIBUTION_SCOPES:
                errors.append(f"unknown_scope_in_assessment:{aid}:{sname}")
            if sc.get("candidate_id") and sc.get("candidate_id") not in cands:
                errors.append(f"dangling_scope_candidate_ref:{aid}:{sname}:{sc.get('candidate_id')}")
            for ref in sc.get("evidence_refs") or []:
                if ref.startswith("af_") and ref not in feats:
                    errors.append(f"dangling_scope_feature_ref:{aid}:{sname}:{ref}")
                elif ref.startswith("acand_") and ref not in cands:
                    errors.append(f"dangling_scope_candidate_ref:{aid}:{sname}:{ref}")
                elif ref.startswith("acmp_") and ref not in comps:
                    errors.append(f"dangling_scope_comparison_ref:{aid}:{sname}:{ref}")
                elif ref.startswith("aclus_") and ref not in clusters:
                    errors.append(f"dangling_scope_cluster_ref:{aid}:{sname}:{ref}")
                elif ref.startswith("aev_") and ref not in events:
                    errors.append(f"dangling_scope_event_ref:{aid}:{sname}:{ref}")
                elif ref.startswith("claim_") and ref not in ws.data.get("claims", {}):
                    errors.append(f"dangling_scope_claim_ref:{aid}:{sname}:{ref}")
        for e in a.get("diamond_model_events") or []:
            if e.get("event_id") not in events:
                # assessment may define event not yet in workspace only if tampered/not stored
                errors.append(f"dangling_assessment_event_ref:{aid}:{e.get('event_id')}")
    if id and id not in assessments:
        errors.append(f"unknown_assessment_id:{id}")
    report = {"schema_version": ATTRIBUTION_VALIDATION_SCHEMA, "validated_at": utc_now(),
              "status": "invalid" if errors else ("valid_with_warnings" if warnings else "valid"),
              "errors": sorted(set(errors)), "warnings": sorted(set(warnings)),
              "counts": {"features": len(feats), "comparisons": len(comps), "candidates": len(cands),
                         "clusters": len(clusters), "events": len(events), "assessments": len(assessments),
                         "assessment_rejections": len(ws.data.get("attribution_rejections") or []),
                         "aliases": len(ws.data.get("attribution_aliases") or {}),
                         "research_plans": len(ws.data.get("attribution_research") or {})}}
    _run_log(ws, "validate", {k: report[k] for k in ("status", "errors", "counts")} | {"error_count": len(report["errors"])})
    return report
