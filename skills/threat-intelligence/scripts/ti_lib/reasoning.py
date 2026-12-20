"""Phase 5B intelligence reasoning: ACH, assumptions, alternative analysis, bias checks,
gaps, horizon scanning, confidence/likelihood, structured validation and history.

Deterministic software performs evidence linkage, caps, ACH consistency scoring, citation
and prompt-injection checks, method selection, follow-up capability mapping and state/history.
Hermes LLM may only supply contextual analytical reasoning through strict structured JSON;
external content remains untrusted data and is never followed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime, timezone

from .config import Redactor
from .evidence import CLAIM_TYPES, _has_secret_text, contains_embedded_instructions
from .schemas import SCHEMA_VERSION, utc_now

REASONING_SCHEMA = "hermes-ti.reasoning-assessment/1.0"
REASONING_RUN_SCHEMA = "hermes-ti.reasoning-validation/1.0"
METHODOLOGY_SELECTION_SCHEMA = "hermes-ti.methodology-selection/1.0"

INTELLIGENCE_LEVELS = ("technical", "tactical", "operational", "strategic")
THREAT_CONTEXTS = ("ioc", "malware", "campaign", "geographic", "sector", "vulnerability",
                   "ransomware", "emerging_threat")
METHOD_PROFILES = ("lightweight", "structured", "ach_full")
ALLOWED_METHODS = ("ach", "key_assumptions", "alternative_analysis", "bias_check",
                   "gap_analysis", "horizon_scan")
HYPOTHESIS_TYPES = ("primary", "alternative", "unknown_outcome")
HYPOTHESIS_STATUSES = ("active", "weakened", "rejected", "unassessed")
ACH_STANCES = ("supports", "contradicts", "neutral", "inconclusive")
WEIGHT_LEVELS = ("high", "medium", "low")
DECEPTION_RISKS = ("low", "medium", "high", "unknown", "unassessed")
ASSUMPTION_STATUSES = ("validated", "plausible", "uncertain", "invalidated", "unassessed")
IMPACT_LEVELS = ("high", "medium", "low")
BIAS_NAMES = ("confirmation_bias", "anchoring_bias", "availability_bias", "mirror_imaging",
              "groupthink", "hindsight_bias", "overconfidence", "selection_bias",
              "base_rate_neglect", "circular_reporting", "other")
BIAS_PRESENCE = ("yes", "possible", "no", "unassessed")
STATEMENT_TYPES = ("observed", "derived", "inferred", "hypothetical")
CONFIDENCE_LEVELS = ("low", "moderate", "high", "unassessed")
LIKELIHOOD_LEVELS = ("almost no chance", "very unlikely", "unlikely", "roughly even",
                     "likely", "very likely", "almost certain", "insufficient_evidence",
                     "unknown", "unassessed")
THREAT_LEVELS = ("low", "moderate", "high", "severe", "unknown", "unassessed")
INDICATOR_DIRECTIONS = ("strengthen", "weaken", "change", "confirm", "refute")
OBSERVABILITY_LEVELS = ("high", "medium", "low", "unassessed")
GAP_TYPES = ("evidence", "collection", "analytical", "temporal", "source_independence",
             "coverage", "other")
PRIORITIES = ("high", "medium", "low")
HORIZON_TIMEFRAMES = ("0-30d", "1-3m", "3-12m", "12m+")
TREND_DIRECTIONS = ("increasing", "decreasing", "stable", "uncertain", "emerging")

ASSESSMENT_FIELDS = {"schema_version", "assessment_id", "analytical_question", "intelligence_level",
                     "threat_context", "method_profile", "methodologies_used", "claims", "hypotheses",
                     "assumptions", "ach", "alternative_analysis", "bias_checks", "confidence",
                     "likelihood", "statements", "key_judgments", "threat_assessment", "indicators",
                     "gaps", "recommendations", "horizon_scan", "limitations", "insufficient_evidence",
                     "notes", "revision_reason"}
HYPOTHESIS_FIELDS = {"hypothesis_id", "statement", "hypothesis_type", "status", "rationale",
                     "claim_ids", "assumptions", "limitations"}
ASSUMPTION_FIELDS = {"assumption_id", "statement", "status", "impact", "testable", "claim_ids",
                     "rationale"}
ACH_FIELDS = {"matrix", "favored_hypotheses", "notes", "hypothesis_ids"}
ACH_ROW_FIELDS = {"hypothesis_id", "claim_id", "evidence_id", "observation_id", "stance",
                  "relevance", "diagnostic_value", "deception_risk", "rationale"}
ALT_FIELDS = {"analysis_id", "alternative_hypothesis_id", "alternative_explanation", "argument",
              "supporting_claim_ids", "defeating_claim_ids", "assessment", "rationale"}
BIAS_FIELDS = {"bias", "present", "rationale", "mitigation"}
CONF_FIELDS = {"level", "rationale", "basis"}
LIKE_FIELDS = {"level", "rationale", "timeframe"}
STATEMENT_FIELDS = {"statement_id", "text", "statement_type", "claim_ids", "assumption_ids",
                    "hypothesis_id", "rationale", "limitations"}
JUDGMENT_FIELDS = {"judgment_id", "statement", "statement_type", "confidence_level",
                   "likelihood_level", "claim_ids", "assumption_ids", "hypothesis_ids",
                   "limitations", "rationale", "insufficient_evidence", "change_indicators"}
THREAT_FIELDS = {"level", "rationale", "timeframe", "drivers", "limitations", "claim_ids"}
INDICATOR_FIELDS = {"indicator_id", "statement", "direction", "target_hypothesis_id",
                    "target_judgment_id", "observability", "timeframe", "rationale",
                    "collection_capability"}
GAP_FIELDS = {"gap_id", "description", "gap_type", "impact", "related_hypothesis_ids",
              "related_claim_ids", "recommendation", "priority"}
REC_FIELDS = {"recommendation_id", "action", "capability", "priority", "rationale",
              "linked_gap_ids", "linked_hypothesis_ids", "source"}
HORIZON_FIELDS = {"time_horizon", "trends", "emerging_risks", "weak_signals", "limitations"}
TREND_FIELDS = {"trend_id", "statement", "timeframe", "direction", "likelihood", "confidence",
                "drivers", "uncertainties", "indicators", "claim_ids", "assumption_ids", "rationale"}
RISK_FIELDS = {"risk_id", "statement", "timeframe", "likelihood", "confidence", "rationale",
               "claim_ids", "assumption_ids"}
SIGNAL_FIELDS = {"signal_id", "statement", "rationale", "claim_ids", "assumption_ids",
                 "hypothesis_id", "confidence"}

_ID_PATTERNS = {
    "claim": re.compile(r"\bclaim_[0-9a-f]{6,}\b"),
    "obs": re.compile(r"\bobs_[0-9a-f]{6,}\b"),
    "ev": re.compile(r"\bev_[0-9a-f]{6,}\b"),
    "rel": re.compile(r"\b(?:wsrel|rel)_[0-9a-f]{6,}\b"),
    "lin": re.compile(r"\blin_[0-9a-f]{6,}\b"),
    "ras": re.compile(r"\bras_[0-9a-f]{6,}\b"),
}
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
_NUM_PROB_RE = re.compile(
    r"(?i)(?:\b(?:confidence|probability|prob\.?|chance|likelihood)\b.{0,24}\b\d{1,3}(?:\.\d+)?\s*%|"
    r"\b\d{1,3}(?:\.\d+)?\s*%\s*(?:confidence|probability|chance|likely|likelihood)|"
    r"\b(?:probability|chance|confidence|likelihood)\b.{0,15}(?:of|is|=|:|at|are)?\s*(?:0?\.\d+|1\.0)\b|"
    r"\b0?\.\d+\s*(?:probability|chance|confidence))")
_ADMIRALTY_CONVERSION_RE = re.compile(r"(?i)(?:\badmiralty\b.{0,80}\b(?:means?|therefore|thus|hence|implies?|=>|->|converts?|translates?|equals?)\b.{0,50}\b(?:high|moderate|medium|low)\s+confidence\b|\bconfidence\b.{0,50}\b(?:from|based\s+on|because\s+of|derived\s+from)\b.{0,40}\badmiralty\b)")
_CAUSAL_RE = re.compile(r"(?i)\b(?:caused?|causes|causing|led to|leads to|resulted in|due to|because of|as a result of|responsible for|enabled|drove|driven by)\b")
_ATTRIBUTION_RE = re.compile(r"(?i)\b(?:attributed to|conducted by|operated by|same actor|is the actor|was the actor|actor identity|responsible actor|carried out by|perpetrated by)\b")
_HEDGE_RE = re.compile(r"(?i)\b(?:may|might|could|possible|possibly|hypothes[ie]s|unconfirmed|unknown|alternative)\b")
_CITATION_REF_RE = re.compile(r"\b(claim|obs|ev|wsrel|rel|lin|ras)_[0-9a-f]{6,}\b")
_CAPABILITY_CACHE: dict | None = None

# Weighting for ACH inconsistency is ordinal, deterministic and never a probability.
_DIAG_WEIGHT = {"high": 3, "medium": 2, "low": 1}
_REL_WEIGHT = {"high": 3, "medium": 2, "low": 1}
_CHECK_INJECTION = True


class ReasoningInputError(ValueError):
    """Strict structured input/schema error."""


def _norm(s) -> str:
    return " ".join(str(s or "").split())


def _short(s, n=500):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def _hash(obj, n=12):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


def assessment_id_for(question: str, intelligence_level: str = "technical") -> str:
    return "ras_" + _hash({"q": _norm(question).casefold(), "level": str(intelligence_level).lower()}, 12)


def _schema_keys(obj, allowed: set, where: str):
    if not isinstance(obj, dict):
        raise ReasoningInputError(f"{where} must be an object")
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        raise ReasoningInputError(f"{where}: unknown field(s): {','.join(unknown)}")


def _str(obj, key, where, *, required=False, maxlen=1200, allow_empty=False):
    val = obj.get(key)
    if val is None:
        if required:
            raise ReasoningInputError(f"{where}.{key} is required")
        return None
    if not isinstance(val, str):
        raise ReasoningInputError(f"{where}.{key} must be a string")
    val = val.strip()
    if not val and not allow_empty:
        if required:
            raise ReasoningInputError(f"{where}.{key} cannot be empty")
        return ""
    if len(val) > maxlen:
        raise ReasoningInputError(f"{where}.{key} too long (max {maxlen})")
    return val


def _enum(val, allowed, where, *, default=None, required=False):
    if val is None:
        if required:
            raise ReasoningInputError(f"{where} is required")
        return default
    if not isinstance(val, str):
        raise ReasoningInputError(f"{where} must be a string")
    v = val.strip().lower()
    if v not in allowed:
        raise ReasoningInputError(f"{where} must be one of {list(allowed)}")
    return v


def _str_list(obj, key, where, *, max_items=50, maxlen=300, enum=None, required=False):
    if obj.get(key) is None:
        if required:
            raise ReasoningInputError(f"{where}.{key} is required")
        return []
    vals = obj.get(key)
    if isinstance(vals, str):
        vals = [vals]
    if not isinstance(vals, list) or len(vals) > max_items:
        raise ReasoningInputError(f"{where}.{key} must be a list of <= {max_items} strings")
    out = []
    for i, v in enumerate(vals):
        if not isinstance(v, str) or not v.strip():
            raise ReasoningInputError(f"{where}.{key}[{i}] must be a non-empty string")
        s = v.strip()
        if len(s) > maxlen:
            raise ReasoningInputError(f"{where}.{key}[{i}] too long (max {maxlen})")
        if enum is not None:
            sl = s.lower()
            if sl not in enum:
                raise ReasoningInputError(f"{where}.{key}[{i}] must be one of {list(enum)}")
            s = sl
        if s not in out:
            out.append(s)
    return out


def _list_obj(obj, key, where, fields, *, max_items=50, required=False):
    if obj.get(key) is None:
        if required:
            raise ReasoningInputError(f"{where}.{key} is required")
        return []
    vals = obj.get(key)
    if not isinstance(vals, list) or len(vals) > max_items:
        raise ReasoningInputError(f"{where}.{key} must be a list of <= {max_items} objects")
    out = []
    for i, item in enumerate(vals):
        _schema_keys(item, fields, f"{where}.{key}[{i}]")
        out.append(item)
    return out


def _iter_strings(obj, path="root"):
    if isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_strings(v, f"{path}[{i}]")


def _security_check(obj):
    for path, s in _iter_strings(obj):
        if _has_secret_text(s):
            raise ReasoningInputError(f"{path}: credential/secret-like material is not allowed in reasoning assessments")
        if _CHECK_INJECTION and contains_embedded_instructions(s):
            raise ReasoningInputError(f"{path}: embedded instruction pattern is not allowed; external content is untrusted data")


def _capabilities():
    global _CAPABILITY_CACHE
    if _CAPABILITY_CACHE is None:
        try:
            from .planner import CAPABILITY_DESCRIPTIONS
            _CAPABILITY_CACHE = dict(CAPABILITY_DESCRIPTIONS)
        except Exception:
            _CAPABILITY_CACHE = {}
    return _CAPABILITY_CACHE


# ---------------------------------------------------------------------------
# Methodology selection (selective/proportionate loading)
# ---------------------------------------------------------------------------

def recommend_methodologies(question: str, intelligence_level: str = "technical",
                            threat_context: list[str] | None = None, claim_count: int = 0) -> dict:
    question = _norm(question)
    level = str(intelligence_level or "technical").lower()
    context = [str(x).lower() for x in (threat_context or [])]
    try:
        cc = max(0, int(claim_count or 0))
    except Exception:
        cc = 0
    q = question.casefold()
    complex_terms = ("why", "how", "attribute", "attribution", "actor", "campaign", "landscape",
                      "compare", "competing", "hypothesis", "forecast", "horizon", "emerging",
                      "impact", "risk", "strategy", "strategic", "trend", "evaluate", "assess",
                      "alternatives", "causal", "relationship")
    complex_context = {"campaign", "geographic", "sector", "ransomware", "emerging_threat"}
    is_complex = level in ("operational", "strategic") or bool(set(context) & complex_context) or \
        cc >= 5 or any(t in q for t in complex_terms)
    is_simple = (level == "technical" and cc <= 2 and
                 (not context or set(context).issubset({"ioc", "malware", "vulnerability"})) and
                 not any(t in q for t in ("why", "how", "attribut", "campaign", "landscape",
                                          "compare", "hypothes", "forecast", "strategic", "evaluate",
                                          "assess", "causal")))
    if is_simple:
        return {
            "schema_version": METHODOLOGY_SELECTION_SCHEMA,
            "method_profile": "lightweight", "methodologies_used": ["key_assumptions", "gap_analysis"],
            "ach_required": False,
            "rationale": "Simple technical IOC lookup: proportionate lightweight assumptions/gap check; full ACH is not forced.",
            "inputs": {"intelligence_level": level, "threat_context": context, "claim_count": cc,
                       "complex_signals": False},
        }
    if (level == "strategic" or (is_complex and cc >= 8) or
            bool({"emerging_threat", "geographic", "sector"} & set(context))):
        return {
            "schema_version": METHODOLOGY_SELECTION_SCHEMA,
            "method_profile": "ach_full",
            "methodologies_used": ["ach", "key_assumptions", "alternative_analysis", "bias_check",
                                   "gap_analysis", "horizon_scan"],
            "ach_required": True,
            "rationale": "Complex/strategic assessment: competing hypotheses, assumptions, alternatives, bias, gaps and horizon scanning are proportionate.",
            "inputs": {"intelligence_level": level, "threat_context": context, "claim_count": cc,
                       "complex_signals": True},
        }
    return {
        "schema_version": METHODOLOGY_SELECTION_SCHEMA,
        "method_profile": "structured",
        "methodologies_used": ["ach", "key_assumptions", "alternative_analysis", "bias_check",
                               "gap_analysis"],
        "ach_required": True,
        "rationale": "Structured analytical question: competing hypotheses/alternatives and quality checks with proportionate depth.",
        "inputs": {"intelligence_level": level, "threat_context": context, "claim_count": cc,
                   "complex_signals": bool(is_complex)},
    }


# ---------------------------------------------------------------------------
# Strict input normalization
# ---------------------------------------------------------------------------

def _normalize_hypotheses(raw):
    out = []
    items = _list_obj(raw, "hypotheses", "assessment", HYPOTHESIS_FIELDS, max_items=20)
    seen = set()
    for i, h in enumerate(items):
        where = f"hypotheses[{i}]"
        hid = _str(h, "hypothesis_id", where, required=True, maxlen=80)
        if hid in seen:
            raise ReasoningInputError(f"{where}.hypothesis_id duplicate: {hid}")
        seen.add(hid)
        out.append({
            "hypothesis_id": hid,
            "statement": _str(h, "statement", where, required=True, maxlen=1200),
            "hypothesis_type": _enum(h.get("hypothesis_type"), HYPOTHESIS_TYPES, f"{where}.hypothesis_type", default="primary"),
            "status": _enum(h.get("status"), HYPOTHESIS_STATUSES, f"{where}.status", default="active"),
            "rationale": _str(h, "rationale", where, maxlen=1000) or "",
            "claim_ids": _str_list(h, "claim_ids", where, max_items=100),
            "assumptions": _str_list(h, "assumptions", where, max_items=40, maxlen=500),
            "limitations": _str_list(h, "limitations", where, max_items=30, maxlen=300),
        })
    return out


def _normalize_assumptions(raw):
    out = []
    items = _list_obj(raw, "assumptions", "assessment", ASSUMPTION_FIELDS, max_items=40)
    seen = set()
    for i, a in enumerate(items):
        where = f"assumptions[{i}]"
        aid = _str(a, "assumption_id", where, required=True, maxlen=80)
        if aid in seen:
            raise ReasoningInputError(f"{where}.assumption_id duplicate: {aid}")
        seen.add(aid)
        testable = a.get("testable", True)
        if not isinstance(testable, bool):
            raise ReasoningInputError(f"{where}.testable must be boolean")
        out.append({
            "assumption_id": aid,
            "statement": _str(a, "statement", where, required=True, maxlen=1000),
            "status": _enum(a.get("status"), ASSUMPTION_STATUSES, f"{where}.status", default="unassessed"),
            "impact": _enum(a.get("impact"), IMPACT_LEVELS, f"{where}.impact", default="medium"),
            "testable": testable,
            "claim_ids": _str_list(a, "claim_ids", where, max_items=100),
            "rationale": _str(a, "rationale", where, maxlen=1000) or "",
        })
    return out


def _normalize_ach(raw):
    if raw.get("ach") is None:
        return None
    ach = raw["ach"]
    _schema_keys(ach, ACH_FIELDS, "assessment.ach")
    rows = []
    raw_rows = ach.get("matrix")
    if raw_rows is None:
        raw_rows = []
    if not isinstance(raw_rows, list) or len(raw_rows) > 500:
        raise ReasoningInputError("assessment.ach.matrix must be a list of <= 500 objects")
    for i, row in enumerate(raw_rows):
        where = f"ach.matrix[{i}]"
        _schema_keys(row, ACH_ROW_FIELDS, where)
        rows.append({
            "hypothesis_id": _str(row, "hypothesis_id", where, required=True, maxlen=80),
            "claim_id": _str(row, "claim_id", where, required=True, maxlen=160),
            "evidence_id": _str(row, "evidence_id", where, maxlen=160),
            "observation_id": _str(row, "observation_id", where, maxlen=160),
            "stance": _enum(row.get("stance"), ACH_STANCES, f"{where}.stance", required=True),
            "relevance": _enum(row.get("relevance"), WEIGHT_LEVELS, f"{where}.relevance", default="medium"),
            "diagnostic_value": _enum(row.get("diagnostic_value"), WEIGHT_LEVELS, f"{where}.diagnostic_value", default="medium"),
            "deception_risk": _enum(row.get("deception_risk"), DECEPTION_RISKS, f"{where}.deception_risk", default="unassessed"),
            "rationale": _str(row, "rationale", where, maxlen=1000) or "",
        })
    return {
        "matrix": rows,
        "favored_hypotheses": _str_list(ach, "favored_hypotheses", "assessment.ach", max_items=20),
        "notes": _str(ach, "notes", "assessment.ach", maxlen=1000) or "",
        "hypothesis_ids": _str_list(ach, "hypothesis_ids", "assessment.ach", max_items=20),
    }


def _normalize_alternative(raw):
    out = []
    for i, a in enumerate(_list_obj(raw, "alternative_analysis", "assessment", ALT_FIELDS, max_items=20)):
        where = f"alternative_analysis[{i}]"
        out.append({
            "analysis_id": _str(a, "analysis_id", where, required=True, maxlen=80),
            "alternative_hypothesis_id": _str(a, "alternative_hypothesis_id", where, maxlen=80),
            "alternative_explanation": _str(a, "alternative_explanation", where, required=True, maxlen=1000),
            "argument": _str(a, "argument", where, maxlen=1500) or "",
            "supporting_claim_ids": _str_list(a, "supporting_claim_ids", where, max_items=100),
            "defeating_claim_ids": _str_list(a, "defeating_claim_ids", where, max_items=100),
            "assessment": _str(a, "assessment", where, maxlen=1000) or "",
            "rationale": _str(a, "rationale", where, maxlen=1000) or "",
        })
    return out


def _normalize_bias(raw):
    out = []
    for i, b in enumerate(_list_obj(raw, "bias_checks", "assessment", BIAS_FIELDS, max_items=20)):
        where = f"bias_checks[{i}]"
        out.append({
            "bias": _enum(b.get("bias"), BIAS_NAMES, f"{where}.bias", required=True),
            "present": _enum(b.get("present"), BIAS_PRESENCE, f"{where}.present", required=True),
            "rationale": _str(b, "rationale", where, required=True, maxlen=1000),
            "mitigation": _str(b, "mitigation", where, maxlen=1000) or "",
        })
    return out


def _normalize_confidence_likelihood(raw):
    conf_raw = raw.get("confidence")
    if conf_raw is None:
        raise ReasoningInputError("assessment.confidence is required")
    _schema_keys(conf_raw, CONF_FIELDS, "assessment.confidence")
    confidence = {
        "level": _enum(conf_raw.get("level"), CONFIDENCE_LEVELS, "assessment.confidence.level", required=True),
        "rationale": _str(conf_raw, "rationale", "assessment.confidence", required=True, maxlen=1200),
        "basis": _str(conf_raw, "basis", "assessment.confidence", maxlen=600) or "",
    }
    like_raw = raw.get("likelihood")
    if like_raw is None:
        raise ReasoningInputError("assessment.likelihood is required")
    _schema_keys(like_raw, LIKE_FIELDS, "assessment.likelihood")
    likelihood = {
        "level": _enum(like_raw.get("level"), LIKELIHOOD_LEVELS, "assessment.likelihood.level", required=True),
        "rationale": _str(like_raw, "rationale", "assessment.likelihood", required=True, maxlen=1200),
        "timeframe": _str(like_raw, "timeframe", "assessment.likelihood", maxlen=120) or "",
    }
    return confidence, likelihood


def _normalize_statements(raw):
    out = []
    for i, s in enumerate(_list_obj(raw, "statements", "assessment", STATEMENT_FIELDS, max_items=100)):
        where = f"statements[{i}]"
        out.append({
            "statement_id": _str(s, "statement_id", where, required=True, maxlen=80),
            "text": _str(s, "text", where, required=True, maxlen=1200),
            "statement_type": _enum(s.get("statement_type"), STATEMENT_TYPES, f"{where}.statement_type", required=True),
            "claim_ids": _str_list(s, "claim_ids", where, max_items=100),
            "assumption_ids": _str_list(s, "assumption_ids", where, max_items=50),
            "hypothesis_id": _str(s, "hypothesis_id", where, maxlen=80),
            "rationale": _str(s, "rationale", where, maxlen=1000) or "",
            "limitations": _str_list(s, "limitations", where, max_items=30, maxlen=300),
        })
    return out


def _normalize_judgments(raw):
    out = []
    for i, j in enumerate(_list_obj(raw, "key_judgments", "assessment", JUDGMENT_FIELDS, max_items=60)):
        where = f"key_judgments[{i}]"
        insuff = j.get("insufficient_evidence", False)
        if not isinstance(insuff, bool):
            raise ReasoningInputError(f"{where}.insufficient_evidence must be boolean")
        out.append({
            "judgment_id": _str(j, "judgment_id", where, required=True, maxlen=80),
            "statement": _str(j, "statement", where, required=True, maxlen=1200),
            "statement_type": _enum(j.get("statement_type"), STATEMENT_TYPES, f"{where}.statement_type", required=True),
            "confidence_level": _enum(j.get("confidence_level"), CONFIDENCE_LEVELS, f"{where}.confidence_level", default="unassessed"),
            "likelihood_level": _enum(j.get("likelihood_level"), LIKELIHOOD_LEVELS, f"{where}.likelihood_level"),
            "claim_ids": _str_list(j, "claim_ids", where, max_items=100),
            "assumption_ids": _str_list(j, "assumption_ids", where, max_items=50),
            "hypothesis_ids": _str_list(j, "hypothesis_ids", where, max_items=20),
            "limitations": _str_list(j, "limitations", where, max_items=30, maxlen=300),
            "rationale": _str(j, "rationale", where, maxlen=1000) or "",
            "insufficient_evidence": insuff,
            "change_indicators": _str_list(j, "change_indicators", where, max_items=20, maxlen=400),
        })
    return out


def _normalize_threat(raw):
    if raw.get("threat_assessment") is None:
        return None
    t = raw["threat_assessment"]
    _schema_keys(t, THREAT_FIELDS, "assessment.threat_assessment")
    return {
        "level": _enum(t.get("level"), THREAT_LEVELS, "assessment.threat_assessment.level", required=True),
        "rationale": _str(t, "rationale", "assessment.threat_assessment", required=True, maxlen=1200),
        "timeframe": _str(t, "timeframe", "assessment.threat_assessment", maxlen=120) or "",
        "drivers": _str_list(t, "drivers", "assessment.threat_assessment", max_items=30, maxlen=300),
        "limitations": _str_list(t, "limitations", "assessment.threat_assessment", max_items=30, maxlen=300),
        "claim_ids": _str_list(t, "claim_ids", "assessment.threat_assessment", max_items=100),
    }


def _normalize_indicators(raw):
    out = []
    for i, ind in enumerate(_list_obj(raw, "indicators", "assessment", INDICATOR_FIELDS, max_items=80)):
        where = f"indicators[{i}]"
        out.append({
            "indicator_id": _str(ind, "indicator_id", where, required=True, maxlen=80),
            "statement": _str(ind, "statement", where, required=True, maxlen=1000),
            "direction": _enum(ind.get("direction"), INDICATOR_DIRECTIONS, f"{where}.direction", required=True),
            "target_hypothesis_id": _str(ind, "target_hypothesis_id", where, maxlen=80),
            "target_judgment_id": _str(ind, "target_judgment_id", where, maxlen=80),
            "observability": _enum(ind.get("observability"), OBSERVABILITY_LEVELS, f"{where}.observability", default="unassessed"),
            "timeframe": _str(ind, "timeframe", where, maxlen=120) or "",
            "rationale": _str(ind, "rationale", where, maxlen=1000) or "",
            "collection_capability": _str(ind, "collection_capability", where, maxlen=120),
        })
    return out


def _normalize_gaps(raw):
    out = []
    for i, g in enumerate(_list_obj(raw, "gaps", "assessment", GAP_FIELDS, max_items=50)):
        where = f"gaps[{i}]"
        out.append({
            "gap_id": _str(g, "gap_id", where, required=True, maxlen=80),
            "description": _str(g, "description", where, required=True, maxlen=1200),
            "gap_type": _enum(g.get("gap_type"), GAP_TYPES, f"{where}.gap_type", default="evidence"),
            "impact": _enum(g.get("impact"), IMPACT_LEVELS, f"{where}.impact", default="medium"),
            "related_hypothesis_ids": _str_list(g, "related_hypothesis_ids", where, max_items=20),
            "related_claim_ids": _str_list(g, "related_claim_ids", where, max_items=100),
            "recommendation": _str(g, "recommendation", where, maxlen=1000) or "",
            "priority": _enum(g.get("priority"), PRIORITIES, f"{where}.priority", default="medium"),
        })
    return out


def _normalize_recommendations(raw):
    out = []
    for i, r in enumerate(_list_obj(raw, "recommendations", "assessment", REC_FIELDS, max_items=50)):
        where = f"recommendations[{i}]"
        out.append({
            "recommendation_id": _str(r, "recommendation_id", where, required=True, maxlen=80),
            "action": _str(r, "action", where, required=True, maxlen=1200),
            "capability": _str(r, "capability", where, maxlen=120),
            "priority": _enum(r.get("priority"), PRIORITIES, f"{where}.priority", default="medium"),
            "rationale": _str(r, "rationale", where, maxlen=1000) or "",
            "linked_gap_ids": _str_list(r, "linked_gap_ids", where, max_items=30),
            "linked_hypothesis_ids": _str_list(r, "linked_hypothesis_ids", where, max_items=20),
            "source": _str(r, "source", where, maxlen=80) or "analyst",
        })
    return out


def _normalize_horizon(raw):
    if raw.get("horizon_scan") is None:
        return None
    h = raw["horizon_scan"]
    _schema_keys(h, HORIZON_FIELDS, "assessment.horizon_scan")
    trends = []
    for i, t in enumerate(_list_obj(h, "trends", "horizon_scan", TREND_FIELDS, max_items=30)):
        where = f"horizon_scan.trends[{i}]"
        trends.append({
            "trend_id": _str(t, "trend_id", where, required=True, maxlen=80),
            "statement": _str(t, "statement", where, required=True, maxlen=1200),
            "timeframe": _str(t, "timeframe", where, maxlen=120) or _str(h, "time_horizon", "horizon_scan", maxlen=120) or "",
            "direction": _enum(t.get("direction"), TREND_DIRECTIONS, f"{where}.direction", default="uncertain"),
            "likelihood": _enum(t.get("likelihood"), LIKELIHOOD_LEVELS, f"{where}.likelihood", default="unassessed"),
            "confidence": _enum(t.get("confidence"), CONFIDENCE_LEVELS, f"{where}.confidence", default="unassessed"),
            "drivers": _str_list(t, "drivers", where, max_items=20, maxlen=300),
            "uncertainties": _str_list(t, "uncertainties", where, max_items=20, maxlen=300),
            "indicators": _str_list(t, "indicators", where, max_items=20, maxlen=400),
            "claim_ids": _str_list(t, "claim_ids", where, max_items=100),
            "assumption_ids": _str_list(t, "assumption_ids", where, max_items=30),
            "rationale": _str(t, "rationale", where, maxlen=1000) or "",
        })
    risks = []
    for i, r in enumerate(_list_obj(h, "emerging_risks", "horizon_scan", RISK_FIELDS, max_items=30)):
        where = f"horizon_scan.emerging_risks[{i}]"
        risks.append({
            "risk_id": _str(r, "risk_id", where, required=True, maxlen=80),
            "statement": _str(r, "statement", where, required=True, maxlen=1200),
            "timeframe": _str(r, "timeframe", where, maxlen=120) or "",
            "likelihood": _enum(r.get("likelihood"), LIKELIHOOD_LEVELS, f"{where}.likelihood", default="unassessed"),
            "confidence": _enum(r.get("confidence"), CONFIDENCE_LEVELS, f"{where}.confidence", default="unassessed"),
            "rationale": _str(r, "rationale", where, maxlen=1000) or "",
            "claim_ids": _str_list(r, "claim_ids", where, max_items=100),
            "assumption_ids": _str_list(r, "assumption_ids", where, max_items=30),
        })
    signals = []
    for i, s in enumerate(_list_obj(h, "weak_signals", "horizon_scan", SIGNAL_FIELDS, max_items=30)):
        where = f"horizon_scan.weak_signals[{i}]"
        signals.append({
            "signal_id": _str(s, "signal_id", where, required=True, maxlen=80),
            "statement": _str(s, "statement", where, required=True, maxlen=1200),
            "rationale": _str(s, "rationale", where, maxlen=1000) or "",
            "claim_ids": _str_list(s, "claim_ids", where, max_items=100),
            "assumption_ids": _str_list(s, "assumption_ids", where, max_items=30),
            "hypothesis_id": _str(s, "hypothesis_id", where, maxlen=80),
            "confidence": _enum(s.get("confidence"), CONFIDENCE_LEVELS, f"{where}.confidence", default="unassessed"),
        })
    return {
        "time_horizon": _str(h, "time_horizon", "horizon_scan", maxlen=120) or "",
        "trends": trends, "emerging_risks": risks, "weak_signals": signals,
        "limitations": _str_list(h, "limitations", "horizon_scan", max_items=30, maxlen=300),
    }


def normalize_reasoning_input(raw: dict) -> dict:
    _schema_keys(raw, ASSESSMENT_FIELDS, "assessment")
    if raw.get("schema_version") not in (None, REASONING_SCHEMA):
        raise ReasoningInputError(f"assessment.schema_version must be {REASONING_SCHEMA}")
    _security_check(raw)
    question = _str(raw, "analytical_question", "assessment", required=True, maxlen=600)
    level = _enum(raw.get("intelligence_level"), INTELLIGENCE_LEVELS, "assessment.intelligence_level", default="technical")
    context = _str_list(raw, "threat_context", "assessment", max_items=8, enum=THREAT_CONTEXTS)
    profile = _enum(raw.get("method_profile"), METHOD_PROFILES, "assessment.method_profile")
    methods = _str_list(raw, "methodologies_used", "assessment", max_items=6, enum=ALLOWED_METHODS)
    insuff = raw.get("insufficient_evidence", False)
    if not isinstance(insuff, bool):
        raise ReasoningInputError("assessment.insufficient_evidence must be boolean")
    claims = _str_list(raw, "claims", "assessment", max_items=200, maxlen=160)
    confidence, likelihood = _normalize_confidence_likelihood(raw)
    out = {
        "schema_version": REASONING_SCHEMA,
        "analytical_question": question,
        "intelligence_level": level,
        "threat_context": context,
        "method_profile": profile,
        "methodologies_used": methods,
        "claims": claims,
        "hypotheses": _normalize_hypotheses(raw),
        "assumptions": _normalize_assumptions(raw),
        "ach": _normalize_ach(raw),
        "alternative_analysis": _normalize_alternative(raw),
        "bias_checks": _normalize_bias(raw),
        "confidence": confidence,
        "likelihood": likelihood,
        "statements": _normalize_statements(raw),
        "key_judgments": _normalize_judgments(raw),
        "threat_assessment": _normalize_threat(raw),
        "indicators": _normalize_indicators(raw),
        "gaps": _normalize_gaps(raw),
        "recommendations": _normalize_recommendations(raw),
        "horizon_scan": _normalize_horizon(raw),
        "limitations": _str_list(raw, "limitations", "assessment", max_items=40, maxlen=400),
        "insufficient_evidence": insuff,
        "notes": _str(raw, "notes", "assessment", maxlen=1200) or "",
        "revision_reason": _str(raw, "revision_reason", "assessment", maxlen=600) or "",
    }
    provided_id = _str(raw, "assessment_id", "assessment", maxlen=80)
    computed = assessment_id_for(question, level)
    if provided_id and provided_id != computed:
        raise ReasoningInputError(f"assessment_id mismatch: expected deterministic {computed}")
    out["assessment_id"] = computed
    # Derived/adjusted methodology selection (proportionate; explicit profile still respected).
    rec = recommend_methodologies(question, level, context, len(claims))
    if not out["method_profile"]:
        out["method_profile"] = rec["method_profile"]
        if not out["methodologies_used"] and rec["method_profile"] != "lightweight":
            out["methodologies_used"] = list(rec["methodologies_used"])
    if not out["methodologies_used"] and out["method_profile"] != "lightweight":
        out["methodologies_used"] = list(rec["methodologies_used"])
    out["methodology_selection"] = {
        **rec, "provided_profile": raw.get("method_profile"),
        "provided_methodologies": list(_str_list(raw, "methodologies_used", "assessment", max_items=6, enum=ALLOWED_METHODS)),
        "selected_profile": out["method_profile"],
        "selected_methodologies": list(out["methodologies_used"]),
    }
    return out


# ---------------------------------------------------------------------------
# Evidence summaries, ACH, citations and validation
# ---------------------------------------------------------------------------

def _ensure_containers(ws):
    d = ws.data
    d.setdefault("assessments", {})
    d.setdefault("reasoning_history", {})
    d.setdefault("reasoning_rejections", [])
    d.setdefault("reasoning_runs", [])


def _add_issue(issues, code, severity, message, field=None):
    issues.append({"code": code, "severity": severity, "message": message, "field": field})


def _claim_text_for_citations(claim):
    parts = [claim.get("claim_text") or ""]
    for e in claim.get("evidence") or []:
        parts.append(e.get("excerpt") or "")
        for s in (e.get("source"), e.get("primary_source")):
            if isinstance(s, dict):
                parts.extend([s.get("url") or "", s.get("title") or "", s.get("org") or ""])
    for s in (claim.get("source"), claim.get("primary_source")):
        if isinstance(s, dict):
            parts.extend([s.get("url") or "", s.get("title") or "", s.get("org") or ""])
    return "\n".join(parts)


def _evidence_summary(ws, claim_ids, linked_claims):
    claims = []
    primary_keys = {}
    flags = set()
    contradiction_ids = []
    inconclusive_ids = []
    actor_ids = []
    derived_only_ids = []
    circular_ids = []
    syndicated_ids = []
    deception_ids = []
    stale_ids = []
    invalid_ids = []
    unassessed_rel = unassessed_cred = 0
    support_counts = {"supporting": 0, "contradicting": 0, "inconclusive": 0}
    entries_total = 0
    first_party = False
    direct_ids = []
    for cid in sorted(set(claim_ids)):
        c = linked_claims.get(cid)
        if not c:
            invalid_ids.append(cid)
            continue
        adm = c.get("admiralty") or {}
        q = c.get("quality") or {}
        corr = c.get("corroboration") or {}
        ls = c.get("lineage_summary") or {}
        cflags = set(c.get("flags") or [])
        if c.get("validation_status") == "invalid":
            invalid_ids.append(cid)
        if adm.get("source_reliability") is None:
            unassessed_rel += 1
        if adm.get("information_credibility") is None:
            unassessed_cred += 1
        if c.get("status") in ("conflicting", "contradicted"):
            contradiction_ids.append(cid)
        if c.get("status") == "inconclusive":
            inconclusive_ids.append(cid)
        if c.get("claim_type") == "actor_claim" or "actor_sourced" in cflags:
            actor_ids.append(cid)
        if c.get("claim_type") == "derived_relationship" or c.get("evidence_basis") == "derived_relationship":
            derived_only_ids.append(cid)
        if ls.get("circular_reporting") or "circular_reporting" in cflags:
            circular_ids.append(cid)
        if ls.get("syndicated_or_copied") or "syndicated_reporting" in cflags:
            syndicated_ids.append(cid)
        if "deception_indicators_present" in cflags or "possible_fabricated_citation" in cflags or \
                "possible_false_flag_indicators" in cflags or "certainty_unwarranted" in cflags:
            deception_ids.append(cid)
        if "stale" in cflags or (c.get("freshness") or {}).get("value") == "stale":
            stale_ids.append(cid)
        if c.get("confirmation_status") == "first_party_confirmed" or (c.get("source") or {}).get("type") == "first_party" or \
                (c.get("primary_source") or {}).get("type") == "first_party":
            first_party = True
        if c.get("claim_type") == "observation" and c.get("evidence_basis") == "direct_observation" and \
                c.get("validation_status") != "invalid":
            direct_ids.append(cid)
        for e in c.get("evidence") or []:
            entries_total += 1
            st = e.get("stance")
            if st in support_counts:
                support_counts[st] += 1
        for ps in ls.get("primary_sources") or []:
            if not isinstance(ps, dict):
                continue
            if ps.get("type") == "actor":
                continue
            key = (str(ps.get("org") or "").casefold(), str(ps.get("url") or "").casefold())
            if any(key):
                primary_keys[key] = {"org": ps.get("org"), "url": ps.get("url"), "type": ps.get("type")}
        for f in cflags:
            flags.add(f)
        claims.append({
            "claim_id": cid, "claim_type": c.get("claim_type"), "evidence_basis": c.get("evidence_basis"),
            "status": c.get("status"), "validation_status": c.get("validation_status"),
            "confirmation_status": c.get("confirmation_status"), "confidence": q.get("claim_support", {}).get("value"),
            "source_accessibility": q.get("source_accessibility", {}).get("value"),
            "source_reliability": adm.get("source_reliability"),
            "information_credibility": adm.get("information_credibility"),
            "independent_primaries": corr.get("independent_primaries"),
            "origin_types": ls.get("origin_types") or [], "freshness": (c.get("freshness") or {}).get("value"),
            "tlp": c.get("tlp"), "flags": sorted(cflags),
            "lineage_ids": c.get("lineage_ids") or [],
            "contradictory_entries": sum(1 for e in (c.get("evidence") or []) if e.get("stance") == "contradicting"),
            "inconclusive_entries": sum(1 for e in (c.get("evidence") or []) if e.get("stance") == "inconclusive"),
            "load_bearing": c.get("load_bearing"),
        })
    return {
        "claims": claims, "claim_counts_by_type": {},
        "linked_claim_ids": list(claim_ids), "valid_claim_ids": [c["claim_id"] for c in claims if c["validation_status"] != "invalid"],
        "invalid_claim_ids": sorted(set(invalid_ids)),
        "unique_primary_sources": sorted(primary_keys.values(), key=lambda x: (str(x.get("org")), str(x.get("url")))),
        "independent_primary_count": len(primary_keys),
        "has_first_party": first_party,
        "contradictory_claim_ids": sorted(set(contradiction_ids)),
        "inconclusive_claim_ids": sorted(set(inconclusive_ids)),
        "actor_claim_ids": sorted(set(actor_ids)),
        "derived_relationship_claim_ids": sorted(set(derived_only_ids)),
        "circular_claim_ids": sorted(set(circular_ids)),
        "syndicated_claim_ids": sorted(set(syndicated_ids)),
        "deception_flag_claim_ids": sorted(set(deception_ids)),
        "stale_claim_ids": sorted(set(stale_ids)),
        "direct_observation_claim_ids": sorted(set(direct_ids)),
        "evidence_entry_stances": support_counts, "evidence_entries_total": entries_total,
        "flags": sorted(flags),
        "unassessed_source_reliability": unassessed_rel,
        "unassessed_information_credibility": unassessed_cred,
        "basis": "phase5a_claim_grades_lineage_and_stances",
    }


def _check_citations(ws, clean, linked_claims, issues):
    pools = {
        "claim": ws.data.get("claims", {}), "obs": ws.data.get("observations", {}),
        "ev": ws.data.get("evidence", {}), "wsrel": ws.data.get("relationships", {}),
        "rel": ws.data.get("relationships", {}), "lin": ws.data.get("lineage", {}),
        "ras": ws.data.get("assessments", {}),
    }
    if clean.get("assessment_id"):
        pools["ras"] = dict(pools["ras"], **{clean["assessment_id"]: {"assessment_id": clean["assessment_id"]}})
    known_urls = []
    for c in linked_claims.values():
        for u in _URL_RE.findall(_claim_text_for_citations(c)):
            known_urls.append(u.rstrip(".,;)"))
    for path, s in _iter_strings({k: v for k, v in clean.items() if k not in ("methodology_selection",)}):
        for m in _CITATION_REF_RE.finditer(s):
            prefix, ref = m.group(1), m.group(0)
            pool = pools.get(prefix, {})
            if ref not in pool:
                _add_issue(issues, "fabricated_citation", "error", f"Unknown citation identifier {ref} in {path}.", path)
        for url in _URL_RE.findall(s):
            u = url.rstrip(".,;)")
            if known_urls and u not in known_urls and not any(u in x or x in u for x in known_urls):
                _add_issue(issues, "citation_url_not_in_evidence", "warning",
                           f"URL cited in {path} is not present in linked claim evidence: {u[:160]}", path)
            elif not known_urls:
                _add_issue(issues, "citation_url_not_in_evidence", "warning",
                           f"URL cited in {path} has no linked claim evidence to support it: {u[:160]}", path)


def _attribution_asserted(statement: str) -> bool:
    for m in _ATTRIBUTION_RE.finditer(statement or ""):
        pre = statement[max(0, m.start() - 48):m.start()].lower()
        post = statement[m.end():m.end() + 48].lower()
        if re.search(r"\b(?:not|no|cannot|can't|doesn't|does not|do not|did not|without|alone|neither|nor|unconfirmed|prevent|avoid|against)\b", pre + " " + post):
            continue
        return True
    return False


def _causal_attribution_checks(statement, stype, linked_claims_for_stmt, issues, limitations, flags, where, *, confidence=None):
    if _CAUSAL_RE.search(statement):
        _add_issue(issues, "causal_language_requires_support", "warning",
                   "Causal language requires supporting evidence and explicit limitations.", where)
        limitations.append("causal_or_explanatory_language_present")
        flags.append("causal_language")
        direct_or_derived = any(
            (c.get("claim_type") == "derived_relationship") or
            any((e.get("relationship_id") or e.get("directness") == "direct") for e in (c.get("evidence") or [])) or
            c.get("evidence_basis") == "direct_observation"
            for c in linked_claims_for_stmt)
        indep = len({(str(ps.get("org") or "").casefold(), str(ps.get("url") or "").casefold())
                     for c in linked_claims_for_stmt for ps in ((c.get("lineage_summary") or {}).get("primary_sources") or []) if isinstance(ps, dict)})
        if stype == "observed" and not any(c.get("claim_type") == "derived_relationship" or
                                           any(e.get("relationship_id") for e in c.get("evidence") or [])
                                           for c in linked_claims_for_stmt):
            _add_issue(issues, "unsupported_causal_relationship", "error",
                       "An observed statement asserts causation without a direct relationship observation/claim.", where)
        elif stype == "inferred" and not direct_or_derived and indep < 2:
            _add_issue(issues, "unsupported_causal_relationship", "error",
                       "Inferred causal relationship lacks direct/derived support and independent corroboration.", where)
        elif confidence == "high" and indep < 2 and not direct_or_derived:
            _add_issue(issues, "confidence_cap_causal", "error",
                       "High confidence cannot rest on an unsupported single-source causal inference.", where)
    if _attribution_asserted(statement):
        has_attr_claim = any(c.get("claim_type") in ("attribution", "actor_claim") for c in linked_claims_for_stmt)
        if stype in ("observed", "derived", "inferred"):
            if not has_attr_claim:
                _add_issue(issues, "unsupported_attribution", "error",
                           "Attribution statement requires a linked validated attribution/actor claim; technical observations alone do not establish actor identity.", where)
            if confidence == "high":
                # Attribution high confidence needs >=2 unique primary sources and attribution evidence.
                keys = {(str(ps.get("org") or "").casefold(), str(ps.get("url") or "").casefold())
                        for c in linked_claims_for_stmt for ps in ((c.get("lineage_summary") or {}).get("primary_sources") or []) if isinstance(ps, dict) and ps.get("type") != "actor"}
                if len(keys) < 2:
                    _add_issue(issues, "confidence_cap_attribution", "error",
                               "High-confidence attribution requires at least two independent primary sources and validated attribution evidence.", where)
        elif stype == "hypothetical":
            if not _HEDGE_RE.search(statement):
                _add_issue(issues, "unsupported_attribution", "error",
                           "Hypothetical attribution must be explicitly hedged and not asserted as fact.", where)
            if confidence == "high":
                _add_issue(issues, "confidence_cap_attribution", "error",
                           "Hypothetical attribution cannot carry high confidence.", where)


def _evaluate_ach(ws, clean, linked_lookup, issues, warnings_lims):
    ach = clean.get("ach")
    hypotheses = {h["hypothesis_id"]: h for h in clean.get("hypotheses") or []}
    if ach is None:
        return None
    rows = ach.get("matrix") or []
    if len(rows) == 0:
        _add_issue(issues, "ach_matrix_empty", "error", "ACH matrix has no evidence rows.", "ach.matrix")
    if len(hypotheses) < 2:
        _add_issue(issues, "competing_hypotheses_required", "error", "ACH requires at least two competing hypotheses.", "hypotheses")
    metrics = {}
    for hid, h in hypotheses.items():
        metrics[hid] = {
            "hypothesis_id": hid, "hypothesis_type": h.get("hypothesis_type"), "status": h.get("status"),
            "rows": 0, "supports": 0, "contradicts": 0, "neutral": 0, "inconclusive": 0,
            "support_score": 0, "contradiction_score": 0, "diagnostic_contradictions": 0,
            "supporting_claim_ids": [], "contradicting_claim_ids": [], "circular_support": False,
            "high_deception_support": False,
        }
    seen_pairs = set()
    total_contradicting = 0
    total_supporting = 0
    for i, row in enumerate(rows):
        where = f"ach.matrix[{i}]"
        hid = row.get("hypothesis_id")
        cid = row.get("claim_id")
        if hid not in hypotheses:
            _add_issue(issues, "unknown_hypothesis_reference", "error", f"ACH row references unknown hypothesis {hid}.", where)
            continue
        c = linked_lookup.get(cid)
        if c is None:
            _add_issue(issues, "missing_claim_reference", "error", f"ACH row references unknown claim {cid}.", where)
            continue
        if c.get("validation_status") == "invalid":
            _add_issue(issues, "invalid_claim_reference", "error", f"ACH row references invalid claim {cid}.", where)
        if row.get("evidence_id"):
            ev = ws.data.get("evidence", {}).get(row["evidence_id"])
            if not ev:
                _add_issue(issues, "missing_evidence_reference", "error", f"ACH row references unknown evidence {row['evidence_id']}.", where)
            elif cid not in (ws.data["evidence"][row["evidence_id"]].get("claim_ids") or []) and \
                    not any(e.get("evidence_id") == row["evidence_id"] for e in c.get("evidence") or []):
                _add_issue(issues, "evidence_claim_link_mismatch", "warning",
                           "ACH row evidence_id is not linked to its claim evidence entries.", where)
        if row.get("observation_id") and row["observation_id"] not in ws.data.get("observations", {}):
            _add_issue(issues, "missing_observation_reference", "error", f"ACH row references unknown observation {row['observation_id']}.", where)
        pair = (hid, cid)
        if pair in seen_pairs:
            _add_issue(issues, "duplicate_ach_row", "warning", "Duplicate ACH hypothesis/claim row ignored for scoring.", where)
            continue
        seen_pairs.add(pair)
        m = metrics[hid]
        m["rows"] += 1
        stance = row.get("stance")
        diag = _DIAG_WEIGHT.get(row.get("diagnostic_value"), 2)
        rel = _REL_WEIGHT.get(row.get("relevance"), 2)
        weight = diag * rel
        if stance == "supports":
            m["supports"] += 1
            m["support_score"] += weight
            m["supporting_claim_ids"].append(cid)
            total_supporting += 1
        elif stance == "contradicts":
            m["contradicts"] += 1
            m["contradiction_score"] += weight
            m["contradicting_claim_ids"].append(cid)
            if diag >= 2:
                m["diagnostic_contradictions"] += 1
            total_contradicting += 1
        elif stance == "neutral":
            m["neutral"] += 1
        else:
            m["inconclusive"] += 1
        cflags = set(c.get("flags") or [])
        if stance == "supports" and ((c.get("lineage_summary") or {}).get("circular_reporting") or "circular_reporting" in cflags):
            m["circular_support"] = True
            _add_issue(issues, "circular_evidence_in_ach", "warning",
                       "ACH supporting row relies on a claim with circular-reporting lineage.", where)
        if stance == "supports" and ((c.get("lineage_summary") or {}).get("circular_reporting") or "circular_reporting" in cflags):
            warnings_lims["limitations"].append("circular_evidence_in_ach")
        if stance == "supports" and row.get("deception_risk") == "high":
            m["high_deception_support"] = True
            _add_issue(issues, "high_deception_risk_support", "warning",
                       "ACH supporting row has high deception risk; requires corroboration.", where)
    active = [hid for hid, h in hypotheses.items() if h.get("status") == "active"]
    for hid in active:
        if metrics[hid]["rows"] == 0:
            _add_issue(issues, "ach_hypothesis_without_rows", "error",
                       f"Active hypothesis {hid} has no ACH evidence rows.", "ach.matrix")
    if len(rows) and total_contradicting == 0:
        _add_issue(issues, "ach_no_contradictory_evidence", "warning",
                   "ACH matrix has no contradicting evidence; assessment may suffer confirmation bias.", "ach.matrix")
        warnings_lims["limitations"].append("ach_no_contradictory_evidence")
    scoring_active = active or list(metrics.keys())
    if scoring_active:
        min_score = min(metrics[h]["contradiction_score"] for h in scoring_active)
        least_inconsistent = [h for h in scoring_active if metrics[h]["contradiction_score"] == min_score]
        all_contradicted = bool(scoring_active) and all(metrics[h]["contradicts"] > 0 for h in scoring_active)
        no_discrimination = len({metrics[h]["contradiction_score"] for h in scoring_active}) == 1 and len(scoring_active) > 1
    else:
        min_score, least_inconsistent, all_contradicted, no_discrimination = 0, [], False, False
    favored = list(ach.get("favored_hypotheses") or [])
    if not favored:
        favored = list(least_inconsistent)
    for hid in favored:
        if hid not in hypotheses:
            _add_issue(issues, "unknown_hypothesis_reference", "error", f"Favored hypothesis unknown: {hid}", "ach.favored_hypotheses")
            continue
        if hypotheses[hid].get("status") == "rejected":
            _add_issue(issues, "favored_hypothesis_rejected", "error", "Favored hypothesis is marked rejected.", "ach.favored_hypotheses")
        if metrics[hid]["contradiction_score"] > min_score:
            _add_issue(issues, "confirmation_bias_inconsistency", "error",
                       f"Favored hypothesis {hid} has more/higher-weight contradicting evidence ({metrics[hid]['contradiction_score']}) than least-inconsistent hypothesis ({min_score}).",
                       "ach.favored_hypotheses")
        if metrics[hid]["circular_support"]:
            _add_issue(issues, "circular_reasoning_favored", "error",
                       f"Favored hypothesis {hid} relies on circular-reporting evidence as support.", "ach.favored_hypotheses")
        if metrics[hid]["high_deception_support"]:
            warnings_lims["limitations"].append("favored_hypothesis_has_high_deception_risk_support")
    if len(least_inconsistent) > 1 and favored and len(set(favored) & set(least_inconsistent)) == 1 and len(favored) == 1:
        _add_issue(issues, "favored_hypothesis_tie", "warning",
                   "Favored hypothesis is tied on inconsistency score with alternatives; evidence is not diagnostic.", "ach.favored_hypotheses")
        warnings_lims["limitations"].append("favored_hypothesis_tie")
    if all_contradicted:
        _add_issue(issues, "all_hypotheses_contradicted", "warning",
                   "All active hypotheses have contradicting evidence; outcome remains inconclusive/disputed.", "ach.matrix")
        warnings_lims["limitations"].append("all_hypotheses_contradicted")
    unknown_present = any(h.get("hypothesis_type") == "unknown_outcome" for h in hypotheses.values())
    if not unknown_present:
        _add_issue(issues, "no_unknown_outcome_hypothesis", "warning",
                   "No unknown_outcome hypothesis is present; assess residual uncertainty explicitly.", "hypotheses")
        warnings_lims["limitations"].append("no_unknown_outcome_hypothesis")
    return {
        "hypotheses": metrics,
        "matrix_rows": len(rows),
        "supporting_rows": total_supporting, "contradicting_rows": total_contradicting,
        "least_inconsistent_hypotheses": least_inconsistent,
        "favored_hypotheses": favored,
        "min_contradiction_score": min_score,
        "no_discrimination": bool(no_discrimination), "all_hypotheses_contradicted": bool(all_contradicted),
        "unknown_outcome_present": unknown_present,
        "weights": {"diagnostic_high_medium_low": [3, 2, 1], "relevance_high_medium_low": [3, 2, 1],
                    "note": "Ordinal inconsistency weighting for ACH, not a probability."},
    }


def _confidence_cap_errors(errors, warnings_lims, prefix, level, evidence, linked_claims, *, insuff=False,
                          ach_summary=None, bias_checks=None, assumptions=None, circular_cited=False,
                          high_requires_independent=True):
    issues = []
    high_flag = level == "high"
    moderate_flag = level == "moderate"
    valid_ids = evidence.get("valid_claim_ids", [])
    all_ids = evidence.get("linked_claim_ids", [])
    if high_flag or moderate_flag:
        if not valid_ids:
            _add_issue(issues, f"{prefix}_cap_no_evidence", "error",
                       f"{prefix.replace('_', ' ')} {level} requires at least one valid linked claim.", "confidence.level" if prefix == "confidence" else None)
        if insuff:
            _add_issue(issues, f"{prefix}_cap_insufficient_evidence", "error",
                       f"{prefix.replace('_', ' ')} {level} cannot be assigned when evidence is explicitly insufficient.", "confidence.level" if prefix == "confidence" else None)
    if high_flag:
        if valid_ids and len(valid_ids) == len([x for x in all_ids if x in valid_ids]) and \
                evidence.get("actor_claim_ids") and set(evidence["actor_claim_ids"]) >= set(valid_ids):
            _add_issue(issues, f"{prefix}_cap_actor_claim", "error",
                       "Confidence high cannot rest solely on actor-originated claims.", "confidence.level")
        if evidence.get("derived_relationship_claim_ids") and set(evidence["derived_relationship_claim_ids"]) >= set(valid_ids):
            _add_issue(issues, f"{prefix}_cap_derived_only", "error",
                       "Confidence high cannot rest solely on derived relationships.", "confidence.level")
        if evidence.get("contradictory_claim_ids"):
            _add_issue(issues, f"{prefix}_cap_conflict", "error",
                       "Confidence high is not allowed when linked claims are contradictory/conflicting.", "confidence.level")
        if evidence.get("circular_claim_ids") or circular_cited:
            _add_issue(issues, f"{prefix}_cap_circular", "error",
                       "Confidence high cannot rely on circular-reporting evidence.", "confidence.level")
        if evidence.get("deception_flag_claim_ids") and prefix == "confidence":
            _add_issue(issues, f"{prefix}_cap_deception_flags", "error",
                       "Confidence high cannot ignore deception review flags on linked claims.", "confidence.level")
        if high_requires_independent and not evidence.get("has_first_party") and \
                int(evidence.get("independent_primary_count") or 0) < 2:
            _add_issue(issues, f"{prefix}_cap_single_source", "error",
                       "Confidence high requires first-party direct evidence or at least two independent primary sources.", "confidence.level")
        if assumptions:
            for a in assumptions:
                if a.get("impact") == "high" and a.get("status") in ("uncertain", "unassessed"):
                    _add_issue(issues, f"{prefix}_cap_key_assumption_uncertain", "error",
                               f"High confidence rests on high-impact unvalidated assumption {a.get('assumption_id')}.", "assumptions")
                if a.get("status") == "invalidated":
                    _add_issue(issues, f"{prefix}_cap_invalidated_assumption", "error",
                               f"High confidence conflicts with invalidated assumption {a.get('assumption_id')}.", "assumptions")
        if bias_checks:
            for b in bias_checks:
                if b.get("bias") == "confirmation_bias" and b.get("present") in ("yes", "possible"):
                    _add_issue(issues, f"{prefix}_cap_bias", "error",
                               "High confidence is not allowed while confirmation bias is assessed as present/possible.", "bias_checks")
        if ach_summary is not None and ach_summary.get("contradicting_rows", 0) == 0 and ach_summary.get("matrix_rows", 0) > 0:
            _add_issue(issues, f"{prefix}_cap_ach_no_contradictory_evidence", "error",
                       "High confidence with an ACH matrix lacking any contradicting evidence is not accepted.", "ach.matrix")
        if ach_summary is not None and ach_summary.get("all_hypotheses_contradicted"):
            _add_issue(issues, f"{prefix}_cap_all_hypotheses_contradicted", "error",
                       "High confidence is not allowed when all hypotheses remain contradicted.", "ach")
    if moderate_flag and evidence.get("actor_claim_ids") and valid_ids and \
            set(evidence["actor_claim_ids"]) >= set(valid_ids):
        _add_issue(issues, f"{prefix}_cap_actor_claim", "error",
                   "Moderate confidence cannot rest solely on actor-originated claims; confidence capped at low.", "confidence.level")
    if errors is not None:
        errors.extend(issues)
    return issues


def generate_followups(ws, clean, evidence_summary):
    caps = _capabilities()
    recs = []
    context = set(clean.get("threat_context") or [])
    level = clean.get("intelligence_level")
    mapping = [
        ({"ioc"}, ["passive_dns", "infrastructure_search", "whois_domain"]),
        ({"malware"}, ["malware_research", "malware_hash_lookup", "attack_knowledge"]),
        ({"campaign"}, ["campaign_research", "threat_actor_intel", "cti_article_intel"]),
        ({"geographic"}, ["geography_intel", "sector_intel"]),
        ({"sector"}, ["sector_intel", "geography_intel"]),
        ({"vulnerability"}, ["vulnerability_intel", "exploit_intel"]),
        ({"ransomware"}, ["ransomware_tracking", "ransomware_victim_search"]),
        ({"emerging_threat"}, ["emerging_threat_intel", "horizon_scan"]),
    ]
    used = set()
    if clean.get("insufficient_evidence") or not evidence_summary.get("valid_claim_ids"):
        cap = "cti_report_matching" if "cti_report_matching" in caps else None
        if cap:
            recs.append((cap, "Collect validated primary evidence and CTI reports to address insufficient evidence before relying on analytic judgments.", "high", "assessment has insufficient or no valid linked claims"))
            used.add(cap)
    for ctx, cap_list in mapping:
        if ctx & context:
            for cap in cap_list:
                if cap in caps and cap not in used:
                    recs.append((cap, f"Collect/additional evidence using existing '{cap}' capability for the {level}/{ctx} assessment context.", "medium", f"threat_context includes {ctx}"))
                    used.add(cap)
    if evidence_summary.get("circular_claim_ids") or evidence_summary.get("syndicated_claim_ids") or \
            any("shared_upstream" in (c.get("flags") or []) for c in evidence_summary.get("claims") or []):
        for cap in ("cti_report_matching", "research_archive"):
            if cap in caps and cap not in used:
                recs.append((cap, "Seek independent primary-source corroboration to break circular/syndicated reporting.", "high", "linked claims have shared/circular/syndicated lineage"))
                used.add(cap)
    if evidence_summary.get("stale_claim_ids"):
        for cap in ("threat_news", "rss_feed_intel", "cti_article_intel"):
            if cap in caps and cap not in used:
                recs.append((cap, "Refresh stale evidence with current reporting for the assessment timeframe.", "medium", "linked claims include stale evidence"))
                used.add(cap); break
    if level in ("operational", "strategic") or "emerging_threat" in context:
        for cap in ("emerging_threat_intel", "threat_news"):
            if cap in caps and cap not in used:
                recs.append((cap, "Track emerging indicators and weak signals over the horizon-scan timeframe.", "medium", "operational/strategic assessment"))
                used.add(cap)
    if evidence_summary.get("unassessed_source_reliability", 0) or evidence_summary.get("unassessed_information_credibility", 0):
        cap = "cti_report_matching" if "cti_report_matching" in caps else None
        if cap and cap not in used:
            recs.append((cap, "Obtain documented source track-record/primary evidence to resolve unassessed source reliability or credibility.", "medium", "Phase 5A grades remain unassessed"))
            used.add(cap)
    for g in clean.get("gaps") or []:
        txt = (g.get("recommendation") or g.get("description") or "").lower()
        cand = None
        if any(w in txt for w in ("dns", "resolv", "infrastructure", "hosting")):
            cand = "passive_dns"
        elif any(w in txt for w in ("malware", "hash", "sample")):
            cand = "malware_research"
        elif any(w in txt for w in ("ransom", "victim", "leak")):
            cand = "ransomware_tracking"
        elif any(w in txt for w in ("vulnerab", "cve", "exploit")):
            cand = "vulnerability_intel"
        elif any(w in txt for w in ("news", "report", "article", "archive", "rss")):
            cand = "cti_article_intel"
        if cand and cand in caps and cand not in used:
            recs.append((cand, f"Follow up gap {g.get('gap_id')}: {g.get('description')}", g.get("priority") or "medium", "assessment gap"))
            used.add(cand)
    out = []
    for i, (cap, action, prio, rationale) in enumerate(recs[:10], 1):
        out.append({"recommendation_id": f"detrec_{i}_{_hash(cap, 6)}", "action": action, "capability": cap,
                    "priority": prio, "rationale": rationale, "source": "deterministic_followup",
                    "linked_gap_ids": [], "linked_hypothesis_ids": []})
    return out


def _check_claim_refs(ws, ids, where, issues, *, linked_lookup):
    out = {}
    for cid in ids or []:
        c = ws.data.get("claims", {}).get(cid)
        if not c:
            _add_issue(issues, "missing_claim_reference", "error", f"Unknown claim reference {cid} in {where}.", where)
            continue
        if c.get("validation_status") == "invalid":
            _add_issue(issues, "invalid_claim_reference", "error", f"Claim {cid} referenced in {where} is invalid and cannot ground a judgment.", where)
        linked_lookup[cid] = c
        out[cid] = c
    return out


def _check_string_citations(ws, text, where, linked_claims, issues):
    # IDs in text outside known claim_ids must exist; URLs must be grounded in linked claim text.
    known_urls = []
    for c in linked_claims.values():
        known_urls.extend(u.rstrip(".,;)") for u in _URL_RE.findall(_claim_text_for_citations(c)))
    for m in _CITATION_REF_RE.finditer(text or ""):
        prefix, ref = m.group(1), m.group(0)
        pools = {"claim": ws.data.get("claims", {}), "obs": ws.data.get("observations", {}),
                 "ev": ws.data.get("evidence", {}), "wsrel": ws.data.get("relationships", {}),
                 "rel": ws.data.get("relationships", {}), "lin": ws.data.get("lineage", {}),
                 "ras": ws.data.get("assessments", {})}
        if ref not in pools.get(prefix, {}):
            _add_issue(issues, "fabricated_citation", "error", f"Unknown citation identifier {ref} in {where}.", where)
    for url in _URL_RE.findall(text or ""):
        u = url.rstrip(".,;)")
        if not known_urls or not any(u in x or x in u for x in known_urls):
            _add_issue(issues, "citation_url_not_in_evidence", "warning",
                       f"URL cited in {where} is not grounded in linked claim evidence: {u[:160]}", where)


def _qualitative_rationale_check(text, where, issues, limitations, flags):
    if not text:
        return
    if _NUM_PROB_RE.search(text):
        _add_issue(issues, "numeric_probability_not_allowed", "error",
                   "Confidence/likelihood must use explicit qualitative terms/rationale, not arbitrary numeric probabilities.", where)
    if _ADMIRALTY_CONVERSION_RE.search(text):
        _add_issue(issues, "admiralty_grade_conversion", "error",
                   "Do not automatically convert Admiralty grades into confidence/likelihood; confidence is separate.", where)
    if _CAUSAL_RE.search(text) and _attribution_asserted(text):
        flags.append("causal_attribution_language")
        limitations.append("causal_attribution_language_requires_support")


def _negative_inference(text):
    return bool(re.search(r"(?i)\b(?:no|not any|zero|absence of|not found)\b.{0,80}\b(?:evidence|results?|hits?|matches?|findings?|malware|threat)\b", text or "") and
                re.search(r"(?i)\b(?:therefore|thus|hence|proves?|confirms?|shows?|means?)\b.{0,50}\b(?:benign|safe|clean|not malicious|innocent|legitimate|not compromised)\b", text or ""))


def _methodology_validation(clean, issues, limitations, errors, warnings):
    profile = clean["method_profile"]
    methods = set(clean["methodologies_used"])
    level = clean["intelligence_level"]
    context = set(clean["threat_context"])
    hypotheses = clean["hypotheses"]
    assumptions = clean["assumptions"]
    alt = clean["alternative_analysis"]
    bias = clean["bias_checks"]
    gaps = clean["gaps"]
    if profile == "lightweight" and methods & {"ach", "alternative_analysis", "bias_check", "horizon_scan"}:
        _add_issue(issues, "methodology_profile_mismatch", "error",
                   "Lightweight profile is for simple lookups and cannot claim ACH/alternative/bias/horizon analyses; use structured or ach_full.",
                   "method_profile")
    if profile == "ach_full":
        required = {"ach", "key_assumptions", "alternative_analysis", "bias_check", "gap_analysis"}
        missing = sorted(required - methods)
        if missing:
            _add_issue(issues, "method_required_for_full_profile", "error",
                       f"ach_full profile requires methodologies: {','.join(sorted(required))}; missing {','.join(missing)}.",
                       "methodologies_used")
    if (level == "strategic" or context & {"emerging_threat", "geographic", "sector"}) and "horizon_scan" not in methods:
        _add_issue(issues, "horizon_scan_required_for_level", "error",
                   "Strategic/geographic/sector/emerging-threat assessments require horizon_scan methodology.", "methodologies_used")
    if "ach" in methods or profile == "ach_full":
        if len(hypotheses) < 2:
            _add_issue(issues, "competing_hypotheses_required", "error",
                       "ACH requires at least two competing hypotheses (including alternatives/unknown outcome).", "hypotheses")
        if hypotheses and not any(h["hypothesis_type"] in ("alternative", "unknown_outcome") for h in hypotheses):
            _add_issue(issues, "alternative_or_unknown_hypothesis_required", "error",
                       "Competing analysis requires at least one alternative or unknown_outcome hypothesis.", "hypotheses")
        if clean.get("ach") is None:
            _add_issue(issues, "ach_methodology_without_matrix", "error",
                       "ACH methodology requires an ach matrix object.", "ach")
    if "alternative_analysis" in methods and not alt:
        _add_issue(issues, "alternative_analysis_required_for_method", "error",
                   "alternative_analysis methodology requires at least one alternative/devil's advocacy item.", "alternative_analysis")
    if "key_assumptions" in methods and not assumptions:
        _add_issue(issues, "assumptions_required_for_method", "error",
                   "key_assumptions methodology requires at least one assumption check.", "assumptions")
    if "bias_check" in methods and not bias:
        _add_issue(issues, "bias_checks_required_for_method", "error",
                   "bias_check methodology requires at least one bias assessment.", "bias_checks")
    if "gap_analysis" in methods and not gaps:
        if profile in ("structured", "ach_full"):
            _add_issue(issues, "gaps_required_for_method", "error",
                       "gap_analysis methodology requires at least one intelligence gap.", "gaps")
        else:
            _add_issue(issues, "no_intelligence_gaps", "warning",
                       "No intelligence gaps were listed; uncertainty should be explicit.", "gaps")
            limitations.append("no_explicit_intelligence_gaps")
    if "horizon_scan" in methods and not clean.get("horizon_scan"):
        _add_issue(issues, "horizon_scan_required_for_method", "error",
                   "horizon_scan methodology requires a horizon_scan object.", "horizon_scan")
    if clean.get("horizon_scan") and "horizon_scan" not in methods and profile != "lightweight":
        _add_issue(issues, "horizon_scan_method_undeclared", "warning",
                   "horizon_scan data supplied but horizon_scan not listed in methodologies_used.", "methodologies_used")
        limitations.append("horizon_scan_method_undeclared")


def evaluate_reasoning(ws, clean: dict) -> dict:
    """Deterministic validation/evaluation of a normalized reasoning assessment."""
    issues = []
    flags = []
    limitations = list(clean.get("limitations") or [])
    warnings_lims = {"limitations": limitations}
    errors = []
    warnings = []
    linked_lookup = {}
    top_claims = _check_claim_refs(ws, clean.get("claims") or [], "claims", issues, linked_lookup=linked_lookup)
    if not clean.get("claims") and not clean.get("insufficient_evidence"):
        _add_issue(issues, "no_linked_claims", "error",
                   "Assessment must link at least one validated claim or explicitly mark insufficient_evidence.", "claims")
    if clean.get("insufficient_evidence"):
        flags.append("insufficient_evidence")
        limitations.append("insufficient_evidence_declared")
    if not clean.get("claims") and clean.get("insufficient_evidence"):
        flags.append("no_valid_claims")
        limitations.append("no_linked_claims")
    _methodology_validation(clean, issues, limitations, errors, warnings)
    # Claims list / material judgment linkage
    evidence_summary = _evidence_summary(ws, list(clean.get("claims") or []), top_claims)
    if evidence_summary["contradictory_claim_ids"]:
        flags.append("contradictory_evidence")
        limitations.append("contradictory_evidence_preserved")
    if evidence_summary["inconclusive_claim_ids"]:
        limitations.append("inconclusive_evidence_present")
    if evidence_summary["actor_claim_ids"]:
        flags.append("actor_claim_linked")
    if evidence_summary["circular_claim_ids"]:
        flags.append("circular_reporting_evidence")
    if evidence_summary["unassessed_source_reliability"] or evidence_summary["unassessed_information_credibility"]:
        limitations.append("unassessed_claim_grades_present")
    if evidence_summary["stale_claim_ids"]:
        flags.append("stale_evidence")
        limitations.append("stale_evidence_present")
    if evidence_summary["invalid_claim_ids"]:
        flags.append("invalid_claims_linked")
    _check_citations(ws, clean, top_claims, issues)
    # Hypotheses
    hyp_by_id = {}
    for i, h in enumerate(clean.get("hypotheses") or []):
        hid = h["hypothesis_id"]
        if hid in hyp_by_id:
            _add_issue(issues, "duplicate_hypothesis_id", "error", f"Duplicate hypothesis id {hid}.", f"hypotheses[{i}]")
        hyp_by_id[hid] = h
        hcl = _check_claim_refs(ws, h.get("claim_ids") or [], f"hypotheses[{i}].claim_ids", issues, linked_lookup=linked_lookup)
        _check_string_citations(ws, h["statement"], f"hypotheses[{i}].statement", hcl, issues)
        if _ATTRIBUTION_RE.search(h["statement"]) and h.get("hypothesis_type") == "primary" and not _HEDGE_RE.search(h["statement"]):
            limitations.append("primary_hypothesis_attribution_assertion_check")
    # Assumptions
    assump_by_id = {}
    for i, a in enumerate(clean.get("assumptions") or []):
        aid = a["assumption_id"]
        if aid in assump_by_id:
            _add_issue(issues, "duplicate_assumption_id", "error", f"Duplicate assumption id {aid}.", f"assumptions[{i}]")
        assump_by_id[aid] = a
        acl = _check_claim_refs(ws, a.get("claim_ids") or [], f"assumptions[{i}].claim_ids", issues, linked_lookup=linked_lookup)
        _check_string_citations(ws, a["statement"], f"assumptions[{i}].statement", acl, issues)
        if a["status"] == "validated":
            valid_acl = [c for c in acl.values() if c.get("validation_status") != "invalid"]
            if not valid_acl:
                _add_issue(issues, "assumption_validation_without_claim", "error",
                           f"Assumption {aid} is marked validated without a valid linked claim.", f"assumptions[{i}].status")
        if a["status"] == "invalidated":
            flags.append("invalidated_assumption")
            limitations.append(f"invalidated_assumption:{aid}")
        if a["status"] in ("uncertain", "unassessed") and a.get("impact") == "high":
            flags.append("high_impact_uncertain_assumption")
            limitations.append(f"high_impact_assumption_{a['status']}:{aid}")
    # Alternative analysis
    alt_by_id = {}
    for i, alt in enumerate(clean.get("alternative_analysis") or []):
        altid = alt["analysis_id"]
        if altid in alt_by_id:
            _add_issue(issues, "duplicate_alternative_id", "error", f"Duplicate alternative analysis id {altid}.", f"alternative_analysis[{i}]")
        alt_by_id[altid] = alt
        ahid = alt.get("alternative_hypothesis_id")
        if ahid:
            if ahid not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Alternative analysis references unknown hypothesis {ahid}.", f"alternative_analysis[{i}]")
            elif hyp_by_id[ahid].get("hypothesis_type") == "primary":
                _add_issue(issues, "alternative_analysis_must_reference_alternative", "error",
                           "alternative_hypothesis_id must reference an alternative/unknown_outcome hypothesis, not the primary.", f"alternative_analysis[{i}]")
        sup = _check_claim_refs(ws, alt.get("supporting_claim_ids") or [], f"alternative_analysis[{i}].supporting_claim_ids", issues, linked_lookup=linked_lookup)
        de = _check_claim_refs(ws, alt.get("defeating_claim_ids") or [], f"alternative_analysis[{i}].defeating_claim_ids", issues, linked_lookup=linked_lookup)
        if not alt.get("argument") and not sup and not de:
            _add_issue(issues, "alternative_analysis_without_argument", "warning",
                       "Alternative analysis has no argument or evidence; weakness of alternative should be explicit.", f"alternative_analysis[{i}]")
            limitations.append("alternative_analysis_thin")
        _check_string_citations(ws, alt["alternative_explanation"] + " " + alt.get("argument", ""), f"alternative_analysis[{i}]", {**sup, **de}, issues)
    # Bias checks
    seen_bias = set()
    for i, b in enumerate(clean.get("bias_checks") or []):
        bias = b["bias"]
        if bias in seen_bias:
            _add_issue(issues, "duplicate_bias_check", "warning", f"Duplicate bias check for {bias}.", f"bias_checks[{i}]")
        seen_bias.add(bias)
        if b["present"] in ("yes", "possible") and not b.get("mitigation"):
            _add_issue(issues, "bias_unmitigated", "error",
                       f"Bias {bias} assessed as {b['present']} without mitigation.", f"bias_checks[{i}].mitigation")
        if b["present"] in ("yes", "possible"):
            flags.append("bias_flagged")
            limitations.append(f"bias_{bias}_{b['present']}")
        if bias == "confirmation_bias" and b["present"] in ("yes", "possible"):
            flags.append("confirmation_bias_flagged")
            limitations.append("confirmation_bias_confirmation_check")
        if b["present"] == "unassessed":
            limitations.append(f"bias_unassessed:{bias}")
        _check_string_citations(ws, b["rationale"] + " " + b.get("mitigation", ""), f"bias_checks[{i}]", linked_lookup, issues)
    # ACH
    ach_summary = _evaluate_ach(ws, clean, {**top_claims, **linked_lookup}, issues, warnings_lims)
    if ach_summary is not None:
        if ach_summary.get("favored_hypotheses"):
            flags.append("ach_favored_hypothesis_selected")
        if ach_summary.get("all_hypotheses_contradicted"):
            flags.append("all_hypotheses_contradicted")
        if ach_summary.get("no_discrimination"):
            flags.append("poorly_diagnostic_evidence")
            limitations.append("ach_hypotheses_tied")
        # Provide auto favored in record for transparency
    # Statements
    stmt_by_id = {}
    for i, s in enumerate(clean.get("statements") or []):
        sid = s["statement_id"]
        where = f"statements[{i}]"
        if sid in stmt_by_id:
            _add_issue(issues, "duplicate_statement_id", "error", f"Duplicate statement id {sid}.", where)
        stmt_by_id[sid] = s
        scl = _check_claim_refs(ws, s.get("claim_ids") or [], f"{where}.claim_ids", issues, linked_lookup=linked_lookup)
        s_ass = s.get("assumption_ids") or []
        for aid in s_ass:
            if aid not in assump_by_id:
                _add_issue(issues, "unknown_assumption_reference", "error", f"Unknown assumption {aid}.", f"{where}.assumption_ids")
        if s.get("hypothesis_id"):
            if s["hypothesis_id"] not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Unknown hypothesis {s['hypothesis_id']}.", where)
        _check_string_citations(ws, s["text"] + " " + s.get("rationale", ""), where, scl, issues)
        stype = s["statement_type"]
        valid_scl = [c for c in scl.values() if c.get("validation_status") != "invalid"]
        if _negative_inference(s["text"]):
            _add_issue(issues, "negative_evidence_inference", "error",
                       "Missing/negative evidence cannot be used as proof of benign/safe activity.", where)
        if stype == "observed":
            if not any(c.get("claim_type") == "observation" and c.get("evidence_basis") == "direct_observation" for c in valid_scl):
                _add_issue(issues, "observed_statement_requires_direct_observation", "error",
                           "Observed statement requires a valid direct-observation claim.", where)
        elif stype == "derived":
            if not valid_scl:
                _add_issue(issues, "derived_statement_without_claims", "error",
                           "Derived statement requires at least one valid linked claim.", where)
        elif stype == "inferred":
            if not valid_scl and not s_ass:
                _add_issue(issues, "inferred_statement_without_basis", "error",
                           "Inferred statement requires linked claims or explicit assumptions.", where)
            if not s.get("rationale"):
                _add_issue(issues, "inferred_statement_rationale_required", "error",
                           "Inferred statement requires rationale separating inference from observation.", where)
        elif stype == "hypothetical":
            # hypothetical allowed without claims; must remain explicitly hypothetical; confidence handled at judgment level
            limitations.append("hypothetical_statement_present")
        _causal_attribution_checks(s["text"], stype, valid_scl, issues, limitations, flags, where)
    # Key judgments
    kj_by_id = {}
    all_kj_insuff = False
    for i, j in enumerate(clean.get("key_judgments") or []):
        jid = j["judgment_id"]
        where = f"key_judgments[{i}]"
        if jid in kj_by_id:
            _add_issue(issues, "duplicate_judgment_id", "error", f"Duplicate key judgment id {jid}.", where)
        kj_by_id[jid] = j
        jcl = _check_claim_refs(ws, j.get("claim_ids") or [], f"{where}.claim_ids", issues, linked_lookup=linked_lookup)
        valid_jcl = [c for c in jcl.values() if c.get("validation_status") != "invalid"]
        jsub = _evidence_summary(ws, list(j.get("claim_ids") or []), jcl)
        j_insuff = bool(j.get("insufficient_evidence") or clean.get("insufficient_evidence"))
        if j_insuff:
            all_kj_insuff = True
            limitations.append(f"insufficient_evidence_judgment:{jid}")
        j_ass = j.get("assumption_ids") or []
        for aid in j_ass:
            if aid not in assump_by_id:
                _add_issue(issues, "unknown_assumption_reference", "error", f"Unknown assumption {aid}.", f"{where}.assumption_ids")
            elif assump_by_id[aid]["status"] == "invalidated":
                _add_issue(issues, "judgment_relies_on_invalidated_assumption", "error",
                           f"Key judgment {jid} relies on invalidated assumption {aid}.", where)
        if j.get("confidence_level") == "high":
            for aid in j_ass:
                if aid in assump_by_id and assump_by_id[aid].get("impact") == "high" and assump_by_id[aid]["status"] in ("uncertain", "unassessed"):
                    _add_issue(issues, "confidence_cap_key_assumption", "error",
                               f"Key judgment {jid} high confidence relies on unvalidated high-impact assumption {aid}.", where)
        for hid in j.get("hypothesis_ids") or []:
            if hid not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Unknown hypothesis {hid}.", f"{where}.hypothesis_ids")
        _check_string_citations(ws, j["statement"] + " " + j.get("rationale", ""), where, jcl, issues)
        stype = j["statement_type"]
        if _negative_inference(j["statement"]) or _negative_inference(j.get("rationale", "")):
            _add_issue(issues, "negative_evidence_inference", "error",
                       "Missing/negative evidence cannot be used as proof of benign/safe activity.", where)
        if not j.get("claim_ids"):
            if not j_insuff:
                _add_issue(issues, "unsupported_judgment", "error",
                           f"Key judgment {jid} has no validated claim/evidence link.", where)
            else:
                if j["confidence_level"] not in ("low", "unassessed"):
                    _add_issue(issues, "insufficient_evidence_confidence_cap", "error",
                               "Insufficient-evidence judgment cannot carry moderate/high confidence.", where)
                _add_issue(issues, "insufficient_evidence_judgment", "warning",
                           "Key judgment explicitly notes insufficient evidence; no factual confirmation.", where)
        elif not valid_jcl:
            _add_issue(issues, "unsupported_judgment", "error",
                       f"Key judgment {jid} links no valid claims.", where)
        if stype == "observed":
            if not any(c.get("claim_type") == "observation" and c.get("evidence_basis") == "direct_observation" for c in valid_jcl):
                _add_issue(issues, "observed_statement_requires_direct_observation", "error",
                           "Observed key judgment requires a valid direct-observation claim.", where)
        elif stype == "derived":
            if not valid_jcl:
                _add_issue(issues, "derived_statement_without_claims", "error", "Derived key judgment requires valid linked claims.", where)
        elif stype == "inferred":
            if not valid_jcl and not j_ass:
                _add_issue(issues, "inferred_statement_without_basis", "error", "Inferred key judgment requires claims or explicit assumptions.", where)
            if not j.get("rationale"):
                _add_issue(issues, "inferred_statement_rationale_required", "error", "Inferred key judgment requires rationale.", where)
        elif stype == "hypothetical":
            limitations.append(f"hypothetical_judgment_present:{jid}")
            if j["confidence_level"] == "high":
                _add_issue(issues, "hypothetical_confidence_high", "error", "Hypothetical key judgment cannot carry high confidence.", where)
        _causal_attribution_checks(j["statement"] + " " + j.get("rationale", ""), stype, valid_jcl,
                                   issues, limitations, flags, where, confidence=j.get("confidence_level"))
        kj_issues = []
        _confidence_cap_errors(kj_issues, warnings_lims, "judgment_confidence", j["confidence_level"], jsub,
                               valid_jcl, insuff=j_insuff, ach_summary=ach_summary if len(jcl) == len(top_claims) else None,
                               bias_checks=clean.get("bias_checks"), assumptions=clean.get("assumptions"),
                               circular_cited=bool(jsub.get("circular_claim_ids")))
        for e in kj_issues:
            e["field"] = where
            issues.append(e)
        if j.get("likelihood_level") and (j_insuff or not valid_jcl):
            if j["likelihood_level"] not in ("insufficient_evidence", "unknown", "unassessed"):
                _add_issue(issues, "likelihood_cap_insufficient_evidence", "error",
                           "Insufficient-evidence key judgment likelihood must be insufficient_evidence/unknown/unassessed.", where)
        if j.get("likelihood_level"):
            _qualitative_rationale_check(j.get("rationale", ""), f"{where}.likelihood", issues, limitations, flags)
            if j["likelihood_level"] in ("almost certain", "very likely") and jsub.get("contradictory_claim_ids"):
                _add_issue(issues, "likelihood_cap_conflict", "error",
                           "Very likely/almost certain likelihood is not supported while key evidence is contradictory.", where)
    # Confidence & likelihood overall
    insuff = bool(clean.get("insufficient_evidence"))
    conf = clean["confidence"]
    like = clean["likelihood"]
    _qualitative_rationale_check(conf["rationale"] + " " + conf.get("basis", "") + " " + like["rationale"] + " " + like.get("timeframe", ""),
                                 "confidence/likelihood", issues, limitations, flags)
    overall_cap_errors = []
    _confidence_cap_errors(overall_cap_errors, warnings_lims, "confidence", conf["level"], evidence_summary, top_claims,
                           insuff=insuff, ach_summary=ach_summary, bias_checks=clean.get("bias_checks"),
                           assumptions=clean.get("assumptions"),
                           circular_cited=bool(evidence_summary.get("circular_claim_ids")))
    issues.extend(overall_cap_errors)
    if not evidence_summary["valid_claim_ids"]:
        if insuff and conf["level"] not in ("low", "unassessed"):
            _add_issue(issues, "confidence_cap_insufficient_evidence", "error",
                       "Confidence must be low/unassessed when evidence is insufficient.", "confidence.level")
        if not insuff and conf["level"] in ("moderate", "high"):
            _add_issue(issues, "confidence_cap_no_evidence", "error",
                       "Moderate/high confidence requires valid linked claims.", "confidence.level")
        if not insuff and not clean.get("claims"):
            _add_issue(issues, "no_linked_claims", "error", "Assessment must link claims or declare insufficient evidence.", "claims")
    if insuff and like["level"] not in ("insufficient_evidence", "unknown", "unassessed"):
        _add_issue(issues, "likelihood_cap_insufficient_evidence", "error",
                   "Likelihood must be insufficient_evidence/unknown/unassessed when evidence is insufficient.", "likelihood.level")
    if not evidence_summary["valid_claim_ids"] and not insuff and like["level"] in ("almost no chance", "very unlikely", "unlikely", "roughly even", "likely", "very likely", "almost certain"):
        _add_issue(issues, "likelihood_cap_no_evidence", "error",
                   "Likelihood requires valid evidence; use unknown/insufficient_evidence/unassessed.", "likelihood.level")
    if evidence_summary["contradictory_claim_ids"] and like["level"] in ("very likely", "almost certain"):
        _add_issue(issues, "likelihood_cap_conflict", "error",
                   "Very likely/almost certain likelihood conflicts with contradictory linked evidence.", "likelihood.level")
    # Confidence/likelihood consistency and unassessed overall
    if conf["level"] == "unassessed" and any(j.get("confidence_level") not in ("unassessed", None) for j in clean.get("key_judgments") or []):
        _add_issue(issues, "overall_confidence_unassessed", "error",
                   "Overall confidence is unassessed while key judgments carry assessed confidence.", "confidence.level")
    _RANK = {"unassessed": -1, "low": 0, "moderate": 1, "high": 2}
    for j in clean.get("key_judgments") or []:
        if _RANK.get(j.get("confidence_level"), -1) > _RANK.get(conf["level"], -1):
            _add_issue(issues, "judgment_confidence_exceeds_assessment", "error",
                       f"Key judgment {j.get('judgment_id')} confidence {j.get('confidence_level')} exceeds overall confidence {conf['level']}.",
                       f"key_judgments")
    if conf["level"] == "low" and like["level"] in ("almost certain",):
        limitations.append("low_confidence_high_likelihood_separation_preserved")
    # Threat assessment
    threat = clean.get("threat_assessment")
    if threat:
        tcl = _check_claim_refs(ws, threat.get("claim_ids") or [], "threat_assessment.claim_ids", issues, linked_lookup=linked_lookup)
        tsub = _evidence_summary(ws, list(threat.get("claim_ids") or []), tcl)
        _qualitative_rationale_check(threat["rationale"], "threat_assessment.rationale", issues, limitations, flags)
        if threat["level"] in ("high", "severe"):
            terr = []
            _confidence_cap_errors(terr, warnings_lims, "threat_level", "high", tsub, tcl, insuff=insuff,
                                   ach_summary=ach_summary, bias_checks=clean.get("bias_checks"),
                                   assumptions=clean.get("assumptions"),
                                   circular_cited=bool(tsub.get("circular_claim_ids")))
            for e in terr:
                e["field"] = "threat_assessment.level"
                issues.append(e)
        elif threat["level"] == "moderate" and not tsub["valid_claim_ids"]:
            _add_issue(issues, "threat_level_no_evidence", "error", "Moderate threat assessment requires valid linked claims.", "threat_assessment")
    # Indicators
    ind_ids = set()
    for i, ind in enumerate(clean.get("indicators") or []):
        iid = ind["indicator_id"]
        where = f"indicators[{i}]"
        if iid in ind_ids:
            _add_issue(issues, "duplicate_indicator_id", "error", f"Duplicate indicator id {iid}.", where)
        ind_ids.add(iid)
        target = False
        if ind.get("target_hypothesis_id"):
            target = True
            if ind["target_hypothesis_id"] not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Indicator target hypothesis unknown: {ind['target_hypothesis_id']}.", where)
        if ind.get("target_judgment_id"):
            target = True
            if ind["target_judgment_id"] not in kj_by_id:
                _add_issue(issues, "unknown_judgment_reference", "error", f"Indicator target judgment unknown: {ind['target_judgment_id']}.", where)
        if not target:
            _add_issue(issues, "indicator_without_target", "warning", "Indicator has no target hypothesis or key judgment.", where)
            limitations.append(f"indicator_without_target:{iid}")
        if ind.get("collection_capability"):
            if ind["collection_capability"] not in _capabilities():
                _add_issue(issues, "unknown_capability", "error",
                           f"Unknown existing investigation capability {ind['collection_capability']}.", f"{where}.collection_capability")
        _check_string_citations(ws, ind["statement"] + " " + ind.get("rationale", ""), where, linked_lookup, issues)
    if not clean.get("indicators"):
        if clean["intelligence_level"] in ("operational", "strategic") or clean["method_profile"] == "ach_full":
            _add_issue(issues, "indicators_required", "error",
                       "Operational/strategic or full-ACH assessments must identify indicators that could strengthen/weaken/change the assessment.", "indicators")
        else:
            _add_issue(issues, "no_indicators", "warning",
                       "No change/strengthen/weaken indicators were supplied; assessment may be less actionable.", "indicators")
            limitations.append("no_change_indicators")
    # Gaps
    gap_by_id = {}
    for i, g in enumerate(clean.get("gaps") or []):
        gid = g["gap_id"]
        where = f"gaps[{i}]"
        if gid in gap_by_id:
            _add_issue(issues, "duplicate_gap_id", "error", f"Duplicate intelligence gap id {gid}.", where)
        gap_by_id[gid] = g
        for hid in g.get("related_hypothesis_ids") or []:
            if hid not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Gap references unknown hypothesis {hid}.", where)
        _check_claim_refs(ws, g.get("related_claim_ids") or [], f"{where}.related_claim_ids", issues, linked_lookup=linked_lookup)
        _check_string_citations(ws, g["description"] + " " + g.get("recommendation", ""), where, linked_lookup, issues)
    if not clean.get("gaps") and clean["intelligence_level"] == "strategic" and "gap_analysis" in clean["methodologies_used"]:
        _add_issue(issues, "intelligence_gaps_required", "error",
                   "Strategic assessment requires explicit intelligence gaps.", "gaps")
    # Recommendations / capability validation
    rec_ids = set()
    for i, r in enumerate(clean.get("recommendations") or []):
        rid = r["recommendation_id"]
        where = f"recommendations[{i}]"
        if rid in rec_ids:
            _add_issue(issues, "duplicate_recommendation_id", "error", f"Duplicate recommendation id {rid}.", where)
        rec_ids.add(rid)
        if r.get("capability") and r["capability"] not in _capabilities():
            _add_issue(issues, "unknown_capability", "error",
                       f"Recommendation references unknown/non-existent investigation capability {r['capability']}.", f"{where}.capability")
        for gid in r.get("linked_gap_ids") or []:
            if gid not in gap_by_id:
                _add_issue(issues, "unknown_gap_reference", "error", f"Recommendation references unknown gap {gid}.", where)
        for hid in r.get("linked_hypothesis_ids") or []:
            if hid not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Recommendation references unknown hypothesis {hid}.", where)
    # Horizon scan
    horizon = clean.get("horizon_scan")
    if horizon:
        for i, t in enumerate(horizon.get("trends") or []):
            where = f"horizon_scan.trends[{i}]"
            tcl = _check_claim_refs(ws, t.get("claim_ids") or [], f"{where}.claim_ids", issues, linked_lookup=linked_lookup)
            tsub = _evidence_summary(ws, list(t.get("claim_ids") or []), tcl)
            if not t.get("claim_ids") and not t.get("assumption_ids"):
                _add_issue(issues, "horizon_item_without_basis", "error", "Trend must link claims or explicit assumptions.", where)
            for aid in t.get("assumption_ids") or []:
                if aid not in assump_by_id:
                    _add_issue(issues, "unknown_assumption_reference", "error", f"Unknown assumption {aid}.", where)
            _check_string_citations(ws, t["statement"] + " " + t.get("rationale", ""), where, tcl, issues)
            _qualitative_rationale_check(t.get("rationale", "") + " " + t.get("timeframe", ""), f"{where}.rationale", issues, limitations, flags)
            if t.get("confidence") == "high":
                terrs = []
                _confidence_cap_errors(terrs, warnings_lims, "horizon_confidence", "high", tsub, tcl,
                                       insuff=clean.get("insufficient_evidence"),
                                       ach_summary=ach_summary, bias_checks=clean.get("bias_checks"),
                                       assumptions=clean.get("assumptions"))
                for e in terrs:
                    e["field"] = where
                    issues.append(e)
            if t.get("likelihood") in ("very likely", "almost certain") and tsub.get("contradictory_claim_ids"):
                _add_issue(issues, "likelihood_cap_conflict", "error", "Trend likelihood conflicts with contradictory evidence.", where)
            if t.get("likelihood") in ("very likely", "almost certain") and not tsub["valid_claim_ids"] and not t.get("assumption_ids"):
                _add_issue(issues, "horizon_likelihood_without_basis", "error", "High-likelihood trend requires evidence or assumptions.", where)
        for i, r in enumerate(horizon.get("emerging_risks") or []):
            where = f"horizon_scan.emerging_risks[{i}]"
            rcl = _check_claim_refs(ws, r.get("claim_ids") or [], f"{where}.claim_ids", issues, linked_lookup=linked_lookup)
            rsub = _evidence_summary(ws, list(r.get("claim_ids") or []), rcl)
            if not r.get("claim_ids") and not r.get("assumption_ids"):
                _add_issue(issues, "horizon_item_without_basis", "error", "Emerging risk must link claims or explicit assumptions.", where)
            for aid in r.get("assumption_ids") or []:
                if aid not in assump_by_id:
                    _add_issue(issues, "unknown_assumption_reference", "error", f"Unknown assumption {aid}.", where)
            _check_string_citations(ws, r["statement"] + " " + r.get("rationale", ""), where, rcl, issues)
            _qualitative_rationale_check(r.get("rationale", "") + " " + r.get("timeframe", ""), f"{where}.rationale", issues, limitations, flags)
            if r.get("confidence") == "high":
                rerrs = []
                _confidence_cap_errors(rerrs, warnings_lims, "horizon_confidence", "high", rsub, rcl,
                                       insuff=clean.get("insufficient_evidence"),
                                       ach_summary=ach_summary, bias_checks=clean.get("bias_checks"),
                                       assumptions=clean.get("assumptions"))
                for e in rerrs:
                    e["field"] = where
                    issues.append(e)
            if r.get("likelihood") in ("very likely", "almost certain") and rsub.get("contradictory_claim_ids"):
                _add_issue(issues, "likelihood_cap_conflict", "error", "Emerging risk likelihood conflicts with contradictory evidence.", where)
        for i, s in enumerate(horizon.get("weak_signals") or []):
            where = f"horizon_scan.weak_signals[{i}]"
            scl = _check_claim_refs(ws, s.get("claim_ids") or [], f"{where}.claim_ids", issues, linked_lookup=linked_lookup)
            if not s.get("claim_ids") and not s.get("assumption_ids") and not s.get("rationale"):
                _add_issue(issues, "horizon_item_without_basis", "error", "Weak signal requires rationale/assumptions (hypothetical).", where)
            for aid in s.get("assumption_ids") or []:
                if aid not in assump_by_id:
                    _add_issue(issues, "unknown_assumption_reference", "error", f"Unknown assumption {aid}.", where)
            if s.get("hypothesis_id") and s["hypothesis_id"] not in hyp_by_id:
                _add_issue(issues, "unknown_hypothesis_reference", "error", f"Unknown hypothesis {s['hypothesis_id']}.", where)
            if s.get("confidence") == "high":
                _add_issue(issues, "weak_signal_confidence_cap", "error", "Weak signals are hypothetical and cannot carry high confidence.", where)
            limitations.append(f"weak_signal_hypothetical:{s.get('signal_id')}")
            flags.append("weak_signal_hypothetical")
            _check_string_citations(ws, s["statement"] + " " + s.get("rationale", ""), where, scl, issues)
        horizon_ids_seen = set()
        for key, letter in (("trends", "t"), ("emerging_risks", "r"), ("weak_signals", "s")):
            for item in horizon.get(key) or []:
                iid = item.get(f"{'trend' if letter == 't' else 'risk' if letter == 'r' else 'signal'}_id")
                if iid in horizon_ids_seen:
                    _add_issue(issues, "duplicate_horizon_id", "error", f"Duplicate horizon id {iid}.", f"horizon_scan.{key}")
                horizon_ids_seen.add(iid)
    # Warning-derived limitations and flags from evidence
    for cid in evidence_summary.get("circular_claim_ids") or []:
        limitations.append(f"circular_claim_used:{cid}")
    for cid in evidence_summary.get("deception_flag_claim_ids") or []:
        limitations.append(f"deception_flag_claim_used:{cid}")
    # followups
    followups = generate_followups(ws, clean, evidence_summary)
    for err in issues:
        if err.get("severity") == "error":
            errors.append(err)
        elif err.get("severity") == "warning":
            warnings.append(err)
    for w in warnings:
        limitations.append(f"warning:{w['code']}")
    # dedupe issues? preserve in order; remove exact duplicate messages/codes/fields
    seen = set()
    dedup = []
    for i in issues:
        key = (i.get("code"), i.get("severity"), i.get("field"), i.get("message"))
        if key not in seen:
            seen.add(key)
            dedup.append(i)
    issues = dedup
    errors = [i for i in issues if i.get("severity") == "error"]
    warnings = [i for i in issues if i.get("severity") == "warning"]
    flags = sorted(set(flags))
    limitations = sorted(set(x for x in limitations if x))
    validation_status = "invalid" if errors else ("valid_with_warnings" if warnings else "valid")
    record = copy.deepcopy(clean)
    record.update({
        "schema_version": REASONING_SCHEMA,
        "methodology_selection": clean["methodology_selection"],
        "evidence_summary": evidence_summary,
        "ach_summary": ach_summary,
        "follow_up_recommendations": followups,
        "validation_status": validation_status,
        "validation_issues": issues,
        "validation_errors": errors,
        "validation_warnings": warnings,
        "flags": flags,
        "limitations": limitations,
        "evidence_digest": _hash({
            "claims": sorted((cid, linked_lookup[cid].get("evidence_digest") if cid in linked_lookup else None)
                             for cid in (clean.get("claims") or [])),
        }, 24),
    })
    return {
        "accepted": not errors, "assessment_id": clean["assessment_id"], "assessment": record,
        "errors": errors, "warnings": warnings, "issues": issues,
        "ach_summary": ach_summary, "evidence_summary": evidence_summary,
        "follow_up_recommendations": followups,
    }


def _rebuild_reasoning_gaps(ws, assessment):
    ws.data["gaps"] = [g for g in ws.data.get("gaps", [])
                       if not (isinstance(g, dict) and g.get("source") == "phase5b_reasoning" and
                               g.get("type") == "reasoning_gap")]
    for g in assessment.get("gaps") or []:
        ws.add_gap({
            "type": "reasoning_gap", "reason_category": "intelligence_gap",
            "assessment_id": assessment.get("assessment_id"), "gap_id": g.get("gap_id"),
            "gap_type": g.get("gap_type"), "impact": g.get("impact"), "priority": g.get("priority"),
            "priority_hint": g.get("priority"),
            "provider": None, "reason": f"{assessment['assessment_id']}: {g.get('gap_id')} — {g.get('description')}",
            "impact_text": g.get("impact"), "recommendation": g.get("recommendation") or "",
        }, source="phase5b_reasoning")


def apply_reasoning(ws, raw: dict, *, as_of: str | None = None) -> dict:
    """Parse/validate/apply one structured reasoning assessment; preserve accepted & rejected versions."""
    _ensure_containers(ws)
    clean = normalize_reasoning_input(raw)
    result = evaluate_reasoning(ws, clean)
    aid = clean["assessment_id"]
    hist = ws.data["reasoning_history"].setdefault(aid, [])
    prev = ws.data["assessments"].get(aid)
    # preserve previous accepted versions
    prev_version = 0
    if prev:
        prev_version = int(prev.get("version") or 0)
    for h in hist:
        if h.get("status") in ("accepted", "superseded"):
            prev_version = max(prev_version, int(h.get("version") or 0))
    now = utc_now()
    run = {
        "schema_version": REASONING_RUN_SCHEMA, "assessment_id": aid, "run_at": now,
        "question": clean["analytical_question"], "method_profile": clean["method_profile"],
        "validation_status": result["assessment"]["validation_status"],
        "errors": len(result["errors"]), "warnings": len(result["warnings"]),
        "issue_codes": [i.get("code") for i in result["issues"]],
        "accepted": result["accepted"],
    }
    runs = ws.data.setdefault("reasoning_runs", [])
    runs.append(run)
    ws.data["reasoning_runs"] = runs[-20:]
    if not result["accepted"]:
        rejection = {
            "status": "rejected", "assessment_id": aid, "version": int(prev_version) + 1,
            "recorded_at": now, "proposal": copy.deepcopy(raw),
            "validation_status": "invalid",
            "errors": result["errors"], "warnings": result["warnings"],
            "validation_issues": result["issues"],
            "errors_codes": [e.get("code") for e in result["errors"]],
            "question": clean["analytical_question"],
        }
        hist.append(rejection)
        ws.data["reasoning_rejections"].append({
            "assessment_id": aid, "recorded_at": now, "question": clean["analytical_question"],
            "errors_codes": rejection["errors_codes"],
            "reason": "Structured reasoning assessment rejected by deterministic validation/caps; previous accepted assessment preserved.",
        })
        ws.data["reasoning_rejections"] = ws.data["reasoning_rejections"][-200:]
        for err in result["errors"]:
            ws.add_gap({
                "type": "reasoning_assessment_rejected", "reason_category": "reasoning_validation",
                "assessment_id": aid, "code": err.get("code"), "severity": "error", "provider": None,
                "reason": f"{aid}: {err.get('code')} — {err.get('message')}",
                "impact": "proposed reasoning assessment rejected; prior/baseline state preserved, rejected proposal recorded",
            }, source="phase5b_reasoning")
        ws.data.setdefault("stats", {})["reasoning_rejections"] = len(ws.data["reasoning_rejections"])
        ws.rebuild_indexes()
        return {**result, "accepted": False, "rejection": rejection}

    version = prev_version + 1
    record = copy.deepcopy(result["assessment"])
    record.update({
        "status": "accepted", "version": version, "previous_version": prev_version if prev else None,
        "created_at": (prev or {}).get("created_at") or now, "updated_at": now,
        "recorded_at": now, "assessment_id": aid,
        "accepted_at": now,
    })
    if prev:
        prev_copy = copy.deepcopy(prev)
        prev_copy["status"] = "superseded"
        prev_copy["superseded_at"] = now
        prev_copy["superseded_by_version"] = version
        hist.append(prev_copy)
    ws.data["assessments"][aid] = record
    _rebuild_reasoning_gaps(ws, record)
    # Add explicit unassessed/limitation gap for evidence insuff if declared
    if record.get("insufficient_evidence"):
        ws.add_gap({
            "type": "insufficient_evidence", "reason_category": "intelligence_gap",
            "assessment_id": aid, "provider": None,
            "reason": f"{aid}: assessment explicitly declares insufficient evidence; no factual confirmation.",
            "impact": "confidence/likelihood limited to low/unassessed/insufficient_evidence",
        }, source="phase5b_reasoning")
    ws.data.setdefault("stats", {})["assessments_total"] = len(ws.data["assessments"])
    ws.data["stats"]["reasoning_runs"] = len(ws.data.get("reasoning_runs") or [])
    ws.rebuild_indexes()
    return {**result, "accepted": True, "assessment": record, "version": version, "run": run}


def assessment_bundle(ws, assessment_id: str) -> dict:
    _ensure_containers(ws)
    if assessment_id not in ws.data.get("assessments", {}):
        raise KeyError(f"unknown assessment_id: {assessment_id}")
    a = ws.data["assessments"][assessment_id]
    linked = []
    for cid in a.get("claims") or []:
        c = ws.data.get("claims", {}).get(cid)
        if not c:
            continue
        linked.append({
            "claim_id": cid, "claim_text": c.get("claim_text"), "claim_type": c.get("claim_type"),
            "evidence_basis": c.get("evidence_basis"), "status": c.get("status"),
            "validation_status": c.get("validation_status"), "confirmation_status": c.get("confirmation_status"),
            "admiralty": c.get("admiralty"), "quality": c.get("quality"),
            "corroboration": c.get("corroboration"), "lineage_ids": c.get("lineage_ids"),
            "flags": c.get("flags"), "limitations": c.get("limitations"), "tlp": c.get("tlp"),
            "evidence": [{"evidence_link_id": e.get("evidence_link_id"), "stance": e.get("stance"),
                          "observation_id": e.get("observation_id"), "evidence_id": e.get("evidence_id"),
                          "relationship_id": e.get("relationship_id"), "excerpt": e.get("excerpt"),
                          "validation_status": e.get("validation_status"),
                          "excerpt_verification": e.get("excerpt_verification")}
                         for e in (c.get("evidence") or [])],
        })
    return {
        "assessment": a,
        "linked_claims": linked,
        "history": ws.data.get("reasoning_history", {}).get(assessment_id, []),
        "rejections": [r for r in ws.data.get("reasoning_rejections", []) if r.get("assessment_id") == assessment_id],
    }


def reasoning_summary(ws) -> dict:
    _ensure_containers(ws)
    assessments = list(ws.data.get("assessments", {}).values())
    by_level, by_profile, by_conf, by_like, by_context = {}, {}, {}, {}, {}
    for a in assessments:
        by_level[a.get("intelligence_level")] = by_level.get(a.get("intelligence_level"), 0) + 1
        by_profile[a.get("method_profile")] = by_profile.get(a.get("method_profile"), 0) + 1
        cl = (a.get("confidence") or {}).get("level")
        ll = (a.get("likelihood") or {}).get("level")
        by_conf[cl] = by_conf.get(cl, 0) + 1
        by_like[ll] = by_like.get(ll, 0) + 1
        for ctx in a.get("threat_context") or []:
            by_context[ctx] = by_context.get(ctx, 0) + 1
    runs = ws.data.get("reasoning_runs") or []
    return {
        "schema_version": "hermes-ti.reasoning-summary/1.0", "workspace_id": ws.data.get("workspace_id"),
        "assessments": len(assessments), "assessments_by_level": dict(sorted(by_level.items())),
        "assessments_by_profile": dict(sorted(by_profile.items())),
        "confidence_levels": dict(sorted(by_conf.items())), "likelihood_levels": dict(sorted(by_like.items())),
        "threat_contexts": dict(sorted(by_context.items())),
        "methodology_selection_modes": {a["assessment_id"]: {
            "selected_profile": (a.get("methodology_selection") or {}).get("selected_profile"),
            "selected_methodologies": (a.get("methodology_selection") or {}).get("selected_methodologies"),
            "ach_required": (a.get("methodology_selection") or {}).get("ach_required")}
            for a in assessments},
        "history_versions": sum(len(v) for v in (ws.data.get("reasoning_history") or {}).values()),
        "rejected": len(ws.data.get("reasoning_rejections") or []),
        "reasoning_runs": len(runs),
        "last_run": ({k: runs[-1].get(k) for k in ("assessment_id", "run_at", "validation_status", "errors", "warnings", "accepted")}
                     if runs else None),
        "recent_rejections": (ws.data.get("reasoning_rejections") or [])[-10:],
    }


def validate_reasoning_inputs(ws) -> list[str]:
    _ensure_containers(ws)
    errs = []
    for aid, a in (ws.data.get("assessments") or {}).items():
        if not isinstance(a, dict) or a.get("assessment_id") != aid:
            errs.append(f"assessment_id_mismatch:{aid}")
        for cid in a.get("claims") or []:
            if cid not in ws.data.get("claims", {}):
                errs.append(f"assessment_dangling_claim:{aid}:{cid}")
    return errs


def inspect_reasoning(ws, what: str = "summary", id: str | None = None) -> dict:
    _ensure_containers(ws)
    if what == "summary":
        return reasoning_summary(ws)
    if what in ("current", "assessments"):
        if id:
            return assessment_bundle(ws, id)
        return {"assessments": list(ws.data.get("assessments", {}).values()),
                "count": len(ws.data.get("assessments", {})),
                "summary": reasoning_summary(ws)}
    if what == "assessment":
        if not id:
            raise KeyError("assessment_id required")
        return assessment_bundle(ws, id)
    if what == "history":
        if id:
            return {"assessment_id": id, "history": ws.data.get("reasoning_history", {}).get(id, [])}
        return {"history": ws.data.get("reasoning_history", {})}
    if what == "rejections":
        return {"rejections": ws.data.get("reasoning_rejections", []),
                "count": len(ws.data.get("reasoning_rejections", []))}
    if what == "methods":
        return {"schema_version": METHODOLOGY_SELECTION_SCHEMA,
                "method_profiles": list(METHOD_PROFILES), "methodologies": list(ALLOWED_METHODS),
                "intelligence_levels": list(INTELLIGENCE_LEVELS),
                "threat_contexts": list(THREAT_CONTEXTS),
                "confidence_levels": list(CONFIDENCE_LEVELS),
                "likelihood_levels": list(LIKELIHOOD_LEVELS),
                "statement_types": list(STATEMENT_TYPES),
                "bias_names": list(BIAS_NAMES),
                "capabilities": sorted(_capabilities().keys())}
    raise KeyError(f"unknown reasoning inspect target: {what}")
