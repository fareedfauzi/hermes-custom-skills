"""Phase 8A — Unified evidence-driven intelligence reporting engine.

Modular report sections selected by objective/audience/evidence/capabilities; deterministic
evidence linkage and citation ledger; strict validated LLM/analyst narrative inputs; TLP/secret
redaction; revisions and validation history. Reuses Phase 2A-7 workspace evidence, Phase 5A/5B/
7 assessments and Phase 8A detection/exports. No new services/databases/dependencies.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .attribution import _assertive_forbidden, _redact, _short, _s
from .detection import (ATTACK_DEPRECATED_REVOKED, ATTACK_MAPPING_FIELDS, ATTACK_TECHNIQUE_RE,
                        DETECTION_FORMATS, DetectionInputError, VALIDATION_STATE_LABELS,
                        _ref_exists, _ref_is_evidence, _strictest_tlp, _timeline_records,
                        attack_lookup, inspect_detections, validate_attack_mapping)
from .evidence import TLP_RANK, normalize_tlp
from .exports import (ExportError, INDICATOR_CLASSES, INDICATOR_CLASS_RANK, compile_indicators,
                      export_report, normalize_indicator_type, validate_exports)
from .schemas import utc_now

REPORT_SCHEMA = "hermes-ti.report/1.0"
REPORT_VALIDATION_SCHEMA = "hermes-ti.report-validation/1.0"
REPORT_CONTENT_SCHEMA = "hermes-ti.report-content/1.0"
REPORT_RENDER_SCHEMA = "hermes-ti.report-render/1.0"
AUDIENCES = ("strategic", "operational", "tactical", "technical")
REPORT_STYLES = ("report", "technical-report", "executive-briefing")
STATEMENT_TYPES = ("observed", "derived", "inferred", "source_reported", "hypothetical")
CONFIDENCE_LEVELS = ("unassessed", "low", "moderate", "high")
LIKELIHOOD_LEVELS = ("unassessed", "unknown", "remote", "unlikely", "roughly even", "likely", "almost certain")
CONF_RANK = {"unassessed": -1, "low": 0, "moderate": 1, "high": 2}
REPORT_PROFILES = ("ioc_infrastructure_investigation", "malware_intelligence", "threat_actor_campaign",
                   "attribution_assessment", "combined_mare_dfir_cti", "geographic_sector_landscape",
                   "ransomware_phishing_cybercrime", "vulnerability_exploitation", "offensive_ai_emerging",
                   "strategic_intelligence_brief", "threat_hunting_detection", "technical_research")

SECTION_DEFS = [
    {"id": "executive_summary", "title": "Executive Summary and Key Judgments", "audiences": AUDIENCES, "always": True},
    {"id": "scope_methodology", "title": "Investigation Scope, Objectives and Methodology", "audiences": AUDIENCES, "always": True},
    {"id": "key_judgments", "title": "Key Findings and Analytical Judgments", "audiences": AUDIENCES, "always": True},
    {"id": "threat_overview", "title": "Threat Overview and Key Findings", "audiences": AUDIENCES},
    {"id": "chronology", "title": "Incident and Campaign Chronology", "audiences": ("operational", "tactical", "technical")},
    {"id": "technical_malware_analysis", "title": "Technical Malware Analysis", "audiences": ("operational", "tactical", "technical")},
    {"id": "forensic_findings", "title": "Forensic Findings and Evidence", "audiences": ("operational", "tactical", "technical")},
    {"id": "infrastructure_analysis", "title": "Infrastructure Analysis", "audiences": ("operational", "tactical", "technical")},
    {"id": "victimology_targeting", "title": "Victimology and Targeting", "audiences": ("strategic", "operational", "technical")},
    {"id": "actor_campaign_context", "title": "Threat Actor and Campaign Context", "audiences": AUDIENCES},
    {"id": "attribution_assessment", "title": "Attribution Assessment and Competing Hypotheses", "audiences": ("strategic", "operational", "technical")},
    {"id": "diamond_model", "title": "Diamond Model Relationships", "audiences": ("operational", "tactical", "technical")},
    {"id": "mitre_attack_mapping", "title": "MITRE ATT&CK Mapping", "audiences": ("tactical", "technical")},
    {"id": "indicators", "title": "Indicators of Compromise and Infrastructure", "audiences": ("operational", "tactical", "technical")},
    {"id": "detection_hunting", "title": "Detection and Hunting Opportunities", "audiences": ("tactical", "technical")},
    {"id": "risk_implications", "title": "Risk and Operational Implications", "audiences": ("strategic", "operational")},
    {"id": "recommendations", "title": "Recommended Actions", "audiences": AUDIENCES, "always": True},
    {"id": "gaps_limitations", "title": "Intelligence Gaps and Limitations", "audiences": AUDIENCES, "always": True},
    {"id": "confidence_likelihood", "title": "Confidence and Likelihood Assessments", "audiences": AUDIENCES, "always": True},
    {"id": "evidence_references", "title": "Evidence References and Source Citations", "audiences": AUDIENCES, "always": True},
]
SECTION_IDS = [s["id"] for s in SECTION_DEFS]
SECTION_BY_ID = {s["id"]: s for s in SECTION_DEFS}

CONTENT_FIELDS = {
    "schema_version", "title", "subtitle", "objective", "audience", "report_type", "classification",
    "author", "date", "notice", "executive_summary", "key_judgments", "section_narratives",
    "analyst_findings", "indicator_classifications", "attack_mappings", "risk_implications",
    "operational_implications", "recommendations", "collection_recommendations", "methodology_notes",
    "limitations", "assumptions", "notes",
}
CONTENT_JUDGMENT_FIELDS = {"judgment_id", "statement", "statement_type", "confidence", "likelihood",
                           "evidence_refs", "rationale", "limitations"}
CONTENT_FINDING_FIELDS = {"finding_id", "section", "statement", "classification", "evidence_refs",
                          "confidence", "limitations"}
CONTENT_RECOMMENDATION_FIELDS = {"action", "priority", "rationale", "evidence_refs", "linked_gap_ids"}

SECTION_EVIDENCE_KEYWORDS = {
    "chronology": ("timeline", "chronology", "incident", "campaign", "ransomware", "intrusion", "forensic"),
    "technical_malware_analysis": ("malware", "sample", "implant", "loader", "ransomware", "binary", "technical", "reverse"),
    "forensic_findings": ("forensic", "dfir", "host", "incident", "timeline", "intrusion", "disk", "memory", "windows"),
    "infrastructure_analysis": ("infrastructure", "ioc", "indicator", "domain", "ip", "url", "network", "c2", "phishing"),
    "victimology_targeting": ("victim", "targeting", "geographic", "geography", "sector", "landscape", "region", "country"),
    "actor_campaign_context": ("actor", "campaign", "apt", "group", "attribution", "ransomware", "threat"),
    "attribution_assessment": ("attribution", "actor", "campaign", "competing", "hypothesis", "hypotheses"),
    "diamond_model": ("diamond", "intrusion event", "attribution", "event"),
    "mitre_attack_mapping": ("attack", "mitre", "technique", "ttp", "detection", "hunting"),
    "indicators": ("ioc", "indicator", "infrastructure", "malware", "phishing", "ransomware", "vulnerability"),
    "detection_hunting": ("detection", "hunting", "sigma", "yara", "threat hunting", "siem", "edr", "telemetry"),
    "risk_implications": ("risk", "strategic", "brief", "executive", "impact", "implication"),
}


class ReportInputError(ValueError):
    pass


def _hid(obj, n=12):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


def _ensure_ws_containers(ws):
    for k, default in (("reports", {}), ("report_history", {}), ("report_rejections", []),
                       ("report_runs", []), ("report_exports", {}), ("report_render_runs", []),
                       ("attack_mappings", []), ("attack_lookups", {}), ("detections", {}),
                       ("detection_history", {}), ("detection_rejections", []), ("detection_runs", [])):
        if k not in ws.data or ws.data[k] is None:
            ws.data[k] = copy.deepcopy(default)


def _as_str_list(v, field, max_items=80, maxlen=1200):
    if v is None:
        return []
    if isinstance(v, str):
        return [_short(v, maxlen)] if v.strip() else []
    if not isinstance(v, list) or len(v) > max_items:
        raise ReportInputError(f"{field} must be a list of <= {max_items} strings")
    out = []
    for i, x in enumerate(v):
        if isinstance(x, dict):
            x = x.get("statement") or x.get("text") or json.dumps(x, ensure_ascii=False)
        if not isinstance(x, (str, int, float)):
            raise ReportInputError(f"{field}[{i}] must be a string")
        s = _short(_redact(_s(x)).strip(), maxlen)
        if s:
            out.append(s)
    return out


def _latest_reasoning(ws):
    arr = list((ws.data.get("assessments") or {}).values())
    arr = [a for a in arr if isinstance(a, dict) and a.get("status") == "accepted"] or arr
    return arr[-1] if arr else None


def _latest_attribution(ws):
    arr = list((ws.data.get("attribution_assessments") or {}).values())
    return arr[-1] if arr else None


def _latest_claims(ws):
    arr = [c for c in (ws.data.get("claims") or {}).values() if isinstance(c, dict) and c.get("validation_status") != "invalid"]
    arr.sort(key=lambda c: (0 if c.get("load_bearing") else 1, _s(c.get("claim_id"))))
    return arr


def _latest_detections(ws):
    return list((ws.data.get("detections") or {}).values())


def _infer_profile(ws, objective):
    low = _s(objective).lower()
    def has(pat):
        return re.search(pat, low) is not None
    if has(r"strategic|executive brief|intelligence brief|decision.?maker|policy"):
        return "strategic_intelligence_brief"
    if has(r"offensive ai|llm|emerging threat|ai threat|agentic"):
        return "offensive_ai_emerging"
    if has(r"attribut|actor profile|threat actor|competing hypothes"):
        return "attribution_assessment"
    if has(r"combined|mare.*dfir|dfir.*mare|forensic.*malware|malware.*forensic"):
        return "combined_mare_dfir_cti"
    if has(r"geograph|sector|landscape|region|country"):
        return "geographic_sector_landscape"
    if has(r"ransomware|phishing|cybercrime|extortion|affiliate"):
        return "ransomware_phishing_cybercrime"
    if has(r"vulnerab|cve|exploit|0.?day|patch"):
        return "vulnerability_exploitation"
    if has(r"offensive ai|llm|emerging threat|ai threat|agentic"):
        return "offensive_ai_emerging"
    if has(r"detection|hunting|sigma|yara|siem|edr|telemetry"):
        return "threat_hunting_detection"
    if has(r"\bioc\b|indicator|infrastructure|domain|ip address"):
        return "ioc_infrastructure_investigation"
    if has(r"malware|sample|loader|implant|dropper|binary|reverse"):
        return "malware_intelligence"
    if has(r"actor|campaign|apt|group"):
        return "threat_actor_campaign"
    # Evidence-driven defaults
    skills = {_s(s.get("skill")).lower() for s in (ws.data.get("integration_sources") or {}).values()}
    if {"mare", "dfir"} <= skills:
        return "combined_mare_dfir_cti"
    if (ws.data.get("attribution_assessments") or {}):
        return "attribution_assessment"
    if "dfir" in skills:
        return "combined_mare_dfir_cti"
    if "mare" in skills:
        return "malware_intelligence"
    if ws.data.get("claims") or ws.data.get("observations"):
        return "technical_research"
    return "technical_research"


def _infer_style(audience, profile, requested=None):
    if requested:
        if requested not in REPORT_STYLES:
            raise ReportInputError(f"report_type must be one of {', '.join(REPORT_STYLES)}")
        return requested
    if audience == "strategic" or profile == "strategic_intelligence_brief":
        return "executive-briefing"
    if profile in ("malware_intelligence", "combined_mare_dfir_cti", "vulnerability_exploitation",
                   "ioc_infrastructure_investigation", "technical_research") or audience == "technical":
        return "technical-report"
    return "report"


# ---------------------------------------------------------------------------
# Citation ledger (grounded-citations compatible numbered sources)
# ---------------------------------------------------------------------------

EVIDENCE_ID_RE = re.compile(
    r"\b(?:claim_[0-9a-f]{8,}|obs_[0-9a-zA-Z]+|ev_[0-9a-f]{8,}|af_[0-9a-f]{8,}|ifnd_[0-9a-f]{8,}|"
    r"xsk_[0-9a-f]{8,}|xioc_[0-9a-f]{8,}|ras_[0-9a-f]{8,}|aattr_[0-9a-f]{8,}|acand_[0-9a-f]{8,}|"
    r"acmp_[0-9a-f]{8,}|aclus_[0-9a-f]{8,}|aev_[0-9a-f]{8,}|det_[0-9a-f]{8,}|xsrc_[0-9a-f]{8,})\b"
)
BRACKET_TOKEN_RE = re.compile(r"\[([0-9]{1,3}|[A-Za-z]+_[0-9a-fA-F]{8,}|unverified)\]")
URL_RE = re.compile(r"https?://[^\s)\]>\"']+")


class CitationLedger:
    def __init__(self, ws):
        self.ws = ws
        self.entries = []
        self.by_key = {}
        self.ref_numbers = {}
        self.url_set = set()
        self._seed_claims()

    def _add(self, key, *, org, url=None, title=None, source_type=None, access=None, published_at=None,
             tlp=None, claim_ids=None, evidence_ids=None, excerpts=None):
        if key in self.by_key:
            e = self.entries[self.by_key[key] - 1]
            for cid in claim_ids or []:
                if cid and cid not in e["claim_ids"]:
                    e["claim_ids"].append(cid)
                if cid:
                    self.ref_numbers.setdefault(cid, set()).add(e["number"])
            for eid in evidence_ids or []:
                if eid and eid not in e["evidence_ids"]:
                    e["evidence_ids"].append(eid)
                if eid:
                    self.ref_numbers.setdefault(eid, set()).add(e["number"])
            for ex in excerpts or []:
                if ex and ex not in e["excerpts"]:
                    e["excerpts"].append(ex)
            return e["number"]
        num = len(self.entries) + 1
        e = {
            "number": num, "key": key, "org": _short(_redact(org or "Unknown source"), 200),
            "type": source_type, "access": access, "title": _short(_redact(title or ""), 240) or None,
            "url": url or None, "published_at": published_at, "tlp": tlp or "TLP:UNKNOWN",
            "claim_ids": sorted(set(c for c in claim_ids or [] if c)),
            "evidence_ids": sorted(set(x for x in evidence_ids or [] if x)),
            "excerpts": [_short(_redact(x), 400) for x in (excerpts or [])[:4] if x],
        }
        self.entries.append(e)
        self.by_key[key] = num
        if url:
            self.url_set.add(url.rstrip(".,;"))
        for cid in list(e["claim_ids"]) + list(e["evidence_ids"]):
            self.ref_numbers.setdefault(cid, set()).add(num)
        return num

    def _seed_claims(self):
        for c in sorted((self.ws.data.get("claims") or {}).values(), key=lambda x: _s(x.get("claim_id"))):
            if c.get("validation_status") == "invalid":
                continue
            src = c.get("source") if isinstance(c.get("source"), dict) else {}
            org = _s(src.get("org") or (c.get("primary_source") or {}).get("org") or "Unknown source")
            url = _s(src.get("url") or "").strip() or None
            title = _s(src.get("title") or "").strip()
            key = ("claim_source|" + org.lower() + "|" + (url or "").lower() + "|" + _s(src.get("type")).lower()) if url else ("claim_source|" + org.lower() + "|" + _s(src.get("type")).lower())
            excerpts = [_s(e.get("excerpt")) for e in (c.get("evidence") or []) if isinstance(e, dict) and e.get("excerpt")]
            eids = [_s(e.get("evidence_id")) for e in (c.get("evidence") or []) if isinstance(e, dict) and e.get("evidence_id")]
            self._add(key, org=org, url=url, title=title or f"Claim {c.get('claim_id')}",
                      source_type=src.get("type"), access=src.get("access"),
                      published_at=src.get("published_at") or c.get("timestamps", {}).get("published_at"),
                      tlp=c.get("tlp") or "TLP:UNKNOWN", claim_ids=[c.get("claim_id")], evidence_ids=eids,
                      excerpts=excerpts)

    def ensure_ref(self, ref):
        if not ref:
            return None
        if ref in self.ref_numbers and self.ref_numbers[ref]:
            return sorted(self.ref_numbers[ref])[0]
        ws = self.ws
        pools = {
            "claims": ws.data.get("claims") or {}, "observations": ws.data.get("observations") or {},
            "evidence": ws.data.get("evidence") or {}, "features": ws.data.get("attribution_features") or {},
            "findings": ws.data.get("integrated_findings") or {}, "cross_skill": ws.data.get("cross_skill_evidence") or {},
            "integration_iocs": ws.data.get("integration_iocs") or {}, "timeline": _timeline_records(ws),
            "comparisons": ws.data.get("attribution_comparisons") or {}, "candidates": ws.data.get("attribution_candidates") or {},
            "events": ws.data.get("attribution_events") or {}, "assessments": ws.data.get("assessments") or {},
            "attribution_assessments": ws.data.get("attribution_assessments") or {},
            "detections": ws.data.get("detections") or {}, "reports": ws.data.get("reports") or {},
        }
        for pool_name, pool in pools.items():
            item = pool.get(ref) if isinstance(pool, dict) else None
            if isinstance(item, dict):
                src = {}
                if pool_name == "claims":
                    src = item.get("source") if isinstance(item.get("source"), dict) else {}
                if pool_name == "findings" and item.get("source_skill") == "mare":
                    fallback_org = "MARE integration"
                elif pool_name == "findings" and item.get("source_skill") == "dfir":
                    fallback_org = "DFIR integration"
                else:
                    fallback_org = "Hermes TI workspace"
                org = _s(src.get("org") or item.get("provider") or item.get("source_skill") or
                         item.get("skill") or fallback_org)
                url = _s(src.get("url") or "").strip() or None
                if pool_name == "integration_iocs":
                    for c in item.get("citations") or []:
                        for cc in (c.get("citations") or [])[:1]:
                            if cc.get("workspace"):
                                pass
                title = _s(item.get("title") or item.get("name") or item.get("statement") or item.get("claim_text") or
                           item.get("value") if not isinstance(item.get("value"), dict) else item.get("title") or ref)
                excerpts = [_s(e.get("excerpt")) for e in (item.get("evidence") or []) if isinstance(e, dict) and e.get("excerpt")]
                if pool_name == "cross_skill":
                    excerpts = excerpts[:1]
                return self._add(("ref_source|" + org.lower() + "|" + (url or "").lower()), org=org, url=url,
                                 title=f"{org} evidence records", tlp=item.get("tlp") or
                                 (item.get("handling") or {}).get("tlp") or "TLP:UNKNOWN",
                                 evidence_ids=[ref], excerpts=excerpts)
        # Gap / research / unknown refs
        if isinstance(ws.data.get("gaps"), list):
            for g in ws.data["gaps"]:
                if isinstance(g, dict) and (g.get("gap_id") == ref or g.get("id") == ref):
                    return self._add(("ref|" + ref), org="Hermes TI investigation gap", title=_short(g.get("reason") or "gap", 200),
                                     tlp="TLP:UNKNOWN", evidence_ids=[ref])
        return None

    def cite(self, refs, max_refs=3):
        nums = []
        for ref in refs or []:
            if isinstance(ref, int):
                if 1 <= ref <= len(self.entries):
                    nums.append(ref)
            else:
                n = self.ensure_ref(_s(ref))
                if n:
                    nums.append(n)
        nums = sorted(set(nums))[:max_refs]
        return "".join(f"[{n}]" for n in nums)

    def resolve_content_citations(self, text, *, field="", allow_unverified=False):
        """Validate and rewrite evidence-ID bracket tokens to numbered citations. Returns (text, errors, cited_refs)."""
        errors, refs = [], []
        if not isinstance(text, str):
            return "", [f"{field}: text must be string"], []
        def repl(m):
            tok = m.group(1)
            if tok == "unverified":
                if not allow_unverified:
                    errors.append({"code": "unverified_citation_not_allowed", "field": field,
                                   "message": "unverified marker is not accepted for material report statements"})
                return m.group(0)
            if tok.isdigit():
                n = int(tok)
                if not (1 <= n <= len(self.entries)):
                    errors.append({"code": "citation_reference_not_found", "field": field,
                                   "message": f"citation [{n}] does not exist in source ledger"})
                refs.append(n)
                return m.group(0)
            if tok.lower() == "unverified":
                errors.append({"code": "unverified_citation_not_allowed", "field": field,
                               "message": "unverified marker is not accepted for material report statements"})
                return m.group(0)
            if not _ref_exists(self.ws, tok):
                errors.append({"code": "citation_reference_not_found", "field": field,
                               "message": f"evidence reference does not exist: {tok}"})
                return m.group(0)
            n = self.ensure_ref(tok)
            refs.append(tok)
            return f"[{n}]" if n else m.group(0)
        out = BRACKET_TOKEN_RE.sub(repl, text)
        # Reject URLs not present in ledger/workspace evidence sources.
        for url in URL_RE.findall(out):
            clean = url.rstrip(".,;")
            if clean not in self.url_set and not any(clean == (e.get("url") or "") for e in self.entries):
                # allow URLs that appear in claim source URLs / evidence source URLs already in ledger only
                errors.append({"code": "unsupported_url_citation", "field": field,
                               "message": f"URL is not present in source ledger: {clean}"})
        return out, errors, refs

    def markdown_sources(self):
        lines = ["### Source Ledger", ""]
        for e in self.entries:
            bits = [f"[{e['number']}] {e['org']}"]
            if e.get("title"):
                bits.append(f"— {e['title']}")
            if e.get("published_at"):
                bits.append(f"({e['published_at']})")
            lines.append("- " + " ".join(bits))
            if e.get("url"):
                lines.append(f"  - URL: {e['url']}")
            if e.get("claim_ids") or e.get("evidence_ids"):
                ids = list(e.get("claim_ids") or [])[:6] + list(e.get("evidence_ids") or [])[:6]
                lines.append(f"  - Evidence IDs: {', '.join(f'`{x}`' for x in ids)}")
            if e.get("excerpts"):
                lines.append(f"  - Excerpt(s): {' | '.join(e['excerpts'][:2])}")
        return "\n".join(lines)


def _paragraph_citation_errors(text, field, *, min_words=12):
    errors = []
    if not text:
        return errors
    paras = re.split(r"\n\s*\n", text)
    for idx, para in enumerate(paras):
        if not para.strip() or para.lstrip().startswith(("#", "|", "-", ">", "```", "**Handling")):
            continue
        plain = re.sub(r"\[[0-9]{1,3}\]", "", para)
        words = re.findall(r"[A-Za-z0-9_'-]+", plain)
        if len(words) < min_words:
            continue
        if not re.search(r"\[[0-9]{1,3}\]", para):
            errors.append({"code": "material_statement_missing_evidence_citation", "field": field,
                           "message": f"paragraph {idx+1} lacks an evidence citation"})
    return errors


# ---------------------------------------------------------------------------
# Strict content validation and semantic safeguards
# ---------------------------------------------------------------------------

def _is_factual_ref(ws, ref):
    pools = {"claims": ws.data.get("claims") or {}, "observations": ws.data.get("observations") or {},
             "evidence": ws.data.get("evidence") or {}, "features": ws.data.get("attribution_features") or {},
             "comparisons": ws.data.get("attribution_comparisons") or {},
             "findings": ws.data.get("integrated_findings") or {},
             "cross_skill": ws.data.get("cross_skill_evidence") or {},
             "integration_iocs": ws.data.get("integration_iocs") or {},
             "timeline": _timeline_records(ws)}
    for name, pool in pools.items():
        if ref in pool:
            if name == "claims":
                return pool[ref].get("validation_status") != "invalid"
            return True
    return False


def _has_direct_observation(ws, refs):
    for ref in refs or []:
        c = (ws.data.get("claims") or {}).get(ref)
        if c and c.get("validation_status") != "invalid":
            if c.get("evidence_basis") in ("direct_observation", "first_party_observation", "malware_analysis", "first_party_confirmed"):
                return True
            if c.get("confirmation_status") in ("first_party_confirmed", "confirmed"):
                return True
        o = (ws.data.get("observations") or {}).get(ref)
        if o:
            return True
        e = (ws.data.get("evidence") or {}).get(ref)
        if e:
            return True
        x = (ws.data.get("cross_skill_evidence") or {}).get(ref)
        if x and x.get("label") in ("observed", "first_party", "forensic"):
            return True
        f = (ws.data.get("attribution_features") or {}).get(ref)
        if f and f.get("classification") == "observed":
            return True
    return False


def _primary_source_unverified(ws, refs):
    for ref in refs or []:
        c = (ws.data.get("claims") or {}).get(ref)
        if c:
            st = _s((c.get("source") or {}).get("type")).lower()
            if st in ("criminal", "darkweb", "unverified", "leak_forum", "social_media_unverified") or \
                    "unverified_reporting" in (c.get("flags") or []) or "criminal_claim" in (c.get("flags") or []):
                return True
            if c.get("confirmation_status") in ("unverified", "claimed", "criminal_claim", "alleged"):
                return True
        x = (ws.data.get("cross_skill_evidence") or {}).get(ref)
        if x and x.get("label") in ("unverified_reporting", "reported", "claimed"):
            return True
    return False


def _attribution_overstatement_errors(ws, text, refs, field):
    errors = []
    low = _s(text)
    actor_re = re.compile(r"(?i)\b(?:attributed to|attributes (?:the )?(?:activity|intrusion|attack) to|conducted by|operated by|"
                          r"linked to|associated with)\s+(?:the\s+)?(?:apt|unc|fin|ta\d|threat actor|actor|group)\b|"
                          r"\b(?:confirmed|establishes?|proves?)\s+(?:that\s+)?(?:a\s+)?(?:named\s+)?(?:threat\s+)?actor\b|"
                          r"\b(?:state[- ]sponsored|nation[- ]state)\b")
    if not actor_re.search(low):
        return errors
    atts = list((ws.data.get("attribution_assessments") or {}).values())
    positive_actor = False
    source_reported_only = False
    org_positive = False
    ref_supports_source = any(
        _ref_is_evidence(ws, r) and (((ws.data.get("attribution_features") or {}).get(r) or {}).get("subtype") in
                                     ("source_reported_actor", "source_reported_campaign")) for r in refs or [])
    for a in atts:
        scopes = a.get("attribution_conclusions_by_scope") or {}
        ta = scopes.get("threat_actor_association") or {}
        if ta.get("conclusion_status") in ("assessed", "provisional") and ta.get("attribution_origin") == "hermes_derived":
            positive_actor = True
        if ta.get("conclusion_status") == "source_reported_only":
            source_reported_only = True
        org = scopes.get("organizational_responsibility_state_sponsorship") or {}
        if org.get("conclusion_status") in ("assessed", "provisional") and org.get("attribution_origin") == "hermes_derived":
            org_positive = True
    if re.search(r"(?i)\b(?:state[- ]sponsored|nation[- ]state)\b", low) and not org_positive:
        errors.append({"code": "unsupported_state_sponsorship_statement", "field": field,
                       "message": "State sponsorship/organizational responsibility requires a separate supported attribution scope"})
        return errors
    if actor_re.search(low) and not positive_actor:
        if source_reported_only and (ref_supports_source or re.search(r"(?i)source[- ]reported|reported by|according to|vendor|claim", low)):
            return errors
        if ref_supports_source and re.search(r"(?i)source[- ]reported|reported by|according to|vendor|claim", low):
            return errors
        errors.append({"code": "unsupported_attribution_overstatement", "field": field,
                       "message": "Actor attribution statement requires an accepted supported attribution conclusion or explicit source-reported qualification"})
    return errors


def _confirmed_statement_errors(ws, text, refs, field):
    errors = []
    low = _s(text)
    if not re.search(r"(?i)\b(?:confirmed\s+(?:incident|compromise|malicious|attack|intrusion)|"
                     r"(?:is|was)\s+confirmed\s+(?:malicious|compromised))", low):
        return errors
    if _primary_source_unverified(ws, refs):
        errors.append({"code": "criminal_or_unverified_claim_presented_as_confirmed", "field": field,
                       "message": "Criminal claims or unverified reporting must not be presented as confirmed incidents"})
    elif not (_has_direct_observation(ws, refs) or any(_s((ws.data.get("observations") or {}).get(r, {}).get("verdict", "")).lower()
                                                        in ("malicious", "confirmed_malicious", "known_malicious") for r in refs or [])):
        errors.append({"code": "confirmed_statement_requires_direct_validated_evidence", "field": field,
                       "message": "Confirmed incident/compromise/malicious statement lacks direct validated supporting evidence"})
    return errors


def _semantic_screen(ws, text, refs, field, errors, *, check_citations=True):
    if not text:
        return []
    refs = list(refs or [])
    if re.search(r"\b\d{1,3}(?:\.\d+)?\s?%", _s(text)) and not re.search(r"(?i)\b(?:no|not|without|never)\b[^.]{0,40}\d{1,3}\s?%", _s(text)):
        errors.append({"code": "numeric_confidence_percentage_forbidden", "field": field,
                       "message": "Arbitrary numerical confidence percentages are not permitted"})
    for code in _assertive_forbidden(_s(text)):
        if code == "numeric_confidence_percentage":
            errors.append({"code": "numeric_confidence_percentage_forbidden", "field": field,
                           "message": "Arbitrary numerical confidence probabilities are not permitted"})
        else:
            errors.append({"code": code, "field": field, "message": f"Unsupported attribution/analytical assertion in {field}"})
    errors.extend(_attribution_overstatement_errors(ws, text, refs, field))
    errors.extend(_confirmed_statement_errors(ws, text, refs, field))
    return errors


def _valid_tlp(value):
    v = _s(value).strip().upper()
    if v in ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:UNKNOWN"):
        return v
    if v in ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED", "UNKNOWN"):
        return "TLP:" + v
    return None


def _normalize_content(ws, raw, ledger, *, online_attack=False):
    """Validate strict structured narrative content. Returns (content, errors, warnings, attack_mappings)."""
    if raw is None:
        return {}, [], [], []
    if not isinstance(raw, dict):
        raise ReportInputError("content must be a JSON object")
    unknown = set(raw) - CONTENT_FIELDS
    if unknown:
        raise ReportInputError(f"report content unknown field(s): {','.join(sorted(unknown)[:8])}")
    if raw.get("schema_version") not in (None, REPORT_CONTENT_SCHEMA):
        raise ReportInputError(f"report content schema_version must be {REPORT_CONTENT_SCHEMA}")
    errors, warnings, cited_refs, attack_maps = [], [], [], []
    _raw_serial = json.dumps(raw, ensure_ascii=False, default=str)
    if _redact(_raw_serial) != _raw_serial:
        warnings.append("secret_redacted_in_content")
    ws_tlp = _strictest_tlp(ws)
    content = {}
    for f in ("title", "subtitle", "objective", "author", "date", "notice", "notes"):
        if raw.get(f) is not None:
            if not isinstance(raw.get(f), str):
                raise ReportInputError(f"content.{f} must be a string")
            val = _short(_redact(raw[f]), 500 if f not in ("notice", "notes") else 1500)
            if val != raw[f]:
                warnings.append(f"secret_redacted_in_content:{f}")
            content[f] = val
    if raw.get("audience") is not None:
        if raw["audience"] not in AUDIENCES:
            raise ReportInputError(f"content.audience must be one of {', '.join(AUDIENCES)}")
        content["audience"] = raw["audience"]
    if raw.get("report_type") is not None:
        if raw["report_type"] not in REPORT_STYLES:
            raise ReportInputError(f"content.report_type must be one of {', '.join(REPORT_STYLES)}")
        content["report_type"] = raw["report_type"]
    if raw.get("classification") is not None:
        tlp = _valid_tlp(raw["classification"])
        if not tlp:
            raise ReportInputError("content.classification must be a TLP marking (TLP:CLEAR/GREEN/AMBER/AMBER+STRICT/RED/UNKNOWN)")
        if TLP_RANK.get(tlp, -1) < TLP_RANK.get(ws_tlp, -1):
            errors.append({"code": "tlp_downgrade_blocked", "field": "classification",
                           "message": f"classification {tlp} is weaker than workspace strictest TLP {ws_tlp}"})
        content["classification"] = tlp

    def screen_text(text, field, refs=None, require_para=False):
        out, cerr, refs2 = ledger.resolve_content_citations(text, field=field)
        errors.extend(cerr)
        if require_para:
            errors.extend(_paragraph_citation_errors(out, field))
        _semantic_screen(ws, out, list(refs or []) + [str(x) for x in refs2], field, errors)
        for code in _assertive_forbidden(out):
            pass
        return out

    if raw.get("executive_summary") is not None:
        if not isinstance(raw["executive_summary"], str):
            raise ReportInputError("content.executive_summary must be a string")
        txt = screen_text(raw["executive_summary"][:12000], "executive_summary", require_para=True)
        content["executive_summary"] = txt
    # key judgments
    kjs = raw.get("key_judgments")
    if kjs is not None:
        if not isinstance(kjs, list) or len(kjs) > 30:
            raise ReportInputError("content.key_judgments must be a list of <= 30 objects")
        out = []
        for idx, j in enumerate(kjs):
            if not isinstance(j, dict):
                raise ReportInputError(f"key_judgments[{idx}] must be an object")
            unk = set(j) - CONTENT_JUDGMENT_FIELDS
            if unk:
                raise ReportInputError(f"key_judgments[{idx}] unknown field(s): {','.join(sorted(unk))}")
            stmt = _s(j.get("statement")).strip()
            if len(stmt) < 8:
                errors.append({"code": "key_judgment_statement_required", "field": f"key_judgments[{idx}]",
                               "message": "statement is required"})
            stmt2, cerr, refs2 = ledger.resolve_content_citations(stmt, field=f"key_judgments[{idx}].statement")
            errors.extend(cerr)
            refs = j.get("evidence_refs")
            if not isinstance(refs, list) or not refs:
                errors.append({"code": "key_judgment_evidence_refs_required", "field": f"key_judgments[{idx}]",
                               "message": "evidence_refs must be non-empty"})
                refs = []
            refs = [str(r) for r in refs]
            for r in refs:
                if not _ref_exists(ws, r):
                    errors.append({"code": "key_judgment_unknown_evidence_ref", "field": f"key_judgments[{idx}]",
                                   "message": f"unknown evidence reference: {r}"})
            stype = _s(j.get("statement_type") or "").lower()
            if stype not in STATEMENT_TYPES:
                errors.append({"code": "key_judgment_statement_type_invalid", "field": f"key_judgments[{idx}]",
                               "message": f"statement_type must be one of {', '.join(STATEMENT_TYPES)}"})
            conf = _s(j.get("confidence") or "unassessed").lower()
            if conf not in CONFIDENCE_LEVELS:
                errors.append({"code": "key_judgment_confidence_invalid", "field": f"key_judgments[{idx}]",
                               "message": "confidence must be qualitative"})
            like = _s(j.get("likelihood") or "unassessed").lower()
            if like not in LIKELIHOOD_LEVELS:
                errors.append({"code": "key_judgment_likelihood_invalid", "field": f"key_judgments[{idx}]",
                               "message": "likelihood must use qualitative scale"})
            if stype == "observed" and not _has_direct_observation(ws, refs):
                errors.append({"code": "observed_statement_requires_direct_observation", "field": f"key_judgments[{idx}]",
                               "message": "observed judgment requires direct observation/first-party evidence"})
            if stype in ("derived", "inferred", "source_reported") and not any(_is_factual_ref(ws, r) for r in refs):
                errors.append({"code": "key_judgment_requires_factual_evidence", "field": f"key_judgments[{idx}]",
                               "message": "judgment requires at least one factual evidence reference"})
            if stype == "hypothetical" and not (_as_str_list(j.get("limitations"), f"key_judgments[{idx}].limitations", 10, 300)):
                errors.append({"code": "hypothetical_judgment_requires_limitations", "field": f"key_judgments[{idx}]",
                               "message": "hypothetical judgment requires explicit limitations"})
            rat = _s(j.get("rationale") or "")
            rat2, cerr2, _ = ledger.resolve_content_citations(rat, field=f"key_judgments[{idx}].rationale")
            errors.extend(cerr2)
            _semantic_screen(ws, stmt2 + " " + rat2, refs + [str(x) for x in refs2], f"key_judgments[{idx}]", errors)
            lims = _as_str_list(j.get("limitations"), f"key_judgments[{idx}].limitations", 10, 400)
            for l in lims:
                _semantic_screen(ws, l, refs, f"key_judgments[{idx}].limitations", errors)
            out.append({"judgment_id": _s(j.get("judgment_id") or f"j{idx+1}"), "statement": stmt2,
                        "statement_type": stype, "confidence": conf, "likelihood": like,
                        "evidence_refs": sorted(set(refs)), "rationale": _short(_redact(rat2), 900),
                        "limitations": lims})
            cited_refs.extend(refs + [str(x) for x in refs2])
        content["key_judgments"] = out
    # section narratives
    sn = raw.get("section_narratives")
    if sn is not None:
        if not isinstance(sn, dict) or len(sn) > 30:
            raise ReportInputError("content.section_narratives must be an object of <= 30 sections")
        out = {}
        for sid, txt in sn.items():
            if sid not in SECTION_BY_ID:
                raise ReportInputError(f"unknown section_narratives section id: {sid}")
            if not isinstance(txt, str):
                raise ReportInputError(f"section_narratives.{sid} must be a string")
            out[sid] = screen_text(txt[:12000], f"section_narratives.{sid}", require_para=True)
        content["section_narratives"] = out
    # analyst findings
    af = raw.get("analyst_findings")
    if af is not None:
        if not isinstance(af, list) or len(af) > 60:
            raise ReportInputError("content.analyst_findings must be a list of <= 60 objects")
        out = []
        for idx, f in enumerate(af):
            if not isinstance(f, dict):
                raise ReportInputError(f"analyst_findings[{idx}] must be an object")
            unk = set(f) - CONTENT_FINDING_FIELDS
            if unk:
                raise ReportInputError(f"analyst_findings[{idx}] unknown field(s): {','.join(sorted(unk))}")
            sid = _s(f.get("section"))
            if sid not in SECTION_BY_ID:
                errors.append({"code": "analyst_finding_unknown_section", "field": f"analyst_findings[{idx}]",
                               "message": f"unknown section: {sid}"})
            stmt = _s(f.get("statement")).strip()
            if len(stmt) < 8:
                errors.append({"code": "analyst_finding_statement_required", "field": f"analyst_findings[{idx}]",
                               "message": "statement required"})
            cls = _s(f.get("classification") or "derived").lower()
            if cls not in STATEMENT_TYPES:
                errors.append({"code": "analyst_finding_classification_invalid", "field": f"analyst_findings[{idx}]",
                               "message": "classification invalid"})
            refs = f.get("evidence_refs")
            if not isinstance(refs, list) or not refs:
                errors.append({"code": "analyst_finding_evidence_refs_required", "field": f"analyst_findings[{idx}]",
                               "message": "evidence_refs must be non-empty"})
                refs = []
            refs = [str(r) for r in refs]
            for r in refs:
                if not _ref_exists(ws, r):
                    errors.append({"code": "analyst_finding_unknown_evidence_ref", "field": f"analyst_findings[{idx}]",
                                   "message": f"unknown evidence reference: {r}"})
            if cls == "observed" and not _has_direct_observation(ws, refs):
                errors.append({"code": "observed_statement_requires_direct_observation", "field": f"analyst_findings[{idx}]",
                               "message": "observed finding requires direct evidence"})
            conf = _s(f.get("confidence") or "unassessed").lower()
            if conf not in CONFIDENCE_LEVELS:
                errors.append({"code": "analyst_finding_confidence_invalid", "field": f"analyst_findings[{idx}]",
                               "message": "confidence must be qualitative"})
            stmt2, cerr, refs2 = ledger.resolve_content_citations(stmt, field=f"analyst_findings[{idx}].statement")
            errors.extend(cerr)
            _semantic_screen(ws, stmt2, refs + [str(x) for x in refs2], f"analyst_findings[{idx}]", errors)
            lims = _as_str_list(f.get("limitations"), f"analyst_findings[{idx}].limitations", 10, 400)
            out.append({"finding_id": _s(f.get("finding_id") or f"afnd{idx+1}"), "section": sid,
                        "statement": stmt2, "classification": cls, "evidence_refs": sorted(set(refs)),
                        "confidence": conf, "limitations": lims})
            cited_refs.extend(refs + [str(x) for x in refs2])
        content["analyst_findings"] = out
    # indicator classifications
    icls = raw.get("indicator_classifications")
    if icls is not None:
        if not isinstance(icls, list) or len(icls) > 300:
            raise ReportInputError("content.indicator_classifications must be a list of <= 300 objects")
        out = []
        for idx, item in enumerate(icls):
            if not isinstance(item, dict):
                raise ReportInputError(f"indicator_classifications[{idx}] must be an object")
            d = dict(item)
            for k in ("rationale",):
                if isinstance(d.get(k), str):
                    d[k] = _short(_redact(d[k]), 500)
            for k in ("value", "type", "export_class", "classification", "confidence", "source_reported",
                      "valid_from", "valid_until", "first_seen", "last_seen", "tlp"):
                if isinstance(d.get(k), str):
                    d[k] = _redact(d[k])
            if isinstance(d.get("evidence_refs"), list):
                d["evidence_refs"] = [str(x) for x in d["evidence_refs"]]
                for r in d["evidence_refs"]:
                    if not _ref_exists(ws, r):
                        errors.append({"code": "indicator_classification_unknown_evidence_ref", "field": f"indicator_classifications[{idx}]",
                                       "message": f"unknown evidence ref: {r}"})
                cited_refs.extend(d["evidence_refs"])
            if isinstance(d.get("rationale"), str):
                _semantic_screen(ws, d["rationale"], d.get("evidence_refs") or [], f"indicator_classifications[{idx}].rationale", errors)
            out.append(d)
        content["indicator_classifications"] = out
    # ATT&CK mappings
    amaps = raw.get("attack_mappings")
    if amaps is not None:
        if not isinstance(amaps, list) or len(amaps) > 120:
            raise ReportInputError("content.attack_mappings must be a list of <= 120 objects")
        lookups = {}
        ids = [_s(m.get("technique_id")).upper() for m in amaps if isinstance(m, dict) and m.get("technique_id")]
        if ids:
            lk = attack_lookup(ws, ids, online=online_attack)
            lookups = lk.get("lookups") or {}
            for e in lk.get("errors") or []:
                errors.append({"code": "attack_" + e.get("code", "lookup_error"), "field": "attack_mappings",
                               "message": f"{e.get('technique_id')}: {e.get('message')}"})
        for idx, m in enumerate(amaps):
            try:
                rec, merrs, mwarns = validate_attack_mapping(ws, m, online=online_attack, lookups=lookups)
            except DetectionInputError as exc:
                raise ReportInputError(f"attack_mappings[{idx}]: {exc}")
            for e in merrs:
                e2 = dict(e); e2["field"] = f"attack_mappings[{idx}]"; errors.append(e2)
            for w in mwarns:
                warnings.append(w)
            if rec:
                for code in _assertive_forbidden(rec.get("procedure") or ""):
                    errors.append({"code": code, "field": f"attack_mappings[{idx}]", "message": "unsupported assertion in attack procedure"})
                attack_maps.append(rec)
                cited_refs.extend(rec.get("evidence_refs") or [])
    # text list fields
    for f, require_para in (("risk_implications", True), ("operational_implications", True),
                            ("collection_recommendations", False), ("methodology_notes", False),
                            ("limitations", False), ("assumptions", False)):
        if raw.get(f) is not None:
            vals = _as_str_list(raw[f], f"content.{f}", 40, 900)
            out = []
            for val in vals:
                val2, cerr, refs2 = ledger.resolve_content_citations(val, field=f"content.{f}")
                errors.extend(cerr)
                if require_para:
                    errors.extend(_paragraph_citation_errors(val2, f"content.{f}"))
                _semantic_screen(ws, val2, [str(x) for x in refs2], f"content.{f}", errors)
                out.append(val2)
            content[f] = out
    if raw.get("recommendations") is not None:
        recs = raw["recommendations"]
        if not isinstance(recs, list) or len(recs) > 50:
            raise ReportInputError("content.recommendations must be a list of <= 50 items")
        out = []
        for idx, r in enumerate(recs):
            if isinstance(r, str):
                txt, cerr, refs2 = ledger.resolve_content_citations(_redact(r), field=f"recommendations[{idx}]")
                errors.extend(cerr)
                _semantic_screen(ws, txt, [str(x) for x in refs2], f"recommendations[{idx}]", errors)
                out.append({"action": _short(txt, 700), "priority": "medium", "rationale": "", "evidence_refs": [], "linked_gap_ids": []})
            elif isinstance(r, dict):
                unk = set(r) - CONTENT_RECOMMENDATION_FIELDS
                if unk:
                    raise ReportInputError(f"recommendations[{idx}] unknown field(s): {','.join(sorted(unk))}")
                pr = _s(r.get("priority") or "medium").lower()
                if pr not in ("high", "medium", "low"):
                    errors.append({"code": "invalid_recommendation_priority", "field": f"recommendations[{idx}]", "message": "priority invalid"})
                refs = r.get("evidence_refs") or []
                if not isinstance(refs, list):
                    raise ReportInputError(f"recommendations[{idx}].evidence_refs must be a list")
                refs = [str(x) for x in refs]
                for rr in refs:
                    if not _ref_exists(ws, rr):
                        errors.append({"code": "recommendation_unknown_evidence_ref", "field": f"recommendations[{idx}]",
                                       "message": f"unknown ref: {rr}"})
                act = _s(r.get("action")).strip()
                if not act:
                    errors.append({"code": "recommendation_action_required", "field": f"recommendations[{idx}]", "message": "action required"})
                act2, cerr, refs2 = ledger.resolve_content_citations(act, field=f"recommendations[{idx}].action")
                errors.extend(cerr)
                _semantic_screen(ws, act2, refs + [str(x) for x in refs2], f"recommendations[{idx}]", errors)
                out.append({"action": _short(_redact(act2), 700), "priority": pr,
                            "rationale": _short(_redact(_s(r.get("rationale") or "")), 600),
                            "evidence_refs": sorted(set(refs)), "linked_gap_ids": _as_str_list(r.get("linked_gap_ids"), "linked_gap_ids", 10, 80)})
                cited_refs.extend(refs)
            else:
                raise ReportInputError(f"recommendations[{idx}] must be string or object")
        content["recommendations"] = out
    if content.get("limitations"):
        content["limitations"] = content["limitations"] + ["Reports are evidence-bounded; unknown/unresolved conclusions remain valid."]
    return content, errors, warnings, attack_maps


# ---------------------------------------------------------------------------
# Deterministic evidence snapshot and modular section builders
# ---------------------------------------------------------------------------

def _md_cell(v, n=240):
    s = _s(v).replace("|", "\\|").replace("\n", " ").strip()
    return _short(s, n) if len(s) > n else s


def _md_table(headers, rows, *, max_cell=240):
    out = ["| " + " | ".join(_md_cell(h, 80) for h in headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows:
        out.append("| " + " | ".join(_md_cell(x, max_cell) for x in r) + " |")
    return "\n".join(out)


def _section_defang(v):
    try:
        from .exports import defang_indicator, normalize_indicator_type
        return defang_indicator(v, normalize_indicator_type(None, v))
    except Exception:
        return _s(v)


def _time_from_record(rec):
    if not isinstance(rec, dict):
        return ""
    ts = rec.get("timestamps")
    if isinstance(ts, dict):
        for k in ("event_time", "timestamp", "event_date", "observed_at", "start", "first_seen",
                  "published_at", "time", "date"):
            if ts.get(k):
                return _s(ts.get(k))
        for v in ts.values():
            if isinstance(v, (str, int, float)) and _s(v).strip():
                return _s(v)
    for k in ("event_time", "timestamp", "event_date", "observed_at", "start", "published_at", "date"):
        if rec.get(k):
            return _s(rec.get(k))
    return ""


def _snapshot(ws, content, mappings, indicators, detections):
    claims = _latest_claims(ws)
    reasoning = _latest_reasoning(ws)
    attribution = _latest_attribution(ws)
    obs = list((ws.data.get("observations") or {}).values())
    feats = list((ws.data.get("attribution_features") or {}).values())
    findings = list((ws.data.get("integrated_findings") or {}).values())
    timeline = []
    for xid, rec in _timeline_records(ws).items():
        if rec.get("kind") in ("timeline_event", None):
            timeline.append(rec)
    timeline.sort(key=lambda r: (_time_from_record(r) or "9999", _s(r.get("xsk_id"))))
    sources = list((ws.data.get("integration_sources") or {}).values())
    gaps = list(ws.data.get("gaps") or [])
    return {
        "claims": claims, "reasoning": reasoning, "attribution": attribution, "observations": obs,
        "features": feats, "findings": findings, "timeline": timeline, "sources": sources, "gaps": gaps,
        "indicators": indicators, "mappings": mappings, "detections": detections,
        "content": content,
        "claims_by_cat": {}, "counts": {
            "claims_valid": len(claims), "observations": len(obs), "evidence": len(ws.data.get("evidence") or {}),
            "features": len(feats), "integrated_findings": len(findings), "timeline_events": len(timeline),
            "indicators": len(indicators), "detections": len(detections), "attack_mappings": len(mappings),
            "gaps": len(gaps), "integration_sources": len(sources),
            "attribution_features": len(feats),
        },
    }


def _content_section_text(ctx, sid):
    parts = []
    narr = (ctx["content"].get("section_narratives") or {}).get(sid)
    if narr:
        parts.append(narr)
    afs = [f for f in (ctx["content"].get("analyst_findings") or []) if f.get("section") == sid]
    if afs:
        lines = []
        for f in afs:
            cite = ctx["ledger"].cite(f.get("evidence_refs") or [])
            lim = ("; Limitations: " + "; ".join(f.get("limitations") or [])) if f.get("limitations") else ""
            lines.append(f"- **[{f.get('classification')} / confidence {f.get('confidence')}]** {f.get('statement')}{(' ' + cite) if cite else ''}{lim}")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def _sec_executive(ctx):
    content = ctx["content"]
    ws, snap = ctx["ws"], ctx["snap"]
    refs = []
    if content.get("executive_summary"):
        txt = content["executive_summary"]
        refs = [r for r in (ctx.get("content_refs") or [])]
    else:
        paras = []
        reasoning, attr = snap["reasoning"], snap["attribution"]
        # Key assessment paragraph
        if reasoning:
            kjs = reasoning.get("key_judgments") or []
            if kjs:
                stmts = []
                for j in kjs[:3]:
                    cite = ctx["ledger"].cite(j.get("claim_ids") or [])
                    stmts.append(f"{j.get('statement')}{(' ' + cite) if cite else ''}")
                    refs.extend((j.get("claim_ids") or [])[:3])
                paras.append(" ".join(stmts) + f" The assessment confidence is {reasoning.get('confidence', {}).get('level', 'unassessed')}.")
            else:
                rs = _s(reasoning.get("analytical_question") or "the analytical question")
                paras.append(f"We assessed {rs} using structured reasoning. {reasoning.get('confidence', {}).get('rationale', '')} {ctx['ledger'].cite([reasoning.get('assessment_id')])}")
                refs.append(reasoning.get("assessment_id"))
        elif attr:
            ex = (attr.get("executive_attribution_assessment") or {}).get("summary") or "Attribution assessment recorded."
            positives = [s for s, sc in (attr.get("attribution_conclusions_by_scope") or {}).items()
                         if sc.get("conclusion_status") in ("assessed", "provisional", "source_reported_only")]
            para = ex
            if positives:
                para += f" Positive/provisional scopes: {', '.join(positives)}."
            paras.append(para + " " + ctx["ledger"].cite([attr.get("attribution_assessment_id")]))
            refs.extend([attr.get("attribution_assessment_id")] + [fid for sc in (attr.get("attribution_conclusions_by_scope") or {}).values()
                                                                   for fid in (sc.get("evidence_refs") or [])[:1]][:3])
        elif snap["claims"]:
            # Deterministically choose short, validated, objective-relevant claims for a readable fallback summary.
            stop = {"threat", "landscape", "report", "assessment", "intelligence", "investigation", "with",
                    "from", "that", "this", "past", "days", "over", "and", "the", "for"}
            obj_terms = {w for w in re.findall(r"[a-z0-9]{4,}", _s(ctx.get("objective")).lower()) if w not in stop}
            scored = []
            for idx, c in enumerate(snap["claims"]):
                text = _s(c.get("claim_text"))
                if not text or len(text) > 420:
                    continue
                flags = set(c.get("flags") or [])
                score = 0.0
                if c.get("confirmation_status") == "first_party_confirmed":
                    score += 2.0
                if _s(c.get("claim_type")) == "observation":
                    score += 1.0
                if c.get("source_reliability") in ("A", "B"):
                    score += 0.6
                if _s(c.get("information_credibility")) in ("1", "2") or c.get("information_credibility") in (1, 2):
                    score += 0.6
                if "single_source" not in flags and c.get("confirmation_status") in ("first_party_confirmed", "corroborated"):
                    score += 0.4
                if flags & {"unverified_reporting", "criminal_claim", "embedded_instruction", "prompt_injection"}:
                    score -= 4.0
                words = set(re.findall(r"[a-z0-9]{4,}", text.lower()))
                score += 1.5 * len(words & obj_terms)
                scored.append((score, -len(text), idx, c))
            picks = []
            for _, _, _, c in sorted(scored, key=lambda x: (x[0], x[1], -x[2]), reverse=True):
                if c.get("claim_id") not in [x.get("claim_id") for x in picks]:
                    picks.append(c)
                if len(picks) >= 3:
                    break
            if not picks:
                picks = snap["claims"][:3]
            bullets = []
            for c in picks:
                bullets.append(f"- {_short(c.get('claim_text'), 190)} {ctx['ledger'].cite([c.get('claim_id')])}".strip())
                refs.append(c.get("claim_id"))
            paras.append("Validated case evidence relevant to this objective includes:\n\n" + "\n".join(bullets))
        else:
            paras.append("No validated factual evidence or analytical assessment is recorded in the current workspace; no threat conclusion is asserted.")
        # Evidence breadth / gaps paragraph
        counts = snap["counts"]
        ev_bits = []
        if counts["claims_valid"] or counts["observations"] or counts["integrated_findings"]:
            ev_bits.append(f"{counts['claims_valid']} validated claim(s), {counts['observations']} observation(s), "
                           f"{counts['integrated_findings']} integrated technical/forensic finding(s) and {counts['indicators']} indicator record(s) are represented")
        if snap["timeline"]:
            ev_bits.append(f"{len(snap['timeline'])} timeline event(s) were available for chronology review")
        if ev_bits:
            cite = ctx["ledger"].cite((refs[:2] or ([snap["claims"][0]["claim_id"]] if snap["claims"] else [])))
            paras.append(("The supporting evidence base includes " + "; ".join(ev_bits) +
                          f". Unresolved gaps and capability limitations are listed in the gaps section and were not filled by assumption{(' ' + cite) if cite else ''}."))
        # capability / attribution caution paragraph
        blocked = [s for s in snap["sources"] if s.get("status") in ("blocked", "unavailable", "partial")]
        if blocked:
            names = ", ".join(f"{s.get('skill')} ({s.get('status')})" for s in blocked[:4])
            paras.append(f"Capability states remain explicit: {names}. Live Windows DFIR operations remain unavailable unless runtime connectivity is revalidated; fixture/workspace integration evidence is distinguished from live capability.")
        if attr and not attr.get("hermes_derived_attribution"):
            paras.append("Attribution conclusions are not forced; unknown or unresolved attribution remains a valid outcome.")
        txt = "\n\n".join(paras)
    extra = _content_section_text(ctx, "executive_summary")
    if extra:
        txt = (txt + "\n\n" + extra) if txt else extra
    return txt, "available" if (snap["claims"] or snap["reasoning"] or snap["attribution"] or content.get("executive_summary")) else "unavailable", \
        "" if (snap["claims"] or snap["reasoning"] or snap["attribution"] or content.get("executive_summary")) else "No validated evidence or structured summary available.", sorted(set(map(str, refs)))


def _sec_scope_methodology(ctx):
    ws, snap, content = ctx["ws"], ctx["snap"], ctx["content"]
    lines = []
    lines.append(f"- **Report profile:** `{ctx['profile']}` | **Audience:** {ctx['audience']} | **Style:** `{ctx['style']}`")
    lines.append(f"- **Objective:** {_short(ctx['objective'] or content.get('objective') or 'Not specified', 500)}")
    lines.append(f"- **Workspace:** `{ws.data.get('workspace_id')}` | **Case:** `{ws.data.get('case_id') or 'not set'}`")
    lines.append(f"- **Classification / handling:** {ctx['tlp']} | restrictions: {', '.join((ctx.get('handling') or {}).get('restrictions') or []) or 'none recorded'} | disclosure boundaries: {', '.join((ctx.get('handling') or {}).get('disclosure_boundaries') or []) or 'none recorded'}")
    counts = snap["counts"]
    lines.append("")
    lines.append("**Evidence inventory (current workspace snapshot)**")
    lines.append("")
    lines.append(_md_table(["Evidence category", "Records"], [
        ["Validated claims", counts["claims_valid"]], ["Observations", counts["observations"]],
        ["Evidence records", counts["evidence"]], ["Attribution features", counts["features"]],
        ["Integrated MARE/DFIR findings", counts["integrated_findings"]], ["Timeline events", counts["timeline_events"]],
        ["Indicators (all classes)", counts["indicators"]], ["Detection records", counts["detections"]],
        ["ATT&CK mappings", counts["attack_mappings"]], ["Recorded gaps", counts["gaps"]],
    ]))
    lines.append("")
    lines.append("**Methodology**")
    lines.append("")
    method_paras = [
        "Report assembly is deterministic: evidence is read from the existing case workspace without re-running acquisition, malware analysis or forensic processing. "
        "Material factual statements and judgments are linked to validated evidence references and rendered with a numbered citation ledger; original claim, evidence, feature, integration and artifact identifiers are preserved in the evidence references section.",
        "Evidence quality reuses Phase 5A atomic claims, Admiralty source-reliability/information-credibility grading, source independence/transmission-lineage analysis and deterministic validation. "
        "Analytical confidence and likelihood reuse Phase 5B structured reasoning without numerical probabilities; conflicting and unresolved findings are retained.",
        "Attribution content reuses Phase 7 scoped conclusions, Diamond Model events, competing hypotheses, deception assessment and source-reported versus Hermes-derived separation; no named actor is inferred from technical overlap alone.",
        "Detection and hunting content reuses installed validation capabilities where available (YARA, YARA-X, Sigma CLI, Chainsaw) and explicit validation states distinguish generated, syntax-validated, fixture-tested, manual-review and unavailable states. No rule was deployed and no production effectiveness is claimed.",
        "Professional presentation reuses `research-report-design` PDF rendering (Plus Jakarta Sans and JetBrains Mono when rendered) and `apt-report-writing` narrative conventions; Markdown and JSON remain the primary lightweight formats. Grounded citation numbering follows `grounded-citations` conventions.",
    ]
    for p in method_paras:
        lines.append(p + "\n")
    if content.get("methodology_notes"):
        lines.append("**Methodology notes supplied for this report**\n")
        for n in content["methodology_notes"]:
            lines.append(f"- {n}")
        lines.append("")
    # capability states
    states = []
    for sid, s in (ws.data.get("integration_sources") or {}).items():
        rt = s.get("runtime") or {}
        states.append([s.get("skill") or "unknown", s.get("status") or "unknown",
                       f"{len(s.get('limitations') or [])} limitation(s)",
                       _short(rt.get("live_capabilities") or rt.get("note") or "not recorded", 160)])
    for d in snap["detections"]:
        states.append([f"detection:{d.get('format')}", d.get("validation_status"),
                       "generated by Phase 8A", _short(d.get("validation_state_label"), 100)])
    if snap["sources"] or states:
        lines.append("**Capability states (partial, unavailable, blocked and generated)**\n")
        lines.append(_md_table(["Component", "State", "Detail", "Runtime / note"], states[:20]))
        lines.append("")
    for s in snap["sources"]:
        rt = s.get("runtime") or {}
        if "dfir" in _s(s.get("skill")).lower() and ("blocked" in _s(rt.get("live_capabilities")) or "unavailable" in _s(rt.get("live_capabilities"))):
            lines.append("> **Important limitation:** Live Windows DFIR PC operations are blocked/unavailable in this workspace run; DFIR evidence is fixture/workspace validated only until connectivity and authorization are revalidated.")
            lines.append("")
            break
    lines.append(f"Report generation used workspace snapshot evidence digest `{ctx['evidence_digest']}`. Scheduled re-execution is not part of report building.")
    txt = "\n".join(lines)
    extra = _content_section_text(ctx, "scope_methodology")
    if extra:
        txt += "\n\n" + extra
    return txt, "available", "", []


def _sec_key_judgments(ctx):
    content, snap = ctx["content"], ctx["snap"]
    lines, refs = [], []
    kjs = content.get("key_judgments") or []
    if kjs:
        rows = []
        for j in kjs:
            cite = ctx["ledger"].cite(j.get("evidence_refs") or [])
            rows.append([f"`{j.get('judgment_id')}`", j.get("statement"), j.get("statement_type"),
                         j.get("confidence"), j.get("likelihood"), cite, j.get("rationale") or "—",
                         "; ".join(j.get("limitations") or []) or "—"])
            refs.extend(j.get("evidence_refs") or [])
        lines.append(_md_table(["ID", "Judgment", "Type", "Confidence", "Likelihood", "Evidence", "Rationale", "Limitations"], rows, max_cell=220))
        lines.append("")
    elif snap["reasoning"] and (snap["reasoning"].get("key_judgments") or []):
        rows = []
        for idx, j in enumerate(snap["reasoning"].get("key_judgments") or []):
            cite = ctx["ledger"].cite(j.get("claim_ids") or [])
            rows.append([f"`{j.get('judgment_id') or ('j' + str(idx+1))}`", j.get("statement"),
                         j.get("statement_type"), j.get("confidence_level"), j.get("likelihood_level"),
                         cite, j.get("rationale") or "—", "; ".join(j.get("limitations") or []) or "—"])
            refs.extend(j.get("claim_ids") or [])
        lines.append(_md_table(["ID", "Analytical judgment", "Type", "Confidence", "Likelihood", "Evidence", "Rationale", "Limitations"], rows, max_cell=220))
        lines.append("")
    elif snap["claims"]:
        lines.append("Validated observed findings available for analytical review (no structured key judgments were supplied):")
        lines.append("")
        for c in snap["claims"][:8]:
            lines.append(f"- **[{c.get('claim_type') or 'claim'} / {c.get('validation_status')}]** {_short(c.get('claim_text'), 280)} {ctx['ledger'].cite([c.get('claim_id')])}")
            refs.append(c.get("claim_id"))
        lines.append("")
    else:
        lines.append("No key judgments or validated claims are available in the current workspace (state: unavailable/insufficient evidence).")
        lines.append("")
    extra = _content_section_text(ctx, "key_judgments")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available" if (kjs or (snap["reasoning"] and snap["reasoning"].get("key_judgments")) or snap["claims"]) else "unavailable", \
        "" if (kjs or snap["claims"]) else "No key judgments or validated claims available.", sorted(set(map(str, refs)))


def _sec_threat_overview(ctx):
    snap, content = ctx["snap"], ctx["content"]
    lines = []
    claims = snap["claims"]
    status_counts = {}
    for c in claims:
        status_counts[c.get("validation_status") or "unknown"] = status_counts.get(c.get("validation_status") or "unknown", 0) + 1
    lines.append(f"Current workspace evidence comprises {len(claims)} validated claim(s), {len(snap['observations'])} observation(s), "
                 f"{len(snap['features'])} attribution feature(s) and {len(snap['findings'])} integrated technical/forensic finding(s).")
    if status_counts:
        lines.append("")
        lines.append("**Claim validation status:** " + ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items())))
    lines.append("")
    if claims:
        rows, refs = [], []
        for c in claims[:10]:
            rows.append([_short(c.get("claim_text"), 220), c.get("claim_type") or "—",
                         c.get("evidence_basis") or "—", c.get("validation_status") or "—",
                         f"{(c.get('source') or {}).get('org') or 'unknown'} / {c.get('tlp') or 'TLP:UNKNOWN'}",
                         ctx["ledger"].cite([c.get("claim_id")])])
            refs.append(c.get("claim_id"))
        lines.append(_md_table(["Validated claim / observation", "Type", "Basis", "Validation", "Source / TLP", "Ref"], rows, max_cell=200))
        lines.append("")
    if snap["attribution"] and (snap["attribution"].get("observed_facts") or []):
        lines.append("**Observed facts from attribution feature extraction (selected)**")
        lines.append("")
        rows = []
        for f in (snap["attribution"].get("observed_facts") or [])[:10]:
            if isinstance(f, dict):
                rows.append([f.get("category") or "—", f.get("subtype") or "—", _short(f.get("value"), 160),
                             f.get("classification") or "—", ctx["ledger"].cite([f.get("feature_id")]) if f.get("feature_id") else "—"])
        if rows:
            lines.append(_md_table(["Category", "Subtype", "Observed value", "Classification", "Ref"], rows))
            lines.append("")
    if not claims and not snap["findings"]:
        lines.append("> **Evidence boundary:** No validated claim or integrated finding is available for a threat overview; no threat characterization is asserted.")
        lines.append("")
    extra = _content_section_text(ctx, "threat_overview")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available" if (claims or snap["findings"]) else "unavailable", \
        "" if (claims or snap["findings"]) else "No evidence available for threat overview.", []


def _sec_chronology(ctx):
    snap = ctx["snap"]
    lines = []
    rows = []
    for rec in snap["timeline"][:40]:
        t = _time_from_record(rec) or "unknown"
        rows.append([t, _short(rec.get("title") or rec.get("statement"), 160),
                     f"{rec.get('skill') or '—'} / {rec.get('original_id') or '—'}",
                     f"{rec.get('label') or '—'} / {rec.get('tlp') or 'TLP:UNKNOWN'} | {ctx['ledger'].cite([rec.get('xsk_id')])}"])
    if rows:
        lines.append(_md_table(["Time", "Event / record", "Source / original ID", "Label / TLP / ref"], rows, max_cell=170))
        lines.append("")
        if any((r[0] == "unknown") for r in rows):
            lines.append("> **Important limitation:** Some timeline records lack usable event timestamps; they are retained with explicit `unknown` time rather than assigned a fabricated time.")
            lines.append("")
    elif snap["attribution"] and snap["attribution"].get("diamond_model_events"):
        lines.append("No unified forensic timeline was ingested; attribution Diamond event boundaries are listed in the Diamond Model section.")
        for ev in snap["attribution"].get("diamond_model_events") or []:
            lines.append(f"- `{ev.get('event_id')}` {ev.get('label')} — boundary: {json.dumps(ev.get('event_boundary') or {}, ensure_ascii=False)[:240]}")
        lines.append("")
    else:
        lines.append("No chronology events are available in the current workspace (state: unavailable). Collection or timeline normalization gaps are recorded in the gaps section.")
        lines.append("")
    partial = any(s.get("status") == "partial" for s in snap["sources"] if "dfir" in _s(s.get("skill")).lower())
    extra = _content_section_text(ctx, "chronology")
    if extra:
        lines.append(extra)
    status = "partial" if partial and rows else ("available" if rows else "unavailable")
    return "\n".join(lines).strip(), status, "DFIR source partial" if partial else ("" if rows else "No timeline or event chronology available."), []


def _sec_technical_malware(ctx):
    snap = ctx["snap"]
    ws = ctx["ws"]
    lines, refs = [], []
    mal_feats = [f for f in snap["features"] if f.get("category") == "malware_code"]
    mare_findings = [f for f in snap["findings"] if f.get("source_skill") == "mare"]
    rows = []
    for f in mal_feats[:28]:
        er = f.get("evidence_refs") or {}
        rlist = [f["feature_id"]] + (er.get("claims") or [])[:2] + (er.get("cross_skill") or [])[:2]
        rows.append([_s(f.get("subtype")).replace("_", " ") or "—", _short(f.get("value"), 120),
                     f"{f.get('classification') or '—'} / {f.get('comparison_method') or '—'}",
                     ctx["ledger"].cite(rlist)])
        refs.extend(rlist[:2])
    if rows:
        lines.append(_md_table(["Feature subtype", "Observed technical value", "Class / method", "Ref"], rows, max_cell=130))
        lines.append("")
    hash_rows = []
    for f in mal_feats:
        if f.get("subtype") == "file_hash":
            hash_rows.append([f.get("value"), f.get("classification") or "observed", ctx["ledger"].cite([f["feature_id"]])])
    for ind in snap["indicators"]:
        if ind.get("type") in ("sha256", "md5", "sha1"):
            hash_rows.append([ind.get("value"), ind.get("export_class") or "raw_observation",
                              ctx["ledger"].cite(ind.get("evidence_refs") or [])])
    for xid, xrec in (ws.data.get("cross_skill_evidence") or {}).items():
        if isinstance(xrec, dict) and xrec.get("sha256"):
            hash_rows.append([xrec.get("sha256"), xrec.get("kind") or xrec.get("label") or "cross-skill artifact",
                              ctx["ledger"].cite([xid])])
    for f in snap["findings"]:
        for h in (f.get("artifact_sha256s") or [])[:4]:
            hash_rows.append([h, "integrated finding artifact",
                              ctx["ledger"].cite([f.get("finding_ref_id")] + (f.get("linked_claim_ids") or [])[:1])])
    if hash_rows:
        dedup_h = {}
        for row in hash_rows:
            dedup_h.setdefault(_s(row[0]).lower(), row)
        lines.append("**Observed file hashes (exact technical artifacts; not actor attribution)**")
        lines.append("")
        lines.append(_md_table(["SHA-256 / hash", "Classification", "Ref"], list(dedup_h.values())[:12], max_cell=140))
        lines.append("")
    if mal_feats:
        rels = [f for f in mal_feats if f.get("subtype") == "malware_stage_parent_child"]
        if rels:
            lines.append("**Recursive stage relationships**")
            lines.append("")
            for f in rels[:12]:
                lines.append(f"- {f.get('value')} {ctx['ledger'].cite([f.get('feature_id')])}")
            lines.append("")
    if mare_findings:
        lines.append("**MARE integrated technical findings (selected)**")
        lines.append("")
        rows = []
        for f in mare_findings[:12]:
            rows.append([_short(f.get("title") or f.get("statement"), 200), f.get("finding_label") or "—",
                         f.get("confidence") or "—", f.get("source_case_id") or "—",
                         ctx["ledger"].cite([f.get("finding_ref_id")] + (f.get("linked_claim_ids") or [])[:1])])
            refs.append(f.get("finding_ref_id"))
        lines.append(_md_table(["Integrated finding", "Label", "Confidence", "MARE case", "Ref"], rows, max_cell=220))
        lines.append("")
    for s in snap["sources"]:
        if "mare" in _s(s.get("skill")).lower():
            lim = ", ".join(s.get("limitations") or []) or "none recorded"
            lines.append(f"MARE source status is **{s.get('status')}** with counts {json.dumps(s.get('counts') or {}, ensure_ascii=False)} and limitations: {lim}.")
            lines.append("")
    if not mal_feats and not mare_findings and not hash_rows:
        lines.append("> **Evidence boundary:** No MARE workspace or malware technical feature evidence is present for technical malware analysis (state: unavailable/not ingested).")
        lines.append("")
        status = "unavailable"; reason = "No MARE/malware technical evidence available."
    else:
        status = "partial" if any(s.get("status") == "partial" for s in snap["sources"] if "mare" in _s(s.get("skill")).lower()) else "available"
        reason = ""
    extra = _content_section_text(ctx, "technical_malware_analysis")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), status, reason, sorted(set(map(str, refs)))


def _sec_forensic(ctx):
    snap = ctx["snap"]
    lines, refs = [], []
    dfir_sources = [s for s in snap["sources"] if "dfir" in _s(s.get("skill")).lower()]
    dfir_findings = [f for f in snap["findings"] if f.get("source_skill") == "dfir"]
    forensic_feats = [f for f in snap["features"] if f.get("category") == "ttp_operational" and
                      any(k in _s(f.get("activity_basis")) for k in ("observed", "forensic", "behavior", "source_reported"))]
    if dfir_findings:
        rows = []
        for f in dfir_findings[:20]:
            rows.append([_short(f.get("title") or f.get("statement"), 150),
                         f"{f.get('finding_label') or '—'} / {f.get('severity') or '—'} / {f.get('confidence') or '—'}",
                         f.get("original_status") or "—",
                         ctx["ledger"].cite([f.get("finding_ref_id")] + (f.get("linked_claim_ids") or [])[:1])])
            refs.append(f.get("finding_ref_id"))
        lines.append(_md_table(["Forensic finding", "Label / severity / confidence", "Original state", "Ref"], rows, max_cell=150))
        lines.append("")
    if forensic_feats:
        lines.append("**Procedure-level behavioral evidence (DFIR/MARE observed or source-reported)**")
        lines.append("")
        rows = []
        for f in forensic_feats[:18]:
            rows.append([_s(f.get("subtype")).replace("_", " ") or "—", _short(f.get("statement") or f.get("value"), 160),
                         f.get("activity_basis") or "—", ctx["ledger"].cite([f.get("feature_id")])])
            refs.append(f.get("feature_id"))
        lines.append(_md_table(["Subtype", "Procedure / behavior", "Activity basis", "Ref"], rows, max_cell=160))
        lines.append("")
    for s in dfir_sources:
        rt = s.get("runtime") or {}
        lines.append(f"DFIR source status is **{s.get('status')}** with counts {json.dumps(s.get('counts') or {}, ensure_ascii=False)}. "
                     f"Runtime: `{rt.get('windows_dfir_pc') or 'unknown'}` / `{rt.get('live_capabilities') or 'unknown'}`.")
        lines.append("")
    if dfir_sources and any("blocked" in _s((s.get("runtime") or {}).get("live_capabilities")) or
                            "unavailable" in _s((s.get("runtime") or {}).get("live_capabilities")) for s in dfir_sources):
        lines.append("> **Important limitation:** Live Windows DFIR PC execution is blocked/unavailable; only offline fixture/workspace DFIR evidence is included. No live forensic collection is claimed.")
        lines.append("")
    if not dfir_findings and not forensic_feats:
        lines.append("> **Evidence boundary:** No DFIR findings or procedure-level forensic evidence are present (state: unavailable/not ingested).")
        lines.append("")
        status = "unavailable"; reason = "No DFIR/forensic evidence available."
    else:
        status = "partial" if any(s.get("status") == "partial" for s in dfir_sources) else "available"
        reason = "DFIR source partial" if any(s.get("status") == "partial" for s in dfir_sources) else ""
    extra = _content_section_text(ctx, "forensic_findings")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), status, reason, sorted(set(filter(None, map(str, refs))))


def _sec_infrastructure(ctx):
    snap, content = ctx["snap"], ctx["content"]
    inds = snap["indicators"]
    infra_inds = [i for i in inds if i["type"] in ("domain", "ipv4", "ipv6", "url", "email")]
    if not infra_inds and _content_section_text(ctx, "infrastructure_analysis"):
        pass
    lines = []
    if infra_inds:
        lines.append(f"{len(infra_inds)} infrastructure indicator(s) are recorded across explicit export classes; "
                     "contextual and raw observations are not presented as confirmed malicious infrastructure.")
        lines.append("")
        rows = []
        for ind in infra_inds[:40]:
            rows.append([ind["defanged_value"], f"{ind['type']} / {ind['export_class']} / {ind.get('confidence') or 'unassessed'}",
                         f"{ind.get('valid_from') or '—'} / {ind.get('valid_until') or '—'} | {ind.get('tlp') or 'TLP:UNKNOWN'}",
                         ctx["ledger"].cite(ind.get("evidence_refs") or [])])
        lines.append(_md_table(["Indicator (defanged)", "Type / export class / confidence", "Validity / TLP", "Ref"], rows, max_cell=130))
        lines.append("")
        lines.append("Raw machine-readable indicator values are preserved in JSON/CSV/IOC exports with explicit export classes; human-readable values above are defanged.")
    else:
        lines.append("No infrastructure indicators are recorded in the current workspace (state: unavailable/no infrastructure evidence).")
    infra_feats = [f for f in snap["features"] if f.get("category") == "infrastructure_network"]
    if infra_feats:
        lines.append("")
        lines.append("**Infrastructure feature context (selected)**")
        lines.append("")
        rows = []
        for f in infra_feats[:16]:
            rows.append([_s(f.get("subtype")).replace("_", " ") or "—", _short(_section_defang(f.get("value")), 100), f.get("classification") or "—",
                         ctx["ledger"].cite([f.get("feature_id")] + (f.get("evidence_refs", {}).get("claims") or [])[:1])])
        lines.append(_md_table(["Subtype", "Context feature (defanged)", "Classification", "Ref"], rows, max_cell=110))
    lines.append("")
    lines.append("Shared hosting/CDN, reassignment, sinkholes, compromised infrastructure, public services and historical state remain explicit alternative explanations; infrastructure overlap alone is not treated as common operational control.")
    extra = _content_section_text(ctx, "infrastructure_analysis")
    if extra:
        lines.append("\n" + extra)
    status = "available" if infra_inds or infra_feats else "unavailable"
    return "\n".join(lines).strip(), status, "" if infra_inds or infra_feats else "No infrastructure evidence available.", []


def _sec_victimology(ctx):
    snap = ctx["snap"]
    vf = [f for f in snap["features"] if f.get("category") == "victim_temporal" and
          f.get("subtype") not in ("chronology_timestamp", "source_reported_campaign")]
    lines = []
    if vf:
        rows = []
        for f in vf[:25]:
            rows.append([f.get("subtype") or "—", _short(f.get("statement") or f.get("value"), 220),
                         f.get("classification") or "—", ctx["ledger"].cite([f.get("feature_id")])])
        lines.append(_md_table(["Subtype", "Targeting / victimology context", "Classification", "Ref"], rows))
        lines.append("")
        lines.append("> **Analytical assessment:** Victimology records describe observed targeting context only. They do not establish actor nationality, motivation or sponsorship; collection bias and visibility limits apply.")
    else:
        lines.append("No victimology, targeting or geographic/sector context features are recorded for this workspace (state: unavailable/not collected).")
    lines.append("")
    lines.append("Language artifacts, timestamps and hosting geography are treated as contextual observations and never converted into nationality, physical location, operator timezone or state-sponsorship claims.")
    extra = _content_section_text(ctx, "victimology_targeting")
    if extra:
        lines.append("\n" + extra)
    return "\n".join(lines).strip(), "available" if vf else "unavailable", "" if vf else "No victimology/targeting evidence available.", []


def _sec_actor_campaign(ctx):
    snap, content = ctx["snap"], ctx["content"]
    attr = snap["attribution"]
    lines, refs = [], []
    feats = [f for f in snap["features"] if f.get("subtype") in ("source_reported_actor", "observed_actor_label", "source_reported_campaign", "campaign", "malware_family", "tool")]
    if attr:
        src_entries = attr.get("source_reported_attribution") or []
        hermes = attr.get("hermes_derived_attribution") or []
        lines.append("**Source-reported labels (kept source-scoped, not Hermes-derived attribution)**")
        lines.append("")
        if src_entries:
            for e in src_entries[:15]:
                lines.append(f"- `{e.get('actor_label')}` — source: {e.get('source_org') or 'unknown'} "
                             f"{('(' + str(e.get('claim_id')) + ')') if e.get('claim_id') else ''} {ctx['ledger'].cite([e.get('claim_id') or e.get('candidate_id') or e.get('source_feature_id')])}".strip())
            lines.append("")
        else:
            lines.append("- No source-reported actor/campaign labels are recorded.")
            lines.append("")
        lines.append("**Hermes-derived conclusions (separate from source-reported labels)**")
        lines.append("")
        if hermes:
            for e in hermes[:15]:
                lines.append(f"- {e.get('scope')}: {e.get('conclusion_status')} — {e.get('actor_label') or e.get('candidate_id') or 'unnamed candidate'} "
                             f"(confidence {e.get('confidence')}) {ctx['ledger'].cite([e.get('candidate_id')] + (e.get('evidence_refs') or [])[:2])}")
                refs.extend((e.get("evidence_refs") or [])[:2])
            lines.append("")
        else:
            lines.append("- No Hermes-derived actor/campaign conclusion is asserted; unknown attribution remains valid.")
            lines.append("")
    if feats:
        lines.append("**Actor/campaign context features**")
        lines.append("")
        rows = []
        for f in feats[:18]:
            rows.append([f.get("subtype") or "—", _short(f.get("value"), 160), f.get("classification") or "—",
                         ctx["ledger"].cite([f.get("feature_id")] + (f.get("evidence_refs", {}).get("claims") or [])[:1])])
            refs.append(f.get("feature_id"))
        lines.append(_md_table(["Subtype", "Label/context (untrusted external data where source-reported)", "Classification", "Ref"], rows))
        lines.append("")
    if not attr and not feats:
        lines.append("No threat actor or campaign context evidence is recorded (state: unavailable/unresolved). No named actor is inferred from technical overlap alone.")
        lines.append("")
    else:
        lines.append("Vendor aliases are source-scoped relationships (exact/partial/overlapping/disputed/unknown) and are never treated as exact actor equivalence. Malware family, shared tooling or ATT&CK overlap alone does not establish actor identity.")
        lines.append("")
    extra = _content_section_text(ctx, "actor_campaign_context")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available" if attr or feats else "unavailable", "" if attr or feats else "No actor/campaign context available.", sorted(set(filter(None, map(str, refs))))


def _sec_attribution(ctx):
    snap = ctx["snap"]
    attr = snap["attribution"]
    lines, refs = [], []
    if not attr:
        lines.append("No accepted Phase 7 attribution assessment is present in the current workspace (state: unavailable/not performed). "
                     "No attribution conclusion is asserted from technical overlap, shared infrastructure, TLP or actor labels.")
        if snap["reasoning"] and snap["reasoning"].get("hypotheses"):
            lines.append("")
            lines.append("Phase 5B competing hypotheses available for context:")
            for h in snap["reasoning"].get("hypotheses") or []:
                lines.append(f"- `{h.get('hypothesis_id')}` [{h.get('hypothesis_type')}] {h.get('statement')}")
        extra = _content_section_text(ctx, "attribution_assessment")
        if extra:
            lines.append("\n" + extra)
        return "\n".join(lines).strip(), "unavailable", "No accepted attribution assessment; no conclusion fabricated.", []
    aid = attr.get("attribution_assessment_id")
    ex = (attr.get("executive_attribution_assessment") or {}).get("summary") or ""
    lines.append(f"**Assessment `{aid}` (version {attr.get('version')}, status {attr.get('validation_status')}, reasoning `{attr.get('reasoning_assessment_id')}`)** {ctx['ledger'].cite([aid])}")
    lines.append("")
    if ex:
        lines.append(f"> **Analytical assessment:** {ex}")
        lines.append("")
    rows = []
    for sid, sc in (attr.get("attribution_conclusions_by_scope") or {}).items():
        rows.append([_s(sid).replace("_", " "), f"{sc.get('conclusion_status')} / {sc.get('attribution_origin')}",
                     sc.get("actor_label") or sc.get("candidate_id") or "—", f"{sc.get('confidence')} / {sc.get('likelihood')}",
                     _short(sc.get("rationale"), 180) + " " + ctx["ledger"].cite([aid] + (sc.get("evidence_refs") or [])[:2])])
        refs.extend((sc.get("evidence_refs") or [])[:2])
    lines.append("**Attribution conclusions by scope**")
    lines.append("")
    lines.append(_md_table(["Scope", "Status / origin", "Candidate or label", "Confidence / likelihood", "Rationale"], rows, max_cell=190))
    lines.append("")
    if attr.get("competing_hypotheses"):
        lines.append("**Competing hypotheses**")
        lines.append("")
        rows = []
        hyp_class = {h.get("hypothesis_id"): h.get("hypothesis_class") for h in attr.get("competing_hypotheses") or []}
        for h in attr.get("competing_hypotheses") or []:
            rows.append([f"`{h.get('hypothesis_id')}`", h.get("hypothesis_class") or hyp_class.get(h.get("hypothesis_id")) or "—",
                         _short(h.get("statement"), 240), h.get("status") or "—", _short(h.get("rationale"), 200)])
        lines.append(_md_table(["ID", "Class", "Hypothesis", "Status", "Rationale"], rows))
        lines.append("")
    if attr.get("key_assumptions"):
        lines.append("**Key assumptions**")
        lines.append("")
        for a in attr.get("key_assumptions") or []:
            lines.append(f"- `{a.get('assumption_id')}` [{a.get('status')}, impact {a.get('impact')}] {a.get('statement')}")
        lines.append("")
    if attr.get("alternative_explanations"):
        lines.append("**Alternative explanations retained**")
        lines.append("")
        for x in attr.get("alternative_explanations") or []:
            lines.append(f"- {x}")
        lines.append("")
    dec = attr.get("deception_assessment") or {}
    if dec:
        lines.append(f"**Deception assessment:** risk **{dec.get('risk')}** — {dec.get('rationale', '')}")
        if dec.get("indicators"):
            lines.append("Indicators: " + "; ".join(dec.get("indicators") or []))
        lines.append("")
    lines.append("**Source-reported versus Hermes-derived attribution**")
    lines.append("")
    srcs = attr.get("source_reported_attribution") or []
    herm = attr.get("hermes_derived_attribution") or []
    if srcs:
        for e in srcs[:15]:
            lines.append(f"- Source-reported: `{e.get('actor_label')}` via {e.get('source_org') or 'unknown source'} {ctx['ledger'].cite([e.get('claim_id') or e.get('source_feature_id')])}".strip())
    else:
        lines.append("- Source-reported: none recorded.")
    if herm:
        for e in herm[:15]:
            lines.append(f"- Hermes-derived: {e.get('scope')} = {e.get('conclusion_status')} ({e.get('actor_label') or e.get('candidate_id')}) "
                         f"{ctx['ledger'].cite([e.get('candidate_id')]).strip()}".strip())
    else:
        lines.append("- Hermes-derived: none; unknown/unresolved conclusions preserved.")
    lines.append("")
    if attr.get("validation_warnings") or attr.get("limitations"):
        lines.append("**Assessment limitations / warnings**")
        lines.append("")
        for w in (attr.get("validation_warnings") or [])[:10]:
            lines.append(f"- Warning: {w if isinstance(w, str) else w.get('code')}")
        for l in (attr.get("limitations") or [])[:10]:
            lines.append(f"- {l}")
        lines.append("")
    extra = _content_section_text(ctx, "attribution_assessment")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available", "", sorted(set(filter(None, map(str, refs))))


def _sec_diamond(ctx):
    snap = ctx["snap"]
    events = (snap["attribution"] or {}).get("diamond_model_events") or []
    if not events:
        extra = _content_section_text(ctx, "diamond_model")
        txt = "No Diamond Model events are recorded (state: unavailable/not assessed). No adversary, capability, infrastructure or victim vertex is fabricated."
        if extra:
            txt += "\n\n" + extra
        return txt, "unavailable", "No Diamond Model events recorded.", []
    lines, refs = [], []
    lines.append("Diamond Model events preserve adversary, capability, infrastructure and victim vertices with explicit unknown preservation; relationships require provenance and are never inferred from co-occurrence.")
    lines.append("")
    for ev in events[:10]:
        lines.append(f"### Event `{ev.get('event_id')}` — {ev.get('label')}")
        lines.append("")
        lines.append(f"Event boundary: {json.dumps(ev.get('event_boundary') or {}, ensure_ascii=False)[:400]} {ctx['ledger'].cite([ev.get('event_id')])}")
        lines.append("")
        rows = []
        for v in ("adversary", "capability", "infrastructure", "victim"):
            vv = (ev.get("diamond_model") or {}).get(v, {})
            rows.append([v, f"{vv.get('status') or 'unknown'} / unknown_preserved={vv.get('unknown_preserved')}",
                         _short(", ".join(map(str, vv.get("values") or [])) or "—", 140),
                         f"{vv.get('confidence') or 'unassessed'} | " + ctx["ledger"].cite((vv.get("feature_ids") or []) + (vv.get("claim_ids") or [])[:1])])
            refs.extend((vv.get("feature_ids") or [])[:1])
        lines.append(_md_table(["Vertex", "Status", "Values", "Confidence / ref"], rows, max_cell=140))
        lines.append("")
        rels = ev.get("relationships") or []
        if rels:
            rows = []
            for rel in rels[:15]:
                rows.append([f"{rel.get('source_vertex')} -> {rel.get('target_vertex')}", rel.get("relation"),
                             rel.get("confidence") or "—",
                             _short(rel.get("interpretation"), 140) + " " + ctx["ledger"].cite((rel.get("feature_ids") or [])[:2] + (rel.get("claim_ids") or [])[:1])])
            lines.append(_md_table(["Edge", "Relationship", "Confidence", "Interpretation / ref"], rows, max_cell=160))
            lines.append("")
        # Print-native simple Mermaid relationship diagram (safe text labels only).
        def node_label(v, vv):
            vals = ", ".join(map(str, (vv.get("values") or [])[:2]))
            return f"{v}: {vv.get('status', 'unknown')}" + (f" ({_short(_section_defang(vals), 60)})" if vals else "")
        dverts = ev.get("diamond_model") or {}
        lines.append("```mermaid")
        lines.append("flowchart LR")
        for i, v in enumerate(("adversary", "capability", "infrastructure", "victim")):
            vv = dverts.get(v) or {}
            lbl = node_label(v, vv).replace('"', "'")
            lines.append(f'  N{i}["{lbl}"]')
        vmap = {v: f"N{i}" for i, v in enumerate(("adversary", "capability", "infrastructure", "victim"))}
        for rel in rels[:10]:
            sv, tv = vmap.get(rel.get("source_vertex")), vmap.get(rel.get("target_vertex"))
            if sv and tv:
                lines.append(f'  {sv} -->|"{_short(_s(rel.get("relation") or "associated_with").replace(chr(34), "'"), 40)}"| {tv}')
        if not rels:
            for a, b in (("adversary", "capability"), ("capability", "infrastructure"), ("infrastructure", "victim")):
                lines.append(f"  {vmap[a]} -.-> {vmap[b]}")
        lines.append("```")
        lines.append("")
    extra = _content_section_text(ctx, "diamond_model")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available", "", sorted(set(refs))


def _sec_attack(ctx):
    snap, content = ctx["snap"], ctx["content"]
    maps = snap["mappings"]
    lines, refs = [], []
    if maps:
        rows = []
        for m in maps[:60]:
            cite = ctx["ledger"].cite((m.get("evidence_refs") or [])[:2])
            rows.append([f"{m.get('technique_id')} / {m.get('domain') or 'enterprise'}", _short(m.get("procedure"), 160),
                         f"{m.get('activity_basis') or '—'} / {m.get('confidence') or '—'}",
                         f"{m.get('status') or '—'} / lookup {m.get('lookup_status') or '—'} | {cite}"])
            refs.extend((m.get("evidence_refs") or [])[:1])
        lines.append(_md_table(["Technique / domain", "Procedure-level evidence", "Basis / confidence", "Validation / ref"], rows, max_cell=160))
        lines.append("")
        lines.append("Mapping rationale, detection opportunities and telemetry requirements are preserved in the structured report JSON and workspace attack mappings. Mappings are not inferred from malware family or actor association alone.")
        lines.append("")
        lines.append("> **Important limitation:** Offline ATT&CK validation checks identifier syntax and a curated deprecated/revoked subset; on-demand MITRE lookup is required for current deprecation status when offline verification is unavailable.")
        lines.append("")
    else:
        lines.append("No validated ATT&CK mappings are recorded (state: unavailable). Techniques are not inferred solely from malware family or actor associations.")
        if [f for f in snap["features"] if f.get("subtype") == "attack_technique"]:
            lines.append("")
            lines.append("Observed technique features exist but require mapping validation and procedure rationale before inclusion: " +
                         ", ".join(ctx["ledger"].cite([f.get("feature_id")]) for f in snap["features"] if f.get("subtype") == "attack_technique")[:500])
        lines.append("")
    extra = _content_section_text(ctx, "mitre_attack_mapping")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available" if maps else "unavailable", "" if maps else "No validated ATT&CK mappings available.", sorted(set(refs))


def _sec_indicators(ctx):
    snap = ctx["snap"]
    inds = snap["indicators"]
    lines = []
    if not inds:
        lines.append("No indicators are recorded in the current workspace (state: none exported). Observed infrastructure or hashes are not auto-labeled malicious.")
        extra = _content_section_text(ctx, "indicators")
        if extra:
            lines.append("\n" + extra)
        return "\n".join(lines).strip(), "unavailable", "No indicators recorded.", []
    counts = {c: sum(1 for i in inds if i["export_class"] == c) for c in INDICATOR_CLASSES}
    lines.append("**Indicator export classes:** " + ", ".join(f"`{k}`={v}" for k, v in counts.items()))
    lines.append("")
    rows = []
    for ind in inds[:80]:
        rows.append([ind["defanged_value"], f"{ind['type']} / {ind['export_class']}",
                     f"{ind.get('confidence') or 'unassessed'} | {ind.get('tlp') or 'TLP:UNKNOWN'} | validity {ind.get('valid_from') or '—'} to {ind.get('valid_until') or '—'}",
                     ctx["ledger"].cite(ind.get("evidence_refs") or [])])
    lines.append(_md_table(["Indicator (defanged)", "Type / export class", "Confidence / TLP / validity", "Ref"], rows, max_cell=140))
    lines.append("")
    lines.append("Human-readable indicators are defanged. Raw machine-readable values are preserved in the JSON/CSV/IOC/STIX/MISP exports with the same export class fields; contextual infrastructure and raw observations are not automatically malicious indicators.")
    extra = _content_section_text(ctx, "indicators")
    if extra:
        lines.append("\n" + extra)
    return "\n".join(lines).strip(), "available", "", sorted({r for i in inds for r in (i.get("evidence_refs") or [])})[:20]


def _sec_detection(ctx):
    snap = ctx["snap"]
    dets = snap["detections"]
    lines, refs = [], []
    if not dets:
        lines.append("No detection or hunting content was generated for this report (state: unavailable/not requested). Detection formats are generated only when evidence, telemetry and requirements support them.")
        extra = _content_section_text(ctx, "detection_hunting")
        if extra:
            lines.append("\n" + extra)
        return "\n".join(lines).strip(), "unavailable", "No detections generated.", []
    rows = []
    for d in dets[:20]:
        rows.append([f"{d.get('name')} ({d.get('format')})", _short(d.get("targeted_behavior"), 150),
                     ", ".join(d.get("attack_mappings") or []),
                     f"{d.get('validation_status')} | " + _short(", ".join(d.get("telemetry") or []), 110)])
        refs.extend((d.get("evidence_refs") or [])[:2])
    lines.append(_md_table(["Detection / format", "Targeted behavior", "ATT&CK", "Validation / telemetry"], rows, max_cell=160))
    lines.append("")
    states = {}
    for d in dets:
        states[d.get("validation_status")] = states.get(d.get("validation_status"), 0) + 1
    lines.append("**Validation states:** " + ", ".join(f"{VALIDATION_STATE_LABELS.get(k, k)} ({k})={v}" for k, v in states.items()))
    lines.append("")
    lines.append("Syntax or synthetic fixture validation is not evidence of operational effectiveness or production readiness. No detection was deployed and no SIEM/EDR configuration was modified.")
    lines.append("")
    for d in dets[:4]:
        lang = d.get("language") or "text"
        lines.append(f"### `{d.get('detection_id')}` — {d.get('name')} ({d.get('format_label') or d.get('format')})")
        lines.append("")
        lines.append(f"- Objective: {d.get('detection_objective')}")
        lines.append(f"- Validation: **{VALIDATION_STATE_LABELS.get(d.get('validation_status'), d.get('validation_status'))}** — method: {d.get('validation_method')}")
        lines.append(f"- Telemetry: {'; '.join(d.get('telemetry') or [])}")
        lines.append(f"- False positives: {'; '.join((d.get('potential_false_positives') or [])[:3])}")
        lines.append(f"- Limitations: {'; '.join((d.get('limitations') or [])[:3])}")
        lines.append(f"- Evidence refs: {ctx['ledger'].cite(d.get('evidence_refs') or [])}")
        lines.append("")
        rule_txt = _s(d.get("logic") or "")
        fence = "```"
        lines.append(f"{fence}{lang}")
        lines.append(rule_txt[:6000])
        lines.append(fence)
        lines.append("")
        lines.append("> **Detection consideration:** Rule/query text in this section is the operational machine artifact and retains exact technical values (including indicators where present); handle according to TLP and validate in the target environment before any use.")
        lines.append("")
    extra = _content_section_text(ctx, "detection_hunting")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "partial" if any(str(d.get("validation_status", "")).startswith(("generated", "validation_unavailable")) for d in dets) else "available", \
        "Some detections are generated/unvalidated or validation unavailable." if any(str(d.get("validation_status", "")).startswith(("generated", "validation_unavailable")) for d in dets) else "", \
        sorted(set(map(str, refs)))


def _sec_risk(ctx):
    content, snap = ctx["content"], ctx["snap"]
    lines = []
    risk = content.get("risk_implications") or []
    ops = content.get("operational_implications") or []
    for x in risk:
        lines.append(f"- **Risk implication:** {x}")
    for x in ops:
        lines.append(f"- **Operational implication:** {x}")
    if not risk and not ops:
        if snap["attribution"]:
            pos = [(s, sc) for s, sc in (snap["attribution"].get("attribution_conclusions_by_scope") or {}).items()
                   if sc.get("conclusion_status") in ("assessed", "provisional", "source_reported_only")]
            if pos:
                lines.append("Attribution scope conclusions with operational relevance (evidence-bounded; no actor equivalence implied):")
                for s, sc in pos:
                    lines.append(f"- {s}: {sc.get('conclusion_status')} ({sc.get('attribution_origin')}, confidence {sc.get('confidence')}) {ctx['ledger'].cite([snap['attribution'].get('attribution_assessment_id')])}")
            else:
                lines.append("No attribution or campaign scope is positively concluded; operational risk remains bounded to the validated technical findings and unresolved gaps in this report.")
        elif snap["claims"]:
            lines.append("Risk contextualization is limited to validated factual findings; no unverified impact, attribution or motivation is asserted.")
        else:
            lines.append("No risk implications are asserted because no validated evidence is recorded.")
    lines.append("")
    lines.append("Risk language is bounded by evidence confidence; no numerical probability or unsupported actor, motivation or state-sponsorship conclusion is implied.")
    extra = _content_section_text(ctx, "risk_implications")
    if extra:
        lines.append("\n" + extra)
    return "\n".join(lines).strip(), "available" if (risk or ops or snap["claims"] or snap["attribution"]) else "unavailable", "", []


def _sec_recommendations(ctx):
    content, snap = ctx["content"], ctx["snap"]
    lines = []
    recs = content.get("recommendations") or []
    if not recs:
        reasoning = snap["reasoning"] or {}
        for r in reasoning.get("follow_up_recommendations") or []:
            if isinstance(r, dict):
                recs.append({"action": r.get("action") or r.get("recommendation") or json.dumps(r, ensure_ascii=False),
                             "priority": r.get("priority") or "medium",
                             "rationale": r.get("rationale") or "", "evidence_refs": r.get("claim_ids") or [], "linked_gap_ids": []})
            else:
                recs.append({"action": _s(r), "priority": "medium", "rationale": "", "evidence_refs": [], "linked_gap_ids": []})
        for r in reasoning.get("recommendations") or []:
            if isinstance(r, str):
                recs.append({"action": r, "priority": "medium", "rationale": "", "evidence_refs": [], "linked_gap_ids": []})
            elif isinstance(r, dict):
                recs.append({"action": r.get("action") or r.get("recommendation") or r.get("statement") or "Review gap",
                             "priority": r.get("priority") or "medium", "rationale": r.get("rationale") or "",
                             "evidence_refs": r.get("claim_ids") or [], "linked_gap_ids": []})
        attr = snap["attribution"] or {}
        for r in attr.get("recommended_next_actions") or []:
            recs.append({"action": r.get("action") or r.get("recommendation") or _s(r),
                         "priority": r.get("priority") or "medium", "rationale": r.get("rationale") or "",
                         "evidence_refs": r.get("evidence_refs") or [], "linked_gap_ids": r.get("linked_gap_ids") or []})
    if recs:
        seen, uniq = set(), []
        for r in recs:
            a = _s(r.get("action")).strip()
            if a and a.lower() not in seen:
                seen.add(a.lower()); uniq.append(r)
        rows = []
        for r in uniq[:25]:
            cite = ctx["ledger"].cite((r.get("evidence_refs") or [])[:3])
            rows.append([r.get("priority") or "medium", r.get("action"), _short(r.get("rationale"), 220) or "—", cite])
        lines.append(_md_table(["Priority", "Recommended action", "Rationale", "Evidence refs"], rows, max_cell=260))
        lines.append("")
    else:
        lines.append("No specific recommendations were generated for this report. Preserve recorded gaps and limitations; collect independent corroborating evidence before expanding conclusions.")
        lines.append("")
    extra = _content_section_text(ctx, "recommendations")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available" if recs else "unavailable", "" if recs else "No structured recommendations available.", []


def _sec_gaps(ctx):
    content, snap = ctx["content"], ctx["snap"]
    lines = []
    if content.get("limitations"):
        lines.append("**Report limitations**")
        lines.append("")
        for l in content["limitations"]:
            lines.append(f"- {l}")
        lines.append("")
    if content.get("assumptions"):
        lines.append("**Assumptions**")
        lines.append("")
        for a in content["assumptions"]:
            lines.append(f"- {a}")
        lines.append("")
    if content.get("collection_recommendations"):
        lines.append("**Collection recommendations**")
        lines.append("")
        for x in content["collection_recommendations"]:
            lines.append(f"- {x}")
        lines.append("")
    attr = snap["attribution"] or {}
    reasoning = snap["reasoning"] or {}
    if attr.get("intelligence_gaps") or attr.get("collection_limitations"):
        lines.append("**Attribution intelligence gaps and collection limitations**")
        lines.append("")
        for g in attr.get("intelligence_gaps") or []:
            lines.append(f"- `{g.get('gap_id')}` [{g.get('gap_type')}/{g.get('priority')}] {g.get('description')}")
        for l in attr.get("collection_limitations") or []:
            lines.append(f"- {l}")
        lines.append("")
    if reasoning.get("limitations"):
        lines.append("**Reasoning limitations**")
        lines.append("")
        for l in reasoning.get("limitations") or []:
            lines.append(f"- {l if isinstance(l, str) else json.dumps(l, ensure_ascii=False)}")
        lines.append("")
    gaps = snap["gaps"]
    if gaps:
        by_src, by_type = {}, {}
        for g in gaps:
            if not isinstance(g, dict):
                continue
            sk = g.get("source") or g.get("skill") or "unknown"
            by_src[sk] = by_src.get(sk, 0) + 1
            ty = g.get("type") or g.get("gap_type") or "unknown"
            by_type[ty] = by_type.get(ty, 0) + 1
        lines.append(f"**Recorded workspace gaps:** {len(gaps)} total — by source: " +
                     ", ".join(f"{k}={v}" for k, v in sorted(by_src.items())) + "; by type: " +
                     ", ".join(f"{k}={v}" for k, v in sorted(by_type.items(), key=lambda kv: -kv[1])[:12]))
        lines.append("")
        gap_lines = []
        for g in gaps[:18]:
            if not isinstance(g, dict):
                continue
            src = _s(g.get("source") or g.get("skill") or "unknown").replace("_", " ")
            typ = _s(g.get("type") or g.get("gap_type") or "unknown").replace("_", " ")
            reason = _short(_redact(g.get("reason") or g.get("description") or "recorded gap"), 240)
            impact = _short(_redact(g.get("impact") or "not specified"), 100)
            gap_lines.append(f"- **{src} / {typ}** — {reason} *(impact: {impact})*")
        if gap_lines:
            lines.append("**Selected recorded gaps (full structured list preserved in the workspace and JSON export):**")
            lines.append("")
            lines.extend(gap_lines)
            lines.append("")
        lines.append("Gaps are preserved explicitly; budget exhaustion, missing providers, unavailable live DFIR runtime or unexecuted research are not treated as successful completion.")
        lines.append("")
    elif not content.get("limitations") and not attr.get("intelligence_gaps") and not reasoning.get("limitations"):
        lines.append("No structured gaps or limitations are recorded, but absence of evidence is not proof of benignness and unknown outcomes remain valid.")
        lines.append("")
    # Capability explicit states
    blocked = []
    for s in snap["sources"]:
        st = _s(s.get("status")).lower()
        if st in ("partial", "unavailable", "blocked", "failed", "manual"):
            blocked.append(f"{s.get('skill')}={st}")
    if blocked:
        lines.append("**Explicit integration capability states:** " + ", ".join(blocked))
        lines.append("")
    for d in snap["detections"]:
        if d.get("validation_status") not in ("fixture_tested", "syntax_validated", "environment_tested"):
            lines.append(f"- Detection validation limitation: `{d.get('detection_id')}` is {d.get('validation_status')} ({VALIDATION_STATE_LABELS.get(d.get('validation_status'), '')}).")
    if any(d.get("validation_status") not in ("fixture_tested", "syntax_validated", "environment_tested") for d in snap["detections"]):
        lines.append("")
    extra = _content_section_text(ctx, "gaps_limitations")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available", "", []


def _sec_confidence(ctx):
    snap = ctx["snap"]
    reasoning, attr = snap["reasoning"], snap["attribution"]
    lines = []
    if reasoning:
        conf = reasoning.get("confidence") or {}
        like = reasoning.get("likelihood") or {}
        lines.append(f"- **Reasoning confidence:** {conf.get('level') or 'unassessed'} — {conf.get('rationale') or 'No rationale recorded.'} {ctx['ledger'].cite([reasoning.get('assessment_id')])}")
        lines.append(f"- **Reasoning likelihood:** {like.get('level') or 'unassessed'} — {like.get('rationale') or 'No rationale recorded.'} {ctx['ledger'].cite([reasoning.get('assessment_id')])}")
        lines.append(f"- **Method profile:** {reasoning.get('method_profile') or '—'} | intelligence level: {reasoning.get('intelligence_level') or '—'}")
        lines.append("")
    if attr:
        lines.append(f"- **Attribution assessment confidence:** {(attr.get('confidence') or {}).get('level') or 'unassessed'} — {(attr.get('confidence') or {}).get('rationale') or ''} {ctx['ledger'].cite([attr.get('attribution_assessment_id')])}")
        lines.append(f"- **Attribution assessment likelihood:** {(attr.get('likelihood') or {}).get('level') or 'unassessed'} — {(attr.get('likelihood') or {}).get('rationale') or ''}")
        lines.append(f"- **Attribution validation status:** {attr.get('validation_status')} | version {attr.get('version')} | warnings: {len(attr.get('validation_warnings') or [])}")
        lines.append("")
    if ctx["content"].get("key_judgments"):
        lines.append("**Key judgment levels (bounded by assessment confidence)**")
        lines.append("")
        rows = [[j.get("judgment_id"), j.get("statement_type"), j.get("confidence"), j.get("likelihood"),
                 _short(j.get("rationale"), 240)] for j in ctx["content"]["key_judgments"]]
        lines.append(_md_table(["Judgment", "Type", "Confidence", "Likelihood", "Rationale"], rows))
        lines.append("")
    claims = snap["claims"]
    if claims:
        rels, creds, indep = {}, {}, 0
        for c in claims:
            a = c.get("admiralty") or {}
            r = a.get("source_reliability") or "unassessed"; i = a.get("information_credibility") or "unassessed"
            rels[str(r)] = rels.get(str(r), 0) + 1; creds[str(i)] = creds.get(str(i), 0) + 1
            if (c.get("corroboration") or {}).get("independent_primaries", 0) >= 2:
                indep += 1
        lines.append("**Source quality summary (Phase 5A claim grading)**")
        lines.append("")
        lines.append(f"- Admiralty source reliability distribution: " + ", ".join(f"{k}={v}" for k, v in sorted(rels.items())))
        lines.append(f"- Information credibility distribution: " + ", ".join(f"{k}={v}" for k, v in sorted(creds.items())))
        lines.append(f"- Claims with two or more independent primary sources: {indep} of {len(claims)}")
        lines.append("- Reliability, credibility, independence and transmission fidelity are assessed per claim; vendor reputation, detection counts or source popularity do not automatically raise credibility.")
        lines.append("")
    if not reasoning and not attr and not claims:
        lines.append("Confidence and likelihood are **unassessed** because no structured reasoning, attribution assessment or validated claim grading is available.")
        lines.append("")
    lines.append("Confidence and likelihood are separate qualitative judgments; no numerical probability, fixed additive evidence score or vendor-agreement proof is used.")
    extra = _content_section_text(ctx, "confidence_likelihood")
    if extra:
        lines.append("\n" + extra)
    return "\n".join(lines).strip(), "available" if (reasoning or attr or claims) else "unassessed", "", []


def _sec_evidence_refs(ctx):
    ws, snap, ledger = ctx["ws"], ctx["snap"], ctx["ledger"]
    lines = []
    lines.append(ledger.markdown_sources())
    lines.append("")
    lines.append("### Evidence and Claim Index")
    lines.append("")
    claims = snap["claims"][:30]
    if claims:
        rows = []
        for c in claims:
            adm = c.get("admiralty") or {}
            rows.append([f"Claim {c.get('claim_id')} / {c.get('validation_status') or '—'} | {ledger.cite([c.get('claim_id')])}",
                         _short(c.get("claim_text"), 150),
                         f"Admiralty {adm.get('source_reliability') or '?'}/{adm.get('information_credibility') or '?'} | {(c.get('source') or {}).get('org') or '—'} | {c.get('tlp') or 'TLP:UNKNOWN'}"])
        lines.append(_md_table(["Claim and citation", "Claim", "Quality / source / TLP"], rows, max_cell=150))
        lines.append("")
    hashes = []
    for f in snap["features"]:
        if f.get("subtype") == "file_hash":
            hashes.append([f.get("value"), f"attribution feature | {f.get('feature_id')} | {ctx['ledger'].cite([f.get('feature_id')])}"])
    for xsk_id, rec in (ws.data.get("cross_skill_evidence") or {}).items():
        if rec.get("sha256"):
            hashes.append([rec.get("sha256"), f"{rec.get('skill') or 'cross-skill'} artifact | {xsk_id} | {ctx['ledger'].cite([xsk_id])}"])
    if hashes:
        uniq, seen = [], set()
        for h in hashes:
            if h[0] and h[0].lower() not in seen:
                seen.add(h[0].lower()); uniq.append(h)
        lines.append("### Preserved Artifact Hashes")
        lines.append("")
        lines.append(_md_table(["SHA-256", "Origin | record | citation"], uniq[:30], max_cell=110))
        lines.append("")
    lines.append("### Reproducible Evidence Digest")
    lines.append("")
    lines.append(f"- Evidence digest: `{ctx['evidence_digest']}`")
    lines.append(f"- Content input digest: `{ctx['content_digest']}`")
    lines.append(f"- Source ledger entries: {len(ledger.entries)} | claim references: {len(claims)} | report revision: {ctx.get('version', 1)}")
    lines.append(f"- Original evidence IDs, artifact hashes, source URLs, excerpts, timestamps and provenance are preserved in the workspace and structured JSON export; report assembly does not copy or replace raw artifacts.")
    lines.append("")
    lines.append("### Report Revision History")
    lines.append("")
    hist = ctx.get("revision_history") or []
    if hist:
        lines.append(_md_table(["Version", "Status", "Updated", "Revision reason"],
                               [[h.get("version"), h.get("status"), h.get("updated_at") or "—", h.get("revision_reason") or "initial assessment"] for h in hist]))
    else:
        lines.append("- Version 1 (current revision).")
    lines.append("")
    extra = _content_section_text(ctx, "evidence_references")
    if extra:
        lines.append(extra)
    return "\n".join(lines).strip(), "available", "", []


SECTION_BUILDERS = {
    "executive_summary": _sec_executive, "scope_methodology": _sec_scope_methodology,
    "key_judgments": _sec_key_judgments, "threat_overview": _sec_threat_overview,
    "chronology": _sec_chronology, "technical_malware_analysis": _sec_technical_malware,
    "forensic_findings": _sec_forensic, "infrastructure_analysis": _sec_infrastructure,
    "victimology_targeting": _sec_victimology, "actor_campaign_context": _sec_actor_campaign,
    "attribution_assessment": _sec_attribution, "diamond_model": _sec_diamond,
    "mitre_attack_mapping": _sec_attack, "indicators": _sec_indicators,
    "detection_hunting": _sec_detection, "risk_implications": _sec_risk,
    "recommendations": _sec_recommendations, "gaps_limitations": _sec_gaps,
    "confidence_likelihood": _sec_confidence, "evidence_references": _sec_evidence_refs,
}


# ---------------------------------------------------------------------------
# Report build, validation, inspection, PDF rendering and export wrapper
# ---------------------------------------------------------------------------

def _report_rejection(ws, *, rid, version, title, errors, warnings, content_digest, input_digest, objective=""):
    _ensure_ws_containers(ws)
    rej = {"schema_version": REPORT_VALIDATION_SCHEMA, "rejection_id": "rrej_" + _hid({"rid": rid, "v": version, "errs": errors}, 14),
           "report_id": rid, "attempted_version": version, "at": utc_now(),
           "title": _short(title, 240), "objective": _short(objective, 400),
           "content_digest": content_digest, "input_digest": input_digest,
           "errors": errors, "warnings": warnings}
    ws.data["report_rejections"].append(rej)
    ws.data["report_rejections"] = ws.data["report_rejections"][-40:]
    ws.data["report_runs"].append({"at": utc_now(), "report_id": rid, "version": version, "accepted": False,
                                   "error_count": len(errors), "warning_count": len(warnings)})
    ws.data["report_runs"] = ws.data["report_runs"][-30:]
    return rej


def _select_sections(ws, snap, content, audience, profile, objective, requested_sections):
    if requested_sections:
        if isinstance(requested_sections, str):
            req = [x.strip().lower() for x in re.split(r"[,\s]+", requested_sections) if x.strip()]
        else:
            req = [str(x).lower() for x in requested_sections]
        unknown = [x for x in req if x not in SECTION_BY_ID]
        if unknown:
            raise ReportInputError(f"unknown report section(s): {', '.join(unknown)}")
        sel = [s for s in SECTION_DEFS if s["id"] in req]
    else:
        low = _s(objective).lower()
        def kw(sid):
            return any(k in low for k in SECTION_EVIDENCE_KEYWORDS.get(sid, ()))
        content_sids = set((content.get("section_narratives") or {}).keys()) | {f.get("section") for f in (content.get("analyst_findings") or [])}
        attr = snap["attribution"]
        has_malware = any(f.get("category") == "malware_code" for f in snap["features"]) or any(f.get("source_skill") == "mare" for f in snap["findings"])
        has_dfir = any(f.get("source_skill") == "dfir" for f in snap["findings"]) or any("dfir" in _s(s.get("skill")).lower() for s in snap["sources"])
        has_infra = any(i["type"] in ("domain", "ipv4", "ipv6", "url", "email") for i in snap["indicators"]) or any(f.get("category") == "infrastructure_network" for f in snap["features"])
        has_victim = any(f.get("category") == "victim_temporal" and f.get("subtype") not in ("chronology_timestamp", "source_reported_campaign") for f in snap["features"])
        has_actor = bool(attr or any(f.get("subtype") in ("source_reported_actor", "observed_actor_label", "source_reported_campaign", "malware_family", "tool") for f in snap["features"]) or (ws.data.get("attribution_candidates") or {}))
        has_ttps = any(f.get("category") == "ttp_operational" for f in snap["features"]) or has_dfir
        has_attack_tech = any(f.get("subtype") == "attack_technique" for f in snap["features"])
        applicants = {
            "threat_overview": bool(snap["claims"] or snap["observations"] or snap["findings"] or attr) or kw("threat_overview"),
            "chronology": bool(snap["timeline"] or (attr and attr.get("diamond_model_events"))) or kw("chronology"),
            "technical_malware_analysis": bool(has_malware) or kw("technical_malware_analysis") or profile == "malware_intelligence",
            "forensic_findings": bool(has_dfir or has_ttps and has_dfir) or kw("forensic_findings"),
            "infrastructure_analysis": bool(has_infra) or kw("infrastructure_analysis") or profile in ("ioc_infrastructure_investigation", "ransomware_phishing_cybercrime", "vulnerability_exploitation"),
            "victimology_targeting": bool(has_victim) or kw("victimology_targeting") or profile in ("geographic_sector_landscape", "ransomware_phishing_cybercrime"),
            "actor_campaign_context": bool(has_actor or attr) or kw("actor_campaign_context") or profile in ("attribution_assessment", "threat_actor_campaign", "ransomware_phishing_cybercrime"),
            "attribution_assessment": bool(attr) or kw("attribution_assessment") or profile == "attribution_assessment",
            "diamond_model": bool(attr and attr.get("diamond_model_events")) or "diamond" in low,
            "mitre_attack_mapping": bool(snap["mappings"] or has_attack_tech) or kw("mitre_attack_mapping") or profile in ("threat_hunting_detection", "malware_intelligence", "vulnerability_exploitation", "ransomware_phishing_cybercrime"),
            "indicators": bool(snap["indicators"]) or kw("indicators") or profile in ("ioc_infrastructure_investigation", "malware_intelligence", "ransomware_phishing_cybercrime", "vulnerability_exploitation"),
            "detection_hunting": bool(snap["detections"]) or kw("detection_hunting") or profile in ("threat_hunting_detection",),
            "risk_implications": bool(content.get("risk_implications") or content.get("operational_implications")) or audience in ("strategic", "operational") or kw("risk_implications") or profile in ("strategic_intelligence_brief", "ransomware_phishing_cybercrime", "vulnerability_exploitation"),
        }
        sel = []
        for sdef in SECTION_DEFS:
            sid = sdef["id"]
            content_forced = sid in content_sids
            if sdef.get("always"):
                sel.append(sdef); continue
            if audience not in sdef["audiences"] and not content_forced:
                continue
            if sid in applicants and not applicants[sid] and not content_forced:
                continue
            if sid not in applicants and sid not in content_sids:
                continue
            sel.append(sdef)
    # Always ensure required content narrative sections are present if not explicitly limited
    content_sids = set((content.get("section_narratives") or {}).keys()) | {f.get("section") for f in (content.get("analyst_findings") or [])}
    existing = {s["id"] for s in sel}
    for sdef in SECTION_DEFS:
        if sdef["id"] in content_sids and sdef["id"] not in existing:
            sel.append(sdef)
    sel.sort(key=lambda s: SECTION_IDS.index(s["id"]))
    return sel


def validate_report_record(ws, rec):
    errors, warnings = [], []
    for k in ("schema_version", "report_id", "version", "title", "objective", "audience", "report_type",
              "tlp", "sections", "markdown", "source_ledger", "evidence_digest", "validation_status"):
        if k not in rec:
            errors.append(f"report_field_missing:{k}")
    ledger_entries = rec.get("source_ledger") or []
    n_sources = len(ledger_entries)
    # Source ledger numbers contiguous and refs consistent
    for idx, e in enumerate(ledger_entries, 1):
        if e.get("number") != idx:
            errors.append(f"source_ledger_numbering_invalid:{idx}")
        if not e.get("org"):
            errors.append(f"source_ledger_org_missing:{idx}")
    # Citation numbering in all markdown/sections
    md = _s(rec.get("markdown"))
    for m in re.finditer(r"\[([0-9]{1,3})\]", md):
        n = int(m.group(1))
        if not (1 <= n <= n_sources):
            errors.append(f"citation_reference_not_found:{n}")
    for sec in rec.get("sections") or []:
        txt = _s(sec.get("content"))
        for m in re.finditer(r"\[([0-9]{1,3})\]", txt):
            n = int(m.group(1))
            if not (1 <= n <= n_sources):
                errors.append(f"section_citation_reference_not_found:{sec.get('section_id')}:{n}")
        if sec.get("section_id") == "evidence_references" and not txt.strip():
            errors.append("evidence_references_section_empty")
    # Dangling evidence IDs listed in record
    for ref in rec.get("evidence_refs") or []:
        # Report metadata refs must exist in workspace; ignore derived report/detection refs if explicitly report-scoped
        if _s(ref).startswith(("rpt_", "exp_", "rval_", "rrej_")):
            continue
        if not _ref_exists(ws, ref) and ref not in (ws.data.get("reports") or {}):
            errors.append(f"report_dangling_evidence_ref:{ref}")
    # TLP / handling
    ws_tlp = _strictest_tlp(ws)
    tlp = _valid_tlp(rec.get("tlp"))
    if not tlp:
        errors.append("report_tlp_invalid")
    elif TLP_RANK.get(tlp, -1) < TLP_RANK.get(ws_tlp, -1):
        errors.append(f"tlp_downgrade_blocked:report={tlp}:strictest={ws_tlp}")
    handling = rec.get("handling") or {}
    if tlp and handling.get("tlp") and handling.get("tlp") != tlp:
        errors.append("report_handling_tlp_mismatch")
    # Secret scan
    blob = md + "\n" + json.dumps({k: rec.get(k) for k in ("executive_summary", "key_judgments", "sections") if k in rec}, ensure_ascii=False, default=str)
    for m in re.finditer(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|session[_-]?token)\b\s*[:=]\s*([\"']?)([^\s\"',;]+)\2", blob):
        if m.group(3) != "***REDACTED***" and "REDACTED" not in m.group(3):
            errors.append("secret_detected_in_report")
            break
    if re.search(r"\bAKIA[0-9A-Z]{16}\b", blob):
        errors.append("secret_detected_in_report")
    # Confidence caps
    reasoning = _latest_reasoning(ws)
    attr = _latest_attribution(ws)
    conf_level = _s((rec.get("confidence") or {}).get("level") or "").lower()
    if conf_level not in CONFIDENCE_LEVELS:
        errors.append("report_confidence_invalid")
    base_cap = "moderate"
    if reasoning:
        base_cap = _s((reasoning.get("confidence") or {}).get("level") or "unassessed").lower()
    elif attr:
        base_cap = _s((attr.get("confidence") or {}).get("level") or "unassessed").lower()
    if conf_level in CONF_RANK and base_cap in CONF_RANK and CONF_RANK[conf_level] > CONF_RANK[base_cap]:
        errors.append(f"report_confidence_exceeds_assessment_cap:{conf_level}:{base_cap}")
    for j in rec.get("key_judgments") or []:
        lvl = _s(j.get("confidence") or "unassessed").lower()
        if lvl in CONF_RANK and conf_level in CONF_RANK and lvl != "unassessed" and CONF_RANK[lvl] > CONF_RANK[conf_level]:
            errors.append(f"key_judgment_confidence_exceeds_report_cap:{j.get('judgment_id')}:{lvl}:{conf_level}")
        if _s(j.get("statement_type")) == "observed":
            refs = j.get("evidence_refs") or []
            if not _has_direct_observation(ws, refs):
                errors.append(f"observed_statement_requires_direct_observation:{j.get('judgment_id')}")
        for r in j.get("evidence_refs") or []:
            if not _ref_exists(ws, r):
                errors.append(f"key_judgment_unknown_evidence_ref:{j.get('judgment_id')}:{r}")
    # Executive summary / key judgment semantic safeguards
    exec_refs = []
    for j in rec.get("key_judgments") or []:
        exec_refs.extend(j.get("evidence_refs") or [])
    text_fields = [("executive_summary", _s((rec.get("executive_summary") or {}).get("text") if isinstance(rec.get("executive_summary"), dict) else rec.get("executive_summary")), exec_refs)]
    for j in rec.get("key_judgments") or []:
        text_fields.append((f"key_judgment:{j.get('judgment_id')}", _s(j.get("statement")) + " " + _s(j.get("rationale")), j.get("evidence_refs") or []))
    for fld, txt, refs in text_fields:
        if not txt:
            continue
        before = len(errors)
        _semantic_screen(ws, txt, refs, fld, errors)
        # avoid duplicate semantic errors already reported
        errors[before:] = list({(e.get("code"), e.get("message"), e.get("field")): e for e in errors[before:]}.values())
    # Section content from structured narratives/analyst findings is validated on build; auto exec/keys screened here.
    # Report type/audience checks
    if rec.get("audience") not in AUDIENCES:
        errors.append("report_audience_invalid")
    if rec.get("report_type") not in REPORT_STYLES:
        errors.append("report_type_invalid")
    # Detection snapshot validation state sanity
    for d in rec.get("detections") or []:
        if isinstance(d, dict) and d.get("validation_status") not in (
                "generated_unvalidated", "syntax_validated", "fixture_tested", "environment_tested",
                "manual_review_required", "validation_unavailable_or_blocked"):
            errors.append(f"report_detection_validation_state_invalid:{d.get('detection_id')}")
    # Deduplicate errors by code/message
    uniq, seen = [], set()
    for e in errors:
        if isinstance(e, str):
            key = e
            obj = {"code": e.split(":", 1)[0], "message": e}
        else:
            key = (e.get("code"), e.get("message"), e.get("field"))
            obj = e
        if key not in seen:
            seen.add(key); uniq.append(obj)
    norm_warnings = []
    for w in warnings:
        norm_warnings.append(w if isinstance(w, dict) else {"code": str(w), "message": str(w)})
    return {"schema_version": REPORT_VALIDATION_SCHEMA, "validated_at": utc_now(),
            "status": "invalid" if uniq else ("valid_with_warnings" if norm_warnings else "valid"),
            "errors": uniq, "warnings": norm_warnings,
            "checks": {"citation_ledger": any(x.get("code", "").startswith("citation") for x in uniq if isinstance(x, dict)) is False,
                       "evidence_reference_existence": not any(x.get("code", "").startswith("report_dangling") for x in uniq if isinstance(x, dict)),
                       "tlp_handling": not any(x.get("code", "").startswith(("tlp_", "report_handling")) for x in uniq if isinstance(x, dict)),
                       "secret_redaction": not any(x.get("code") == "secret_detected_in_report" for x in uniq if isinstance(x, dict)),
                       "confidence_caps": not any("confidence" in x.get("code", "") for x in uniq if isinstance(x, dict)),
                       "semantic_safeguards": not any(x.get("code") in ("unsupported_attribution_overstatement", "unsupported_state_sponsorship_statement",
                                                                         "criminal_or_unverified_claim_presented_as_confirmed",
                                                                         "confirmed_statement_requires_direct_validated_evidence") for x in uniq if isinstance(x, dict))},
            "counts": {"sections": len(rec.get("sections") or []), "sources": n_sources,
                       "evidence_refs": len(rec.get("evidence_refs") or []), "indicators": len(rec.get("indicators") or []),
                       "detections": len(rec.get("detections") or []), "attack_mappings": len(rec.get("attack_mappings") or [])}}


def build_report(ws, objective="", *, audience=None, intelligence_level=None, report_type=None,
                 title=None, subtitle=None, author=None, date=None, classification=None,
                 content_input=None, sections=None, report_id=None, revision_reason="",
                 include_detections=True, online_attack=False, content_digest_override=None) -> dict:
    _ensure_ws_containers(ws)
    if audience is not None and audience not in AUDIENCES:
        raise ReportInputError(f"audience must be one of {', '.join(AUDIENCES)}")
    if intelligence_level is not None and intelligence_level not in AUDIENCES:
        raise ReportInputError(f"intelligence_level must be one of {', '.join(AUDIENCES)}")
    if report_type is not None and report_type not in REPORT_STYLES:
        raise ReportInputError(f"report_type must be one of {', '.join(REPORT_STYLES)}")
    if content_input is not None and not isinstance(content_input, dict):
        raise ReportInputError("content input must be a JSON object")
    low = _s(objective).lower()
    profile = _infer_profile(ws, objective)
    ledger = CitationLedger(ws)
    content, errors, warnings, content_attack_maps = _normalize_content(ws, content_input, ledger, online_attack=online_attack)
    audience = audience or content.get("audience") or ("strategic" if intelligence_level == "strategic" else "operational")
    intelligence_level = intelligence_level or audience
    style = _infer_style(audience, profile, report_type or content.get("report_type"))
    objective = _short(_redact(objective or content.get("objective") or "Intelligence report assembled from existing workspace evidence"), 600)
    ws_tlp = _strictest_tlp(ws)
    requested_tlp = _valid_tlp(classification) if classification else content.get("classification")
    if classification and not requested_tlp:
        raise ReportInputError("classification must be a TLP marking")
    if requested_tlp and TLP_RANK.get(requested_tlp, -1) < TLP_RANK.get(ws_tlp, -1):
        errors.append({"code": "tlp_downgrade_blocked", "field": "classification",
                       "message": f"report classification {requested_tlp} is weaker than strictest workspace TLP {ws_tlp}"})
    tlp = requested_tlp or ws_tlp
    handling = copy.deepcopy(ws.data.get("handling") or {})
    handling.update({"tlp": tlp, "report_handling_basis": "workspace strictest TLP and report classification; restrictions preserved"})
    handling.setdefault("restrictions", [])
    handling.setdefault("disclosure_boundaries", [])
    title = _short(_redact(title or content.get("title") or f"Hermes TI {profile.replace('_', ' ')} report"), 180)
    subtitle = _short(_redact(subtitle or content.get("subtitle") or objective), 260)
    author = _short(_redact(author or content.get("author") or "Hermes TI"), 120)
    date = _short(_redact(date or content.get("date") or utc_now()[:10]), 60)
    notice = content.get("notice") or f"Classification {tlp}. Local intelligence product; no automatic external publication or deployment."
    # Indicators
    try:
        indicators, ind_counts, ind_errors, ind_warnings = compile_indicators(ws, content.get("indicator_classifications"))
    except ExportError as exc:
        raise ReportInputError(f"indicator class input error: {exc}")
    for e in ind_errors:
        e2 = dict(e); e2.setdefault("field", "indicator_classifications"); errors.append(e2)
    warnings.extend(ind_warnings)
    # Detections snapshot
    dets = _latest_detections(ws) if include_detections else []
    if content.get("indicator_classifications"):
        cited_icls = [r for x in content["indicator_classifications"] for r in (x.get("evidence_refs") or [])]
        for r in cited_icls[:30]:
            ledger.ensure_ref(r)
    # ATT&CK mappings: validated workspace mappings + content mappings + detection mapping summaries
    mappings = []
    seen_m = set()
    def add_map(m, prov):
        if not isinstance(m, dict):
            return
        key = m.get("mapping_id") or _hid(m, 14)
        if key in seen_m:
            return
        seen_m.add(key)
        m2 = copy.deepcopy(m)
        m2.setdefault("provenance", [{"source": prov}])
        m2.setdefault("status", "validated" if not m2.get("validation_errors") else "rejected")
        m2.setdefault("lookup_status", "validated")
        mappings.append(m2)
    for m in ws.data.get("attack_mappings") or []:
        if isinstance(m, dict) and not m.get("validation_errors"):
            add_map(m, "workspace_attack_mapping")
    for m in content_attack_maps:
        add_map(m, "structured_report_content")
    for d in dets:
        for ae in d.get("attack_validation") or []:
            if ae.get("status") == "validated":
                add_map({"mapping_id": f"amap_det_{_hid({'d': d.get('detection_id'), 't': ae.get('technique_id')}, 10)}",
                         "technique_id": ae.get("technique_id"), "domain": ae.get("domain") or "enterprise",
                         "tactic": "", "procedure": ae.get("procedure") or d.get("targeted_behavior"),
                         "mapping_rationale": ae.get("mapping_rationale"),
                         "evidence_refs": d.get("evidence_refs") or [], "activity_basis": ae.get("activity_basis"),
                         "confidence": ae.get("confidence"), "status": "validated",
                         "lookup_status": ae.get("lookup_status") or "validated",
                         "deprecated": ae.get("deprecated"), "revoked": ae.get("revoked"),
                         "detection_id": d.get("detection_id")}, "detection_mapping")
    # Confidence caps and report confidence
    reasoning, attr = _latest_reasoning(ws), _latest_attribution(ws)
    if reasoning:
        cap_level = _s((reasoning.get("confidence") or {}).get("level") or "unassessed").lower()
        base_conf_rationale = _s((reasoning.get("confidence") or {}).get("rationale") or "Derived from Phase 5B reasoning confidence.")
        base_like = reasoning.get("likelihood") or {"level": "unassessed", "rationale": "No likelihood assessment recorded."}
    elif attr:
        cap_level = _s((attr.get("confidence") or {}).get("level") or "unassessed").lower()
        base_conf_rationale = _s((attr.get("confidence") or {}).get("rationale") or "Derived from Phase 7 attribution confidence.")
        base_like = attr.get("likelihood") or {"level": "unassessed", "rationale": "No likelihood assessment recorded."}
    else:
        cap_level = "moderate"
        base_conf_rationale = "No structured reasoning or attribution assessment is present; confidence is conservatively bounded to low unless a structured assessment is later added."
        base_like = {"level": "unassessed", "rationale": "No structured likelihood assessment is present."}
    cap_level_effective = cap_level if cap_level in CONF_RANK else "low"
    report_conf_level = cap_level if (reasoning or attr) and cap_level in CONF_RANK else ("low" if (reasoning or attr or indicators or dets or _latest_claims(ws)) else "unassessed")
    if report_conf_level == "unassessed":
        report_conf_level = "low" if (indicators or dets or _latest_claims(ws)) else "unassessed"
    for j in content.get("key_judgments") or []:
        lvl = j.get("confidence") or "unassessed"
        if lvl in CONF_RANK and report_conf_level in CONF_RANK and lvl != "unassessed" and CONF_RANK[lvl] > CONF_RANK[report_conf_level]:
            errors.append({"code": "key_judgment_confidence_exceeds_report_cap", "field": f"key_judgments:{j.get('judgment_id')}",
                           "message": f"judgment confidence {lvl} exceeds assessment confidence cap {report_conf_level}"})
    # report id/version/revision
    rid = report_id or ("rpt_" + _hid({"workspace_id": ws.data.get("workspace_id"), "profile": profile,
                                       "title": _norm_title(title), "objective": _norm_title(objective)}, 14))
    prev = ws.data["reports"].get(rid)
    prior_history = list((ws.data["report_history"] or {}).get(rid) or [])
    version = (prev.get("version", 0) + 1) if prev else (max([h.get("version", 0) for h in prior_history] or [0]) + 1)
    revision_reason = _short(_redact(revision_reason or content.get("notes") if False else revision_reason or ""), 400)
    content_digest = content_digest_override or _hid({"content": content_input or {}, "objective": objective,
                                                      "audience": audience, "style": style, "tlp": tlp}, 32)
    input_digest = _hid({"content_digest": content_digest, "sections": sections, "include_detections": include_detections,
                         "report_id": rid}, 32)
    now = utc_now()
    if prev:
        if prev.get("content_digest") == content_digest and prev.get("input_digest") == input_digest:
            return {"accepted": True, "duplicate_revision_noop": True, "report_id": rid, "version": prev.get("version"),
                    "report": prev, "markdown": prev.get("markdown"), "errors": [], "warnings": []}
        if not revision_reason.strip():
            errors.append({"code": "revision_reason_required_for_revision", "field": "revision_reason",
                           "message": "A new revision of an accepted report requires revision_reason"})
    # build timeline & snapshot
    snap = _snapshot(ws, content, mappings, indicators, dets)
    evidence_digest = _hid({"claims": [c.get("claim_id") for c in snap["claims"][:200]],
                            "evidence": sorted((ws.data.get("evidence") or {}).keys())[:200],
                            "features": sorted((ws.data.get("attribution_features") or {}).keys())[:200],
                            "indicators": [i["indicator_id"] for i in indicators[:200]],
                            "detections": [d.get("detection_id") for d in dets],
                            "tlp": tlp, "report_profile": profile}, 32)
    try:
        selected_defs = _select_sections(ws, snap, content, audience, profile, objective, sections)
    except ReportInputError:
        raise
    history_for_ctx = prior_history + [{"version": version, "status": "current", "updated_at": now,
                                        "revision_reason": revision_reason or "initial assessment"}]
    ctx = {"ws": ws, "snap": snap, "content": content, "ledger": ledger, "audience": audience,
           "profile": profile, "style": style, "objective": objective, "tlp": tlp, "handling": handling,
           "evidence_digest": evidence_digest, "content_digest": content_digest, "version": version,
           "revision_history": history_for_ctx}
    # Build sections (citations may lazily extend ledger here, before source ledger generation)
    built = []
    all_refs = []
    for idx, sdef in enumerate(selected_defs, 1):
        sid = sdef["id"]
        builder = SECTION_BUILDERS[sid]
        try:
            txt, status, reason2, refs2 = builder(ctx)
        except Exception as exc:
            raise ReportInputError(f"section builder failed for {sid}: {type(exc).__name__}: {exc}")
        txt = _redact(txt or "")
        src_kind = "structured_content" if ((content.get("section_narratives") or {}).get(sid) or
                                            any(f.get("section") == sid for f in content.get("analyst_findings") or [])) else "deterministic"
        built.append({"section_id": sid, "title": sdef["title"], "order": idx, "status": status,
                      "status_reason": reason2 or "", "content": txt,
                      "evidence_refs": sorted(set(map(str, refs2 or []))),
                      "content_source": src_kind})
        all_refs.extend(refs2 or [])
    # Evidence refs section must reflect final ledger; if source ledger grew after evidence_references built, source section would miss entries.
    # Re-run evidence_references builder once after all other sections so ledger is complete.
    if any(s["section_id"] == "evidence_references" for s in built):
        idx = next(i for i, s in enumerate(built) if s["section_id"] == "evidence_references")
        txt, status, reason2, refs2 = _sec_evidence_refs(ctx)
        built[idx].update({"content": _redact(txt), "status": status, "status_reason": reason2,
                           "evidence_refs": sorted(set(map(str, refs2 or [])))})
    # Re-seed citation validation after ledger complete? Keep ledger source list now final.
    ledger_entries = copy.deepcopy(ledger.entries)
    # Validate citations in section contents against final ledger
    for sec in built:
        for m in re.finditer(r"\[([0-9]{1,3})\]", sec["content"]):
            if int(m.group(1)) > len(ledger_entries):
                errors.append({"code": "citation_reference_not_found", "field": f"section:{sec['section_id']}",
                               "message": f"[{m.group(1)}] outside source ledger"})
    # Key judgments normalized for record (auto if none)
    final_kjs = list(content.get("key_judgments") or [])
    if not final_kjs and snap["reasoning"]:
        for idx, j in enumerate(snap["reasoning"].get("key_judgments") or []):
            final_kjs.append({"judgment_id": j.get("judgment_id") or f"j{idx+1}", "statement": j.get("statement"),
                              "statement_type": j.get("statement_type") or "inferred",
                              "confidence": j.get("confidence_level") or "unassessed",
                              "likelihood": j.get("likelihood_level") or "unassessed",
                              "evidence_refs": j.get("claim_ids") or [], "rationale": j.get("rationale") or "",
                              "limitations": j.get("limitations") or []})
            all_refs.extend(j.get("claim_ids") or [])
    elif not final_kjs and snap["claims"]:
        for idx, c in enumerate(snap["claims"][:5]):
            stype = "observed" if _has_direct_observation(ws, [c.get("claim_id")]) else "derived"
            final_kjs.append({"judgment_id": f"f{idx+1}", "statement": c.get("claim_text"),
                              "statement_type": stype, "confidence": "low", "likelihood": "unassessed",
                              "evidence_refs": [c.get("claim_id")], "rationale": "Deterministic summary of validated claim; no analytical inflation.",
                              "limitations": list(c.get("limitations") or [])[:3] or ["Observed finding; not an analytical attribution conclusion."]})
            all_refs.append(c.get("claim_id"))
    # report metadata / markdown
    stats = []
    for label, val in (("Validated claims", snap["counts"]["claims_valid"]),
                       ("Integrated findings", snap["counts"]["integrated_findings"]),
                       ("Indicators", snap["counts"]["indicators"]),
                       ("Detections", snap["counts"]["detections"])):
        if val:
            stats.append({"label": label, "value": str(val)})
    report_meta = {"title": title, "subtitle": subtitle, "category": profile.replace("_", " ").title(),
                   "date": date, "classification": tlp, "author": author, "notice": notice,
                   "report_type": style}
    if stats:
        report_meta["stats"] = stats[:4]
    md_lines = ["```report-meta", json.dumps(report_meta, ensure_ascii=False, indent=2), "```", "",
                f"# {title}", "",
                f"> **Handling notice:** Classification **{tlp}**. Handling restrictions: {', '.join(handling.get('restrictions') or []) or 'none recorded'}; "
                f"disclosure boundaries: {', '.join(handling.get('disclosure_boundaries') or []) or 'none recorded'}. This report is local and is not automatically published or deployed.", ""]
    if content.get("notice"):
        md_lines += [f"> **Handling notice:** {content['notice']}", ""]
    for sec in built:
        md_lines.append(f"## {sec['order']}. {sec['title']}")
        md_lines.append("")
        if sec["status"] in ("unavailable", "partial", "unassessed"):
            md_lines.append(f"> **Important limitation:** Section state: **{sec['status']}**" + (f" — {sec['status_reason']}" if sec.get("status_reason") else "") + ".")
            md_lines.append("")
        md_lines.append(sec["content"])
        md_lines.append("")
    markdown = _redact("\n".join(md_lines).rstrip() + "\n")
    exec_sec = next((s for s in built if s["section_id"] == "executive_summary"), None)
    exec_text = exec_sec["content"] if exec_sec else ""
    evidence_refs_all = sorted(set(map(str, all_refs + [r for i in indicators for r in i.get("evidence_refs") or []] +
                                       [r for m in mappings for r in m.get("evidence_refs") or []] +
                                       [r for d in dets for r in d.get("evidence_refs") or []])))
    rec = {
        "schema_version": REPORT_SCHEMA, "report_id": rid, "version": version,
        "workspace_id": ws.data.get("workspace_id"), "case_id": ws.data.get("case_id"),
        "title": title, "subtitle": subtitle, "report_profile": profile, "objective": objective,
        "audience": audience, "intelligence_level": intelligence_level, "report_type": style,
        "author": author, "date": date, "notice": notice, "tlp": tlp,
        "classification": tlp, "handling": handling,
        "generated_at": now, "updated_at": now,
        "created_at": prev.get("created_at") if prev else now,
        "revision_reason": revision_reason or ("initial report" if not prev else ""),
        "sections": built, "section_ids": [s["section_id"] for s in built],
        "executive_summary": {"text": exec_text, "key_judgments_count": len(final_kjs)},
        "key_judgments": final_kjs,
        "indicators": indicators, "indicator_counts": ind_counts,
        "indicators_compiled_from_evidence": True,
        "attack_mappings": mappings,
        "detections": dets,
        "detections_summary": inspect_detections(ws, "summary") if dets else {"count": 0},
        "reasoning_assessment_id": (reasoning or {}).get("assessment_id"),
        "attribution_assessment_id": (attr or {}).get("attribution_assessment_id"),
        "confidence": {"level": report_conf_level, "rationale": base_conf_rationale,
                       "cap_level": cap_level_effective, "source": "Phase 5B/7" if (reasoning or attr) else "conservative baseline"},
        "likelihood": {"level": (base_like or {}).get("level") if (reasoning or attr) else "unassessed",
                       "rationale": (base_like or {}).get("rationale") if (reasoning or attr) else "No structured likelihood assessment present."},
        "evidence_references": {
            "source_ledger": ledger_entries,
            "evidence_refs": evidence_refs_all,
            "claims": [c.get("claim_id") for c in snap["claims"][:200]],
            "observations": sorted((ws.data.get("observations") or {}).keys())[:200],
            "features": sorted((ws.data.get("attribution_features") or {}).keys())[:250],
            "integrated_findings": sorted((ws.data.get("integrated_findings") or {}).keys())[:200],
            "detection_ids": [d.get("detection_id") for d in dets],
            "evidence_digest": evidence_digest,
        },
        "source_ledger": ledger_entries,
        "citations": {"style": "numbered grounded-citations [n] mapped mechanically to source_ledger",
                      "sources": len(ledger_entries), "urls": sorted({e.get("url") for e in ledger_entries if e.get("url")})},
        "evidence_refs": evidence_refs_all,
        "evidence_digest": evidence_digest, "content_digest": content_digest, "input_digest": input_digest,
        "evidential_boundaries": {
            "raw_evidence_preserved": True, "no_raw_artifacts_copied": True,
            "unavailable_partial_blocked_states_preserved": True,
            "source_reported_vs_hermes_derived_separated": True,
            "no_external_publication": True, "phase8b_deferred": True,
        },
        "metadata": report_meta,
        "limitations": list(content.get("limitations") or []),
        "markdown": markdown,
        "validation_status": "valid", "validation_errors": [], "validation_warnings": [],
        "validation_history": [], "revision_history": history_for_ctx,
        "status": "accepted", "export_ids": [], "render_record_ids": [],
    }
    vr = validate_report_record(ws, rec)
    errors.extend(vr["errors"])
    warnings.extend(vr["warnings"])
    # Add content-level warnings from secrets/source structure
    if content.get("classification") and classification and content.get("classification") != classification:
        warnings.append({"code": "content_classification_overridden", "message": "explicit classification argument overrides structured content"})
    # Re-validate once with normalized warnings/errors
    rec["validation_errors"] = errors
    rec["validation_warnings"] = warnings
    rec["validation_status"] = "valid_with_warnings" if warnings and not errors else ("valid" if not errors else "invalid")
    vr2 = validate_report_record(ws, rec)
    if errors:
        rej = _report_rejection(ws, rid=rid, version=version, title=title, errors=errors, warnings=warnings,
                                content_digest=content_digest, input_digest=input_digest, objective=objective)
        return {"accepted": False, "report_id": rid, "attempted_version": version, "rejection_id": rej["rejection_id"],
                "errors": errors, "warnings": warnings, "current_version": prev.get("version") if prev else None}
    # Accepted: build history
    history_prior = list(prior_history)
    if prev:
        old = copy.deepcopy(prev)
        old["status"] = "superseded"
        old["superseded_at"] = now
        old["superseded_by_version"] = version
        history_prior.append(old)
    history_prior = history_prior[-10:]
    rec["revision_history"] = [{"version": h.get("version"), "status": h.get("status"),
                                "updated_at": h.get("updated_at") or h.get("generated_at"),
                                "revision_reason": h.get("revision_reason")} for h in history_prior] + [
        {"version": version, "status": "accepted", "updated_at": now, "revision_reason": revision_reason or "initial report"}]
    # Refresh evidence_references revision history in section content? Markdown/evidence section has previous history + current; good.
    val_entry = {"schema_version": REPORT_VALIDATION_SCHEMA, "report_id": rid, "version": version,
                 "validated_at": now, "status": rec["validation_status"],
                 "errors": [], "warnings": warnings, "checks": vr2.get("checks"), "counts": vr2.get("counts")}
    rec["validation_history"] = [val_entry]
    ws.data["report_history"][rid] = history_prior
    ws.data["reports"][rid] = rec
    ws.data["report_runs"].append({"at": now, "report_id": rid, "version": version, "accepted": True,
                                   "warning_count": len(warnings), "tlp": tlp, "audience": audience,
                                   "style": style, "sections": len(built)})
    ws.data["report_runs"] = ws.data["report_runs"][-30:]
    ws.rebuild_indexes()
    return {"accepted": True, "report_id": rid, "version": version, "validation_status": rec["validation_status"],
            "report": rec, "markdown": markdown, "errors": [], "warnings": warnings}


def _norm_title(s):
    return re.sub(r"\s+", " ", _s(s).strip().casefold())


def validate_stored_report(ws, report_id=None):
    _ensure_ws_containers(ws)
    reps = ws.data.get("reports") or {}
    if report_id:
        rec = reps.get(report_id)
        if not rec:
            raise ReportInputError(f"unknown report_id: {report_id}")
    else:
        rec = list(reps.values())[-1] if reps else None
        if not rec:
            raise ReportInputError("no accepted report available to validate")
    vr = validate_report_record(ws, rec)
    entry = {"schema_version": REPORT_VALIDATION_SCHEMA, "report_id": rec["report_id"], "version": rec.get("version"),
             "validated_at": utc_now(), "status": vr["status"], "errors": vr["errors"],
             "warnings": vr["warnings"], "checks": vr["checks"], "counts": vr["counts"]}
    rec.setdefault("validation_history", []).append(entry)
    rec["validation_history"] = rec["validation_history"][-20:]
    rec["last_validated_at"] = entry["validated_at"]
    if vr["status"] == "invalid":
        rec["validation_status"] = "invalid"
        rec["validation_errors"] = vr["errors"]
    ws.data["report_runs"].append({"at": entry["validated_at"], "report_id": rec["report_id"],
                                   "version": rec.get("version"), "accepted": vr["status"] != "invalid",
                                   "validation_rerun": True, "error_count": len(vr["errors"])})
    ws.data["report_runs"] = ws.data["report_runs"][-30:]
    return {"ok": True, "report_id": rec["report_id"], "version": rec.get("version"), **vr}


def inspect_reports(ws, what="summary", id=None, *, markdown=False):
    _ensure_ws_containers(ws)
    what = (what or "summary").lower()
    reps = ws.data.get("reports") or {}
    if what == "summary":
        latest = list(reps.values())[-1] if reps else None
        return {"workspace_id": ws.data.get("workspace_id"), "case_id": ws.data.get("case_id"),
                "count": len(reps),
                "reports": [{"report_id": r.get("report_id"), "version": r.get("version"), "title": r.get("title"),
                             "audience": r.get("audience"), "report_type": r.get("report_type"),
                             "report_profile": r.get("report_profile"), "tlp": r.get("tlp"),
                             "validation_status": r.get("validation_status"), "updated_at": r.get("updated_at"),
                             "sections": len(r.get("sections") or []), "indicators": len(r.get("indicators") or []),
                             "detections": len(r.get("detections") or [])} for r in reps.values()],
                "latest_report_id": latest.get("report_id") if latest else None,
                "report_rejections": len(ws.data.get("report_rejections") or []),
                "report_exports": len(ws.data.get("report_exports") or {}),
                "report_render_runs": len(ws.data.get("report_render_runs") or []),
                "recent_runs": (ws.data.get("report_runs") or [])[-5:],
                "detections": inspect_detections(ws, "summary"),
                "attack_mappings": len(ws.data.get("attack_mappings") or []),
                "templates": {"sections": SECTION_DEFS, "audiences": list(AUDIENCES), "profiles": list(REPORT_PROFILES),
                              "styles": list(REPORT_STYLES)}}
    if what == "reports":
        return {"reports": [{"report_id": r.get("report_id"), "version": r.get("version"), "title": r.get("title"),
                             "status": r.get("status"), "validation_status": r.get("validation_status"),
                             "updated_at": r.get("updated_at")} for r in reps.values()]}
    if what == "report":
        if id:
            rec = reps.get(id)
            if not rec:
                raise KeyError(f"unknown report id: {id}")
        else:
            rec = list(reps.values())[-1] if reps else None
            if not rec:
                raise KeyError("no accepted report available")
        out = {"report": rec, "history": (ws.data.get("report_history") or {}).get(rec.get("report_id")) or []}
        if markdown:
            out["markdown"] = rec.get("markdown") or ""
        return out
    if what == "revisions":
        if id:
            return {"report_id": id, "history": (ws.data.get("report_history") or {}).get(id) or [],
                    "rejections": [r for r in (ws.data.get("report_rejections") or []) if r.get("report_id") == id]}
        return {"history": ws.data.get("report_history") or {}, "rejections": ws.data.get("report_rejections") or []}
    if what == "rejections":
        return {"rejections": ws.data.get("report_rejections") or []}
    if what == "validation":
        rows = []
        for r in reps.values():
            rows.append({"report_id": r.get("report_id"), "version": r.get("version"), "status": r.get("validation_status"),
                         "last_validated_at": r.get("last_validated_at"),
                         "history": r.get("validation_history") or []})
        return {"validation": rows, "rejections": ws.data.get("report_rejections") or []}
    if what == "exports":
        return {"exports": list((ws.data.get("report_exports") or {}).values())}
    if what == "renders":
        return {"render_runs": ws.data.get("report_render_runs") or []}
    if what == "attack":
        return {"attack_mappings": ws.data.get("attack_mappings") or [],
                "attack_lookups": ws.data.get("attack_lookups") or {}}
    if what == "sources":
        if id:
            rec = reps.get(id)
            if not rec:
                raise KeyError(f"unknown report id: {id}")
            return {"sources": rec.get("source_ledger") or []}
        rec = list(reps.values())[-1] if reps else None
        return {"sources": (rec or {}).get("source_ledger") or []}
    if what == "detections":
        return inspect_detections(ws, "summary")
    raise KeyError(f"unknown report inspect target: {what}")


def store_attack_mappings(ws, maps, *, online=False):
    _ensure_ws_containers(ws)
    if isinstance(maps, dict):
        if "mappings" in maps:
            raw_list = maps.get("mappings")
        else:
            raw_list = [maps]
    elif isinstance(maps, list):
        raw_list = maps
    else:
        raise ReportInputError("attack mappings input must be a list or object")
    if not isinstance(raw_list, list) or len(raw_list) > 120:
        raise ReportInputError("attack mappings must be a list of <= 120 objects")
    lookups = {}
    ids = [_s(m.get("technique_id")).upper() for m in raw_list if isinstance(m, dict) and m.get("technique_id")]
    if ids:
        lookups = attack_lookup(ws, ids, online=online).get("lookups") or {}
    accepted, errors, warnings = [], [], []
    existing = {m.get("mapping_id"): m for m in (ws.data.get("attack_mappings") or []) if isinstance(m, dict)}
    for idx, m in enumerate(raw_list):
        try:
            rec, merrs, mwarns = validate_attack_mapping(ws, m, online=online, lookups=lookups)
        except DetectionInputError as exc:
            raise ReportInputError(f"attack_mappings[{idx}]: {exc}")
        if merrs:
            errors.extend([{"field": f"attack_mappings[{idx}]", **e} for e in merrs])
            warnings.extend(mwarns)
        else:
            accepted.append(rec)
            existing[rec["mapping_id"]] = rec
            warnings.extend(mwarns)
    ws.data["attack_mappings"] = list(existing.values())[-200:]
    return {"ok": not errors, "accepted": accepted, "accepted_count": len(accepted), "errors": errors,
            "warnings": sorted(set(map(str, warnings))), "lookups": lookups}


def _find_pdf_python():
    candidates = [sys.executable, "/usr/bin/python3"]
    import glob
    candidates += sorted(glob.glob("/root/.hermes/installs/*/environments/*/venv/bin/python3"))
    for py in dict.fromkeys(candidates):
        if not py or not Path(py).exists():
            continue
        try:
            r = subprocess.run([py, "-c", "import weasyprint"], capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                return py
        except Exception:
            continue
    return None


def render_report_pdf(ws, report_id=None, pdf_path=None, *, html_path=None, validate_pdf=False,
                      render_timeout=180):
    _ensure_ws_containers(ws)
    reps = ws.data.get("reports") or {}
    rec = reps.get(report_id) if report_id else (list(reps.values())[-1] if reps else None)
    if not rec:
        raise ReportInputError(f"unknown report_id: {report_id or '(none)'}")
    if not pdf_path:
        raise ReportInputError("pdf_path is required for PDF rendering")
    pdf = Path(pdf_path)
    pdf.parent.mkdir(parents=True, exist_ok=True)
    md_path = pdf.with_suffix(".md")
    md_path.write_text(rec.get("markdown") or "", encoding="utf-8")
    skill = Path("/root/.hermes/skills/research-report-design")
    render_script = skill / "scripts" / "render-report.py"
    validate_script = skill / "scripts" / "validate-report.py"
    run_id = "rrnd_" + _hid({"rid": rec.get("report_id"), "v": rec.get("version"), "at": utc_now()}, 12)
    result = {"schema_version": REPORT_RENDER_SCHEMA, "render_record_id": run_id, "report_id": rec.get("report_id"),
              "report_version": rec.get("version"), "at": utc_now(), "pdf_path": str(pdf), "markdown_path": str(md_path),
              "pdf_validation_status": "not_requested", "status": "unavailable"}
    if not render_script.exists():
        result["error"] = "research-report-design renderer not available"
        ws.data["report_render_runs"].append(result); return result
    py = _find_pdf_python()
    if not py:
        result["error"] = "existing PDF renderer interpreter with weasyprint not available"
        ws.data["report_render_runs"].append(result); return result
    args = [py, str(render_script), str(md_path), "-o", str(pdf), "--type", rec.get("report_type") or "report",
            "--author", rec.get("author") or "Hermes TI", "--classification", rec.get("tlp") or ""]
    if rec.get("report_type") == "executive-briefing":
        args.append("--no-toc")
    if html_path:
        args += ["--html", str(html_path)]
    r = subprocess.run(args, capture_output=True, text=True, timeout=render_timeout)
    result["renderer"] = {"script": str(render_script), "interpreter": py, "returncode": r.returncode,
                          "stderr": _redact((r.stderr or "")[-800:]), "stdout": _redact((r.stdout or "")[-400:])}
    if r.returncode != 0 or not pdf.exists():
        result["error"] = _redact((r.stderr or r.stdout or "render failed").strip())[-500:]
        ws.data["report_render_runs"].append(result)
        ws.data["report_render_runs"] = ws.data["report_render_runs"][-20:]
        return result
    result["status"] = "rendered"
    result["pdf_sha256"] = hashlib.sha256(pdf.read_bytes()).hexdigest()
    result["pdf_bytes"] = pdf.stat().st_size
    if validate_pdf:
        if not validate_script.exists():
            result["pdf_validation_status"] = "validation_unavailable"
        else:
            vargs = [py, str(validate_script), "--pdf", str(pdf), "--source", str(md_path)]
            if rec.get("report_type") == "executive-briefing":
                vargs.append("--no-toc")
            vr = subprocess.run(vargs, capture_output=True, text=True, timeout=180)
            result["pdf_validation_status"] = "valid" if vr.returncode == 0 else "invalid"
            result["pdf_validation"] = {"returncode": vr.returncode, "stdout": _redact((vr.stdout or "")[-1500:]),
                                        "stderr": _redact((vr.stderr or "")[-800:])}
    rec.setdefault("render_record_ids", []).append(run_id)
    rec["render_record_ids"] = rec["render_record_ids"][-8:]
    ws.data["report_render_runs"].append(result)
    ws.data["report_render_runs"] = ws.data["report_render_runs"][-20:]
    return result


def export_report_bundle(ws, report_id=None, out_dir=None, formats=None):
    _ensure_ws_containers(ws)
    reps = ws.data.get("reports") or {}
    rec = reps.get(report_id) if report_id else (list(reps.values())[-1] if reps else None)
    if not rec:
        raise ReportInputError(f"unknown report_id: {report_id or '(none)'}")
    if not out_dir:
        raise ReportInputError("out_dir is required for export")
    manifest = export_report(ws, rec, out_dir, formats=formats, markdown_text=rec.get("markdown"))
    rec.setdefault("export_ids", []).append(manifest["export_id"])
    rec["export_ids"] = rec["export_ids"][-12:]
    vr = validate_exports(manifest, out_dir)
    manifest["post_validation"] = vr
    return manifest
