"""Phase 8A — Intelligence exports: Markdown/JSON/CSV/IOC lists/STIX 2.1/MISP/ATT&CK Navigator/detection files.

No automatic publishing to external platforms/communities; machine-readable exports preserve the
classification of each indicator (confirmed_malicious, suspicious_observation, raw_observation,
contextual_infrastructure) and never equate observed/contextual infrastructure with maliciousness.
"""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .detection import DETECTION_FORMATS, DetectionInputError, _ref_pools, _strictest_tlp, _timeline_records
from .evidence import TLP_RANK
from .schemas import utc_now

EXPORT_SCHEMA = "hermes-ti.export-manifest/1.0"
INDICATOR_CLASSES = ("confirmed_malicious", "suspicious_observation", "raw_observation",
                     "contextual_infrastructure")
INDICATOR_CLASS_RANK = {k: i for i, k in enumerate(INDICATOR_CLASSES)}
INDICATOR_TYPE_ALIASES = {
    "ip": "ipv4", "ipv4": "ipv4", "ipv6": "ipv6", "domain": "domain", "hostname": "domain",
    "url": "url", "uri": "url", "md5": "md5", "sha1": "sha1", "sha256": "sha256",
    "email": "email", "cve": "cve", "file_path": "file_path", "filename": "file_path",
    "mutex": "mutex", "registry_key": "registry_key",
}
STIX_PATTERNS = {
    "domain": lambda v: f"[domain-name:value = '{_stix_escape(v)}']",
    "ipv4": lambda v: f"[ipv4-addr:value = '{_stix_escape(v)}']",
    "ipv6": lambda v: f"[ipv6-addr:value = '{_stix_escape(v)}']",
    "url": lambda v: f"[url:value = '{_stix_escape(v)}']",
    "md5": lambda v: f"[file:hashes.MD5 = '{_stix_escape(v.lower())}']",
    "sha1": lambda v: f"[file:hashes.'SHA-1' = '{_stix_escape(v.lower())}']",
    "sha256": lambda v: f"[file:hashes.'SHA-256' = '{_stix_escape(v.lower())}']",
    "email": lambda v: f"[email-addr:value = '{_stix_escape(v)}']",
    "cve": lambda v: f"[vulnerability:name = '{_stix_escape(v.upper())}']",
}
MISP_TYPE_MAP = {
    "domain": ("Network activity", "domain"), "ipv4": ("Network activity", "ip-dst"),
    "ipv6": ("Network activity", "ip-dst"), "url": ("Network activity", "url"),
    "md5": ("Payload delivery", "md5"), "sha1": ("Payload delivery", "sha1"),
    "sha256": ("Payload delivery", "sha256"), "email": ("Network activity", "email-src"),
    "cve": ("External analysis", "vulnerability"), "file_path": ("Artifacts dropped", "filename"),
}
STIX_TLP_MAP = {"TLP:CLEAR": "TLP:CLEAR", "TLP:GREEN": "TLP:GREEN", "TLP:AMBER": "TLP:AMBER",
                "TLP:AMBER+STRICT": "TLP:AMBER+STRICT", "TLP:RED": "TLP:RED", "TLP:UNKNOWN": "TLP:UNKNOWN"}
MISP_TLP_TAG = {"TLP:CLEAR": "tlp:clear", "TLP:GREEN": "tlp:green", "TLP:AMBER": "tlp:amber",
                "TLP:AMBER+STRICT": "tlp:amber", "TLP:RED": "tlp:red", "TLP:UNKNOWN": "tlp:unknown"}


class ExportError(ValueError):
    pass


def _s(v):
    return "" if v is None else str(v)


def _slug(text, maxlen=48):
    s = re.sub(r"[^A-Za-z0-9]+", "_", _s(text)).strip("_").lower()
    return (s or "detection")[:maxlen]


def _hid(obj, n=12):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


def _stix_escape(v):
    return _s(v).replace("\\", "\\\\").replace("'", "\\'")


def _defang_domain(v):
    return _s(v).replace(".", "[.]")


def _defang_url(v):
    s = _s(v)
    s = re.sub(r"(?i)^https?://", lambda m: "hxxp" + (m.group(0)[4] if m.group(0).lower().startswith("https") else "") + "://", s)
    # Replace dots only in authority/hostname portion.
    m = re.match(r"^(hxxps?://)([^/?#]+)(.*)$", s, re.I)
    if m:
        return m.group(1) + m.group(2).replace(".", "[.]") + m.group(3)
    return s.replace(".", "[.]")


def defang_indicator(value, itype):
    itype = INDICATOR_TYPE_ALIASES.get(itype, itype)
    v = _s(value)
    if itype in ("domain",):
        return _defang_domain(v)
    if itype == "url":
        return _defang_url(v)
    if itype == "ipv4":
        return v.replace(".", "[.]")
    if itype == "ipv6":
        return v
    if itype == "email":
        return v.replace("@", "[@]").replace(".", "[.]")
    return v


def normalize_indicator_type(itype, value=""):
    t = _s(itype).lower().strip()
    if t == "ip":
        t = "ipv6" if ":" in _s(value) else "ipv4"
    if t in INDICATOR_TYPE_ALIASES:
        return INDICATOR_TYPE_ALIASES[t]
    v = _s(value).strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "sha256"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "sha1"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "md5"
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", v, re.I):
        return "cve"
    if "@" in v and "." in v and " " not in v:
        return "email"
    if re.match(r"^(?:https?|hxxps?)://", v, re.I) or "/" in v and " " not in v and "." in v:
        return "url"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v):
        return "ipv4"
    if ":" in v and re.fullmatch(r"[0-9a-fA-F:]+", v):
        return "ipv6"
    if "." in v and " " not in v:
        return "domain"
    return "other"


def _iso(v):
    if not v:
        return None
    return _s(v)


def _norm_val(itype, v):
    v = _s(v).strip()
    if itype == "domain":
        return v.lower().rstrip(".")
    if itype in ("ipv4", "ipv6", "md5", "sha1", "sha256", "cve"):
        return v.lower()
    return v


def _support_confirmed(ws, refs):
    pools = _ref_pools(ws)
    for ref in refs or []:
        c = (pools.get("claims") or {}).get(ref)
        if c:
            if c.get("validation_status") == "invalid":
                continue
            if (c.get("source") or {}).get("type") in ("criminal", "darkweb", "unverified"):
                continue
            if c.get("claim_type") in ("criminal_claim",):
                continue
            if c.get("confirmation_status") == "first_party_confirmed" or \
                    any(x in (c.get("flags") or []) for x in ("confirmed_malicious", "verified_malicious_indicator")):
                return True
        o = (pools.get("observations") or {}).get(ref)
        if o and _s(o.get("verdict")).lower() in ("malicious", "confirmed_malicious", "known_malicious", "trojan", "ransomware", "backdoor", "stealer"):
            return True
        ioc = (pools.get("integration_iocs") or {}).get(ref)
        if ioc and _s(ioc.get("label")).lower() in ("confirmed_malicious", "malicious", "confirmed"):
            return True
        f = (pools.get("features") or {}).get(ref)
        if f and any(x in (f.get("flags") or []) for x in ("confirmed_malicious", "verified_malicious_indicator")):
            return True
    return False


def _indicator_record(itype, value, *, export_class, confidence="unassessed", source_reported=False,
                      evidence_refs=None, source_refs=None, origin="workspace_evidence", rationale="",
                      first_seen=None, last_seen=None, valid_from=None, valid_until=None, tlp="TLP:UNKNOWN",
                      handling=None, relationships=None):
    raw_value = _s(value).strip()
    norm = _norm_val(itype, raw_value)
    rec = {
        "schema_version": "hermes-ti.indicator/1.0",
        "indicator_id": "ind_" + _hid({"type": itype, "value": norm}, 14),
        "type": itype, "value": raw_value, "normalized_value": norm,
        "defanged_value": defang_indicator(raw_value, itype),
        "export_class": export_class, "classification": export_class,
        "confidence": confidence, "source_reported": bool(source_reported),
        "origin": origin, "rationale": _s(rationale)[:500],
        "evidence_refs": sorted(set(map(str, evidence_refs or []))),
        "source_refs": sorted(set(map(str, source_refs or []))),
        "first_seen": _iso(first_seen), "last_seen": _iso(last_seen),
        "valid_from": _iso(valid_from), "valid_until": _iso(valid_until),
        "tlp": tlp if tlp in TLP_RANK else "TLP:UNKNOWN",
        "handling": copy.deepcopy(handling or {}),
        "relationships": list(relationships or []),
    }
    return rec


def compile_indicators(ws, classifications=None, *, tlp_override=None):
    """Deterministically compile indicators from workspace evidence with explicit classification separation.

    classifications: list of strict analyst/LLM overrides:
      {type,value,export_class,rationale,evidence_refs,confidence?,source_reported?,
       valid_from?,valid_until?,first_seen?,last_seen?}
    """
    pools = _ref_pools(ws)
    errors, warnings = [], []
    by_key = {}
    def add(itype, value, export_class, refs, *, origin, rationale="", confidence="unassessed",
            source_reported=False, first_seen=None, last_seen=None, valid_from=None, valid_until=None,
            tlp=None, handling=None, explicit=False):
        itype = normalize_indicator_type(itype, value)
        value = _s(value).strip()
        if not value or itype == "other":
            return
        key = (itype, _norm_val(itype, value))
        refs = [r for r in refs or [] if r]
        rec_tlp = tlp or _strictest_tlp(ws, refs)
        if explicit:
            if key in by_key:
                old = by_key[key]
                old["export_class"] = export_class; old["classification"] = export_class
                old["confidence"] = confidence or "unassessed"; old["rationale"] = rationale[:500]
                old["evidence_refs"] = sorted(set(old["evidence_refs"] + refs))
                old["source_reported"] = bool(source_reported or old.get("source_reported"))
                old["tlp"] = rec_tlp
                for k, v in (("first_seen", first_seen), ("last_seen", last_seen), ("valid_from", valid_from), ("valid_until", valid_until)):
                    if v:
                        old[k] = _iso(v)
                old["explicit_override"] = True
            else:
                rec = _indicator_record(itype, value, export_class=export_class, confidence=confidence,
                                        source_reported=source_reported, evidence_refs=refs,
                                        origin="explicit_classification", rationale=rationale,
                                        first_seen=first_seen, last_seen=last_seen, valid_from=valid_from,
                                        valid_until=valid_until, tlp=rec_tlp,
                                        handling=handling or copy.deepcopy(ws.data.get("handling") or {}))
                rec["explicit_override"] = True
                by_key[key] = rec
            return
        if key in by_key:
            old = by_key[key]
            old["evidence_refs"] = sorted(set(old["evidence_refs"] + refs))
            old["source_refs"] = sorted(set(old["source_refs"] + refs))
            for k, v in (("first_seen", first_seen), ("last_seen", last_seen), ("valid_from", valid_from), ("valid_until", valid_until)):
                if v and not old.get(k):
                    old[k] = _iso(v)
            if not old.get("explicit_override") and INDICATOR_CLASS_RANK[export_class] > INDICATOR_CLASS_RANK.get(old["export_class"], 0):
                old["export_class"] = export_class; old["classification"] = export_class
            if TLP_RANK.get(rec_tlp, 0) > TLP_RANK.get(old.get("tlp"), 0):
                old["tlp"] = rec_tlp
            if rationale and not old.get("rationale"):
                old["rationale"] = rationale[:500]
            return
        rec = _indicator_record(itype, value, export_class=export_class, confidence=confidence,
                                source_reported=source_reported, evidence_refs=refs, source_refs=refs,
                                origin=origin, rationale=rationale, first_seen=first_seen, last_seen=last_seen,
                                valid_from=valid_from, valid_until=valid_until, tlp=rec_tlp,
                                handling=handling or copy.deepcopy(ws.data.get("handling") or {}))
        by_key[key] = rec
    # Claims and observations
    for cid, c in (pools.get("claims") or {}).items():
        if c.get("validation_status") == "invalid":
            continue
        for ent in c.get("entities") or []:
            val = _s(ent.get("canonical") or ent.get("value") or "").strip()
            if not val:
                continue
            itype = normalize_indicator_type(ent.get("type"), val)
            if itype == "other" or itype not in STIX_PATTERNS and itype not in ("file_path", "mutex", "registry_key"):
                continue
            # Skip generic extracted phrases that are not indicator-shaped for domain/hash types.
            if itype == "domain" and " " in val:
                continue
            dates = c.get("dates") or {}
            add(itype, val, "raw_observation", [cid], origin="claim",
                rationale="Entity observed in a validated claim; not automatically malicious.",
                first_seen=dates.get("event_date") or dates.get("observed_at") or c.get("timestamps", {}).get("observed_at"),
                last_seen=dates.get("event_end"), tlp=c.get("tlp"), handling=c.get("handling"))
    for oid, o in (pools.get("observations") or {}).items():
        ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
        val = _s(ent.get("canonical") or ent.get("value") or "").strip()
        if not val:
            continue
        itype = normalize_indicator_type(ent.get("type"), val)
        if itype not in ("domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256", "email", "cve"):
            continue
        verdict = _s(o.get("verdict")).lower()
        cls = "confirmed_malicious" if verdict in ("malicious", "confirmed_malicious", "known_malicious", "trojan", "ransomware", "backdoor", "stealer") else "raw_observation"
        add(itype, val, cls, [oid], origin="observation",
            rationale="Observation entity; verdict indicates malicious" if cls == "confirmed_malicious" else "Observation entity; raw/unverified classification.",
            source_reported=_s((o.get("provider") or "")).lower() not in ("", "first_party"),
            first_seen=o.get("first_seen"), last_seen=o.get("last_seen"), tlp=o.get("tlp"),
            handling=(o.get("handling") or {}), confidence="unassessed")
    # Integration IOCs
    for iid, ioc in (pools.get("integration_iocs") or {}).items():
        itype = normalize_indicator_type(ioc.get("type"), ioc.get("value"))
        if itype not in STIX_PATTERNS and itype not in ("file_path", "mutex", "registry_key"):
            continue
        label = _s(ioc.get("label") or "observed").lower()
        if label in ("confirmed_malicious", "malicious", "confirmed"):
            cls = "confirmed_malicious"
        elif label in ("suspicious", "suspicious_observation", "suspected"):
            cls = "suspicious_observation"
        elif label in ("contextual", "contextual_infrastructure") or "contextual_infrastructure" in (ioc.get("flags") or []):
            cls = "contextual_infrastructure"
        else:
            cls = "raw_observation"
        refs = [iid] + [x for x in (ioc.get("xsk_ids") or [])[:4] if x in pools.get("cross_skill", {})]
        add(itype, ioc.get("value"), cls, refs, origin="integration_ioc",
            rationale=f"Integration IOC labeled '{label}'; preserved with source provenance and warnings.", tlp=ioc.get("tlp"),
            handling=(ioc.get("handling") or {}))
    # Cross-skill artifact hashes (observed technical artifacts; not automatically malicious)
    for xid, xrec in (pools.get("cross_skill") or {}).items():
        if isinstance(xrec, dict) and re.fullmatch(r"[0-9a-fA-F]{64}", _s(xrec.get("sha256"))):
            add("sha256", xrec.get("sha256"), "raw_observation", [xid], origin="cross_skill_artifact",
                rationale="Observed MARE/DFIR artifact hash; exact artifact identity is not actor attribution and is not auto-labeled malicious.",
                tlp=xrec.get("tlp"), handling=(xrec.get("handling") or {}))
    # Attribution features / events
    for fid, f in (pools.get("features") or {}).items():
        if f.get("category") == "infrastructure_network":
            itype = normalize_indicator_type(f.get("subtype", "").replace("ioc_", ""), f.get("value"))
            if itype in ("domain", "ipv4", "ipv6", "url", "email"):
                add(itype, f.get("value"), "contextual_infrastructure", [fid], origin="attribution_feature",
                    rationale="Infrastructure context feature; contextual infrastructure is not evidence of maliciousness alone.",
                    valid_from=f.get("validity", {}).get("valid_from") if isinstance(f.get("validity"), dict) else None,
                    valid_until=f.get("validity", {}).get("valid_to") if isinstance(f.get("validity"), dict) else None,
                    tlp=f.get("tlp"), handling=f.get("handling"))
        elif f.get("category") == "malware_code" and f.get("subtype") == "file_hash":
            itype = normalize_indicator_type("sha256", f.get("value"))
            add(itype, f.get("value"), "raw_observation", [fid], origin="attribution_feature",
                rationale="File hash observed in technical evidence; exact artifact identity is not actor attribution.",
                tlp=f.get("tlp"), handling=f.get("handling"))
    # Attribution assessment source-reported actor labels are contextual only (not indicator shaped).
    # Explicit analyst/LLM classifications
    if classifications is not None:
        if not isinstance(classifications, list) or len(classifications) > 300:
            raise ExportError("indicator_classifications must be a list of <= 300 objects")
        allowed = {"type", "value", "export_class", "classification", "rationale", "evidence_refs", "confidence",
                   "source_reported", "valid_from", "valid_until", "first_seen", "last_seen", "tlp"}
        for idx, item in enumerate(classifications):
            if not isinstance(item, dict):
                raise ExportError(f"indicator_classifications[{idx}] must be an object")
            unk = set(item) - allowed
            if unk:
                raise ExportError(f"indicator_classifications[{idx}] unknown field(s): {','.join(sorted(unk))}")
            itype = normalize_indicator_type(item.get("type"), item.get("value"))
            val = _s(item.get("value")).strip()
            cls = _s(item.get("export_class") or item.get("classification") or "").lower()
            if cls not in INDICATOR_CLASSES:
                errors.append({"code": "invalid_indicator_export_class",
                               "message": f"indicator_classifications[{idx}] invalid export_class: {cls}"})
                continue
            refs = item.get("evidence_refs")
            if not isinstance(refs, list) or not refs:
                errors.append({"code": "indicator_classification_requires_evidence_refs",
                               "message": f"indicator_classifications[{idx}] requires evidence_refs"})
                continue
            refs = [str(r) for r in refs]
            for r in refs:
                if r not in (pools.get("claims") or {}) and r not in (pools.get("observations") or {}) and \
                        r not in (pools.get("evidence") or {}) and r not in (pools.get("features") or {}) and \
                        r not in (pools.get("integration_iocs") or {}) and r not in (pools.get("findings") or {}) and \
                        r not in (pools.get("cross_skill") or {}) and r not in (pools.get("integration_timeline") or {}):
                    errors.append({"code": "indicator_classification_unknown_evidence_ref",
                                   "message": f"indicator_classifications[{idx}] unknown evidence ref: {r}"})
            if cls == "confirmed_malicious" and not _support_confirmed(ws, refs):
                errors.append({"code": "confirmed_malicious_requires_validated_supporting_evidence",
                               "message": f"indicator_classifications[{idx}] confirmed_malicious requires direct validated first-party/observation/integration evidence, not unverified/criminal claims"})
                continue
            conf = _s(item.get("confidence") or "unassessed")
            if conf not in ("unassessed", "low", "moderate", "high"):
                errors.append({"code": "invalid_indicator_confidence",
                               "message": f"indicator_classifications[{idx}] invalid confidence"})
                continue
            rationale = _s(item.get("rationale") or "").strip()
            if len(rationale) < 5:
                errors.append({"code": "indicator_classification_rationale_required",
                               "message": f"indicator_classifications[{idx}] requires rationale"})
                continue
            add(itype, val, cls, refs, origin="explicit_classification", rationale=rationale,
                confidence=conf, source_reported=bool(item.get("source_reported")),
                first_seen=item.get("first_seen"), last_seen=item.get("last_seen"),
                valid_from=item.get("valid_from"), valid_until=item.get("valid_until"),
                tlp=item.get("tlp"), handling=copy.deepcopy(ws.data.get("handling") or {}), explicit=True)
    indicators = sorted(by_key.values(), key=lambda x: (x["type"], x["value"].lower()))
    if tlp_override and tlp_override in TLP_RANK:
        for ind in indicators:
            if TLP_RANK[indicators and ind["tlp"] or "TLP:UNKNOWN"] < TLP_RANK[tlp_override]:
                ind["tlp"] = tlp_override
    counts = {c: sum(1 for i in indicators if i["export_class"] == c) for c in INDICATOR_CLASSES}
    return indicators, counts, errors, warnings


def _stix_timestamp(v=None):
    if v:
        s = _s(v).strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$", s):
            return s
        m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2}))?", s)
        if m:
            return m.group(1) + "T" + (m.group(2) or "00:00:00") + "Z"
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_stix_bundle(indicators, *, report_id="", report_title="", case_id=None):
    objects = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    marking_by_tlp = {}
    for ind in indicators:
        tlp = ind.get("tlp") if ind.get("tlp") in STIX_TLP_MAP else "TLP:UNKNOWN"
        if tlp not in marking_by_tlp:
            mid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:marking:{tlp}"))
            marking_by_tlp[tlp] = mid
            objects.append({
                "type": "marking-definition", "spec_version": "2.1",
                "id": f"marking-definition--{mid}", "created": now,
                "definition_type": "tlp", "name": tlp,
                "definition": {"tlp": tlp.split(":")[-1].lower()},
                "x_hermes_tlp": tlp,
            })
    id_by_ind = {}
    for ind in indicators:
        itype = ind["type"]
        if itype not in STIX_PATTERNS:
            if itype == "file_path":
                pattern = f"[file:name = '{_stix_escape(ind['value'])}']"
            elif itype == "registry_key":
                pattern = f"[windows-registry-key:key = '{_stix_escape(ind['value'])}']"
            elif itype == "mutex":
                pattern = f"[mutex:name = '{_stix_escape(ind['value'])}']"
            else:
                continue
        else:
            pattern = STIX_PATTERNS[itype](ind["value"])
        oid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:indicator:{itype}:{ind['normalized_value']}"))
        id_by_ind[ind["indicator_id"]] = oid
        cls = ind["export_class"]
        types = ["malicious-activity"] if cls == "confirmed_malicious" else ["unknown"]
        obj = {
            "type": "indicator", "spec_version": "2.1", "id": f"indicator--{oid}",
            "created": _stix_timestamp(ind.get("first_seen") or now), "modified": _stix_timestamp(ind.get("last_seen") or now),
            "pattern": pattern, "pattern_type": "stix", "pattern_version": "2.1",
            "valid_from": _stix_timestamp(ind.get("valid_from") or ind.get("first_seen") or now),
            "indicator_types": types,
            "name": f"{ind['type']} {ind['defanged_value']}",
            "description": f"Hermes TI indicator export class={cls}; confidence={ind.get('confidence')}; "
                           f"source_reported={ind.get('source_reported')}. {ind.get('rationale') or ''}"[:900],
            "x_hermes_indicator_id": ind["indicator_id"],
            "x_hermes_export_class": cls,
            "x_hermes_confidence_level": ind.get("confidence") or "unassessed",
            "x_hermes_source_reported": bool(ind.get("source_reported")),
            "x_hermes_source_refs": ind.get("source_refs") or [],
            "x_hermes_evidence_refs": ind.get("evidence_refs") or [],
            "x_hermes_tlp": ind.get("tlp"),
            "x_hermes_handling": ind.get("handling") or {},
            "x_hermes_report_id": report_id,
            "object_marking_refs": [f"marking-definition--{marking_by_tlp.get(ind.get('tlp') if ind.get('tlp') in STIX_TLP_MAP else 'TLP:UNKNOWN')}"],
        }
        if ind.get("valid_until"):
            obj["valid_until"] = _stix_timestamp(ind["valid_until"])
        if ind.get("first_seen"):
            obj["x_hermes_first_seen"] = _stix_timestamp(ind["first_seen"])
        if ind.get("last_seen"):
            obj["x_hermes_last_seen"] = _stix_timestamp(ind["last_seen"])
        # source external references only from explicit source URLs in evidence refs not stored here; keep refs in custom prop
        objects.append(obj)
    # Relationships from evidence/bundle indicators if supplied via relationships references
    for ind in indicators:
        src_oid = id_by_ind.get(ind["indicator_id"])
        if not src_oid:
            continue
        for rel in ind.get("relationships") or []:
            if not isinstance(rel, dict):
                continue
            tgt = rel.get("target_indicator_id") or rel.get("indicator_id")
            tgt_oid = id_by_ind.get(tgt)
            if not tgt_oid or tgt_oid == src_oid:
                continue
            rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:rel:{src_oid}:{tgt_oid}:{rel.get('relationship_type', 'related-to')}"))
            objects.append({
                "type": "relationship", "spec_version": "2.1", "id": f"relationship--{rid}",
                "created": now, "modified": now,
                "relationship_type": _s(rel.get("relationship_type") or "related-to").replace("_", "-"),
                "source_ref": f"indicator--{src_oid}", "target_ref": f"indicator--{tgt_oid}",
                "description": _s(rel.get("description") or "Indicator relationship preserved from case evidence")[:400],
            })
    bundle_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:bundle:{report_id}:{len(objects)}"))
    return {
        "type": "bundle", "id": f"bundle--{bundle_id}", "spec_version": "2.1",
        "objects": objects,
        "x_hermes_report_id": report_id, "x_hermes_title": report_title, "x_hermes_case_id": case_id,
        "x_hermes_export_policy": "No automatic external publication. Indicator classes and TLP marking definitions preserved; use according to handling restrictions.",
        "x_hermes_generated_at": now,
    }


def validate_stix_bundle(bundle):
    errors = []
    if not isinstance(bundle, dict):
        return ["stix_bundle_not_object"], ["stix_validation_unavailable"]
    if bundle.get("type") != "bundle" or bundle.get("spec_version") != "2.1":
        errors.append("stix_bundle_type_or_spec_version_invalid")
    if not re.match(r"^bundle--[0-9a-f-]{36}$", _s(bundle.get("id"))):
        errors.append("stix_bundle_id_invalid")
    ids, markings, indicators, rels = set(), set(), {}, []
    for obj in bundle.get("objects") or []:
        if not isinstance(obj, dict):
            errors.append("stix_object_not_mapping"); continue
        oid = obj.get("id")
        if not oid or not re.match(r"^[a-z0-9-]+--[0-9a-f-]{36}$", _s(oid)):
            errors.append(f"stix_object_id_invalid:{obj.get('type')}")
        if oid in ids:
            errors.append(f"stix_duplicate_id:{oid}")
        ids.add(oid)
        if obj.get("spec_version") != "2.1":
            errors.append(f"stix_object_spec_version_invalid:{oid}")
        if obj.get("type") == "marking-definition":
            markings.add(oid)
        elif obj.get("type") == "indicator":
            indicators[oid] = obj
            pat = _s(obj.get("pattern"))
            if not (pat.startswith("[") and pat.endswith("]") and ":value" in pat or ":hashes" in pat or ":name" in pat or ":key" in pat):
                errors.append(f"stix_indicator_pattern_invalid:{oid}")
            if obj.get("pattern_type") != "stix" or obj.get("pattern_version") != "2.1":
                errors.append(f"stix_indicator_pattern_type_invalid:{oid}")
            if not obj.get("valid_from"):
                errors.append(f"stix_indicator_valid_from_missing:{oid}")
            cls = obj.get("x_hermes_export_class")
            if cls not in INDICATOR_CLASSES:
                errors.append(f"stix_indicator_export_class_invalid:{oid}")
            if cls == "confirmed_malicious" and obj.get("indicator_types") != ["malicious-activity"]:
                errors.append(f"stix_confirmed_indicator_type_mismatch:{oid}")
            if cls != "confirmed_malicious" and "malicious-activity" in (obj.get("indicator_types") or []):
                errors.append(f"stix_unconfirmed_indicator_marked_malicious:{oid}")
            for mref in obj.get("object_marking_refs") or []:
                if mref not in markings:
                    errors.append(f"stix_marking_ref_dangling:{oid}:{mref}")
        elif obj.get("type") == "relationship":
            rels.append(obj)
    for rel in rels:
        for k in ("source_ref", "target_ref"):
            if rel.get(k) not in ids:
                errors.append(f"stix_relationship_ref_dangling:{rel.get('id')}:{k}")
        if rel.get("relationship_type") in ("", None):
            errors.append(f"stix_relationship_type_missing:{rel.get('id')}")
    warnings = [] if indicators or not bundle.get("objects") else ["stix_bundle_contains_no_indicators"]
    return sorted(set(errors)), warnings


def build_misp_event(indicators, *, report_id="", report_title="", tlp="TLP:UNKNOWN"):
    now = datetime.now(timezone.utc)
    org_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "hermes-ti:misp:org"))
    attrs = []
    for ind in indicators:
        if ind["type"] not in MISP_TYPE_MAP:
            continue
        category, mtype = MISP_TYPE_MAP[ind["type"]]
        attr = {
            "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:misp:attr:{ind['type']}:{ind['normalized_value']}")),
            "type": mtype, "category": category, "value": ind["value"],
            "to_ids": ind["export_class"] == "confirmed_malicious",
            "comment": f"class={ind['export_class']}; confidence={ind.get('confidence')}; source_reported={ind.get('source_reported')}; "
                       f"report={report_id}; rationale={ind.get('rationale','')}"[:1000],
            "distribution": "0", "sharing_group_id": "0",
            "x_hermes_indicator_id": ind["indicator_id"],
            "x_hermes_export_class": ind["export_class"],
        }
        if ind.get("first_seen"):
            attr["first_seen"] = _stix_timestamp(ind["first_seen"])
        if ind.get("last_seen"):
            attr["last_seen"] = _stix_timestamp(ind["last_seen"])
        attrs.append(attr)
    confirmed = sum(1 for i in indicators if i["export_class"] == "confirmed_malicious")
    suspicious = sum(1 for i in indicators if i["export_class"] == "suspicious_observation")
    threat_level = "1" if confirmed else ("2" if suspicious else "3")
    event = {
        "uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:misp:event:{report_id}:{report_title}")),
        "info": f"Hermes TI {report_id}: {report_title}"[:255],
        "date": now.strftime("%Y-%m-%d"), "timestamp": str(int(now.timestamp())),
        "published": False, "distribution": "0", "sharing_group_id": "0",
        "threat_level_id": threat_level, "analysis": "2",
        "Orgc": {"name": "Hermes TI", "uuid": org_uuid}, "Org": {"name": "Hermes TI", "uuid": org_uuid},
        "Tag": [
            {"name": MISP_TLP_TAG.get(ind.get("tlp") if ind.get("tlp") in STIX_TLP_MAP else tlp, "tlp:unknown")}
            for ind in [ {"tlp": tlp} ]
        ] + [
            {"name": "hermes-ti:export-class=confirmed_malicious", "colour": "#cc0000"},
            {"name": "hermes-ti:export-class=suspicious_observation", "colour": "#ffa500"},
            {"name": "hermes-ti:export-class=raw_observation", "colour": "#cccccc"},
            {"name": "hermes-ti:export-class=contextual_infrastructure", "colour": "#cccccc"},
            {"name": "hermes-ti:no-auto-publish", "colour": "#cccccc"},
        ],
        "Attribute": attrs,
        "Object": [],
        "Galaxy": [],
        "x_hermes_report_id": report_id,
        "x_hermes_handling": {"tlp": tlp, "published": False, "auto_publish": False},
        "x_hermes_export_policy": "MISP-compatible event only; not published. to_ids=true only for confirmed_malicious; other classes preserved with explicit tags.",
    }
    return {"Event": event}


def validate_misp_event(event):
    errors, warnings = [], []
    if not isinstance(event, dict) or not isinstance(event.get("Event"), dict):
        return ["misp_event_missing_Event_object"], []
    ev = event["Event"]
    for k in ("uuid", "info", "date", "timestamp", "published", "distribution", "Attribute"):
        if k not in ev:
            errors.append(f"misp_event_field_missing:{k}")
    if ev.get("published") is not False:
        errors.append("misp_event_published_must_be_false")
    if _s(ev.get("distribution")) != "0":
        errors.append("misp_event_distribution_must_be_org_only")
    try:
        uuid.UUID(_s(ev.get("uuid")))
    except Exception:
        errors.append("misp_event_uuid_invalid")
    seen = set()
    for idx, a in enumerate(ev.get("Attribute") or []):
        if not isinstance(a, dict):
            errors.append(f"misp_attribute_not_object:{idx}"); continue
        for k in ("uuid", "type", "category", "value"):
            if not a.get(k):
                errors.append(f"misp_attribute_field_missing:{idx}:{k}")
        try:
            uuid.UUID(_s(a.get("uuid")))
        except Exception:
            errors.append(f"misp_attribute_uuid_invalid:{idx}")
        if not a.get("uuid") or a.get("uuid") in seen:
            errors.append(f"misp_attribute_duplicate_or_missing_uuid:{idx}")
        seen.add(a.get("uuid"))
        cls = a.get("x_hermes_export_class")
        if cls not in INDICATOR_CLASSES:
            errors.append(f"misp_attribute_export_class_invalid:{idx}")
        if a.get("to_ids") is True and cls != "confirmed_malicious":
            errors.append(f"misp_attribute_to_ids_true_for_unconfirmed:{idx}")
        if a.get("type") not in {v[1] for v in MISP_TYPE_MAP.values()}:
            errors.append(f"misp_attribute_type_unsupported:{idx}:{a.get('type')}")
        if _s(a.get("distribution")) != "0":
            errors.append(f"misp_attribute_distribution_must_be_org_only:{idx}")
    if not ev.get("Attribute"):
        warnings.append("misp_event_contains_no_attributes")
    return sorted(set(errors)), warnings


def build_navigator_layers(mappings, *, report_id="", domain_default="enterprise"):
    by_domain = {}
    for m in mappings or []:
        if not isinstance(m, dict):
            continue
        dom = _s(m.get("domain") or domain_default).lower()
        if dom not in ("enterprise", "mobile", "ics"):
            dom = domain_default
        by_domain.setdefault(dom, []).append(m)
    layers = {}
    for dom, maps in by_domain.items():
        techniques = []
        seen = {}
        for m in maps:
            tid = _s(m.get("technique_id")).upper()
            if not tid:
                continue
            if tid in seen:
                seen[tid]["score"] += 1
                seen[tid]["metadata"].append({"evidence_refs": m.get("evidence_refs") or [],
                                              "procedure": m.get("procedure"), "confidence": m.get("confidence"),
                                              "activity_basis": m.get("activity_basis"), "status": m.get("status")})
                continue
            entry = {
                "techniqueID": tid, "score": 1, "enabled": True,
                "color": "#cc0000" if m.get("activity_basis") in ("observed_execution", "malware_capability") else "#e0ac42",
                "comment": f"Procedure: {_s(m.get('procedure'))[:240]} | basis={m.get('activity_basis')} | "
                           f"confidence={m.get('confidence')} | refs={','.join(map(str, m.get('evidence_refs') or []))}"[:500],
                "metadata": [{"evidence_refs": m.get("evidence_refs") or [], "procedure": m.get("procedure"),
                              "confidence": m.get("confidence"), "activity_basis": m.get("activity_basis"),
                              "status": m.get("status")}],
            }
            seen[tid] = entry
            techniques.append(entry)
        layer = {
            "name": f"Hermes TI {report_id} {dom}".strip(),
            "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
            "domain": dom, "description": f"Evidence-linked ATT&CK mappings from Hermes TI report {report_id}; colors indicate activity basis, not actor identity.",
            "filters": {"platforms": [], "architectures": []},
            "sorting": 3, "hideDisabled": False, "techniques": techniques,
            "gradient": {"colors": ["#ffffff", "#e0ac42", "#cc0000"], "minValue": 0, "maxValue": max(1, max([t["score"] for t in techniques] or [1]))},
            "legendItems": [{"label": "Observed/malware capability", "color": "#cc0000"},
                            {"label": "Derived/inferred/source-reported context", "color": "#e0ac42"}],
            "metadata": [{"name": f"report_id={report_id}", "value": True}],
            "x_hermes_report_id": report_id,
        }
        layers[dom] = layer
    return layers


def validate_navigator_layer(layer, domain="enterprise"):
    errors, warnings = [], []
    if not isinstance(layer, dict):
        return ["navigator_layer_not_object"], []
    if layer.get("domain") != domain:
        errors.append("navigator_domain_mismatch")
    if not layer.get("name") or not isinstance(layer.get("versions"), dict) or not isinstance(layer.get("techniques"), list):
        errors.append("navigator_required_fields_missing")
    for t in layer.get("techniques") or []:
        if not isinstance(t, dict) or not re.match(r"^T\d{4}(?:\.\d{3})?$", _s(t.get("techniqueID"))):
            errors.append(f"navigator_invalid_technique_id:{t.get('techniqueID') if isinstance(t, dict) else t}")
        if not isinstance(t.get("score"), (int, float)):
            errors.append("navigator_technique_score_invalid")
    if not layer.get("techniques"):
        warnings.append("navigator_layer_no_techniques")
    return sorted(set(errors)), warnings


def _write_file(out_dir, rel_path, content, files):
    path = Path(out_dir) / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, (dict, list)):
        data = json.dumps(content, ensure_ascii=False, indent=2, default=str)
    elif isinstance(content, bytes):
        path.write_bytes(content)
        data = None
    else:
        data = _s(content)
    if data is not None:
        path.write_text(data, encoding="utf-8")
    raw = path.read_bytes()
    rec = {"path": rel_path, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    files.append(rec)
    return path, rec


def _ioc_lines(indicators, classes=None):
    vals = sorted({i["value"] for i in indicators if (classes is None or i["export_class"] in classes)})
    return "\n".join(vals) + ("\n" if vals else "")


def export_report(ws, report_rec, out_dir, *, formats=None, markdown_text=None):
    _ensure_containers(ws)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if formats in (None, "", "all"):
        fmt_set = {"markdown", "json", "csv", "ioc", "stix", "misp", "attack_navigator", "detections"}
    elif isinstance(formats, str):
        fmt_set = {x.strip().lower().replace("-", "_") for x in re.split(r"[,\s]+", formats) if x.strip()}
    else:
        fmt_set = {str(x).lower().replace("-", "_") for x in formats}
    aliases = {"iocs": "ioc", "stix2": "stix", "stix21": "stix", "navigator": "attack_navigator",
               "detection": "detections", "yara": "detections", "sigma": "detections", "hunting": "detections"}
    fmt_set = {aliases.get(f, f) for f in fmt_set}
    allowed = {"markdown", "json", "csv", "ioc", "stix", "misp", "attack_navigator", "detections"}
    unknown = fmt_set - allowed
    if unknown:
        raise ExportError(f"unsupported export format(s): {', '.join(sorted(unknown))}")
    indicators = report_rec.get("indicators") or []
    files = []
    validations = {}
    warnings = []
    report_id = report_rec.get("report_id", "")
    title = report_rec.get("title", "")
    tlp = report_rec.get("tlp") or report_rec.get("classification") or "TLP:UNKNOWN"
    md_text = markdown_text if markdown_text is not None else report_rec.get("markdown")
    if "markdown" in fmt_set:
        _, r = _write_file(out, "report.md", md_text or "", files)
        r["format"] = "markdown"; r["schema_version"] = "markdown"
    if "json" in fmt_set:
        jr = copy.deepcopy(report_rec)
        if "markdown" in jr:
            jr["markdown_omitted_in_json_export"] = True
            jr.pop("markdown", None)
        _, r = _write_file(out, "report.json", jr, files)
        r["format"] = "json"; r["schema_version"] = report_rec.get("schema_version")
        validations["report_json"] = {"status": "valid" if jr.get("report_id") and jr.get("sections") is not None else "invalid"}
    if "csv" in fmt_set:
        buf = io.StringIO()
        fields = ["indicator_id", "type", "value", "defanged_value", "export_class", "confidence",
                  "source_reported", "first_seen", "last_seen", "valid_from", "valid_until", "tlp",
                  "source_refs", "evidence_refs", "rationale"]
        w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for ind in indicators:
            row = {k: ind.get(k) for k in fields}
            row["source_refs"] = ";".join(map(str, ind.get("source_refs") or []))
            row["evidence_refs"] = ";".join(map(str, ind.get("evidence_refs") or []))
            row["source_reported"] = "true" if ind.get("source_reported") else "false"
            w.writerow(row)
        _, r = _write_file(out, "indicators.csv", buf.getvalue(), files)
        r["format"] = "csv"; r["schema_version"] = "csv:indicators/1"; r["count"] = len(indicators)
        # validate CSV parse & unique types
        try:
            rows = list(csv.DictReader(io.StringIO(buf.getvalue())))
            errs = []
            if rows and list(rows[0].keys()) != fields:
                errs.append("csv_field_mismatch")
            if len(rows) != len(indicators):
                errs.append("csv_row_count_mismatch")
            validations["csv"] = {"status": "valid" if not errs else "invalid", "rows": len(rows), "errors": errs}
        except Exception as exc:
            validations["csv"] = {"status": "invalid", "errors": [str(exc)]}
    if "ioc" in fmt_set:
        configured = {
            "iocs_confirmed.txt": _ioc_lines(indicators, {"confirmed_malicious"}),
            "iocs_suspicious.txt": _ioc_lines(indicators, {"suspicious_observation"}),
            "iocs_contextual.txt": _ioc_lines(indicators, {"contextual_infrastructure"}),
            "iocs_raw_observations.txt": _ioc_lines(indicators, {"raw_observation"}),
        }
        for name, content in configured.items():
            _, r = _write_file(out, name, content, files)
            r["format"] = "ioc_text"; r["schema_version"] = "ioc-text/1"
            r["count"] = len([x for x in content.splitlines() if x.strip()])
            r["raw_machine_readable"] = True
        # Defanged human-readable grouped list
        lines = [f"# Defanged IOC list — report {report_id} — {tlp}", "# Not for direct machine ingestion; raw values in class-specific files and indicators.csv", ""]
        for cls in INDICATOR_CLASSES:
            arr = [i for i in indicators if i["export_class"] == cls]
            lines.append(f"## {cls} ({len(arr)})")
            for i in arr:
                lines.append(f"- {i['defanged_value']}  [type={i['type']}, confidence={i.get('confidence')}, tlp={i.get('tlp')}]")
            lines.append("")
        _, r = _write_file(out, "iocs_defanged.md", "\n".join(lines), files)
        r["format"] = "ioc_defanged"; r["schema_version"] = "ioc-defanged-markdown/1"
        raw_lists = {k: [x for x in v.splitlines() if x.strip()] for k, v in configured.items()}
        dup = sum(len(v) - len(set(v)) for v in raw_lists.values())
        validations["ioc_lists"] = {"status": "valid" if dup == 0 else "invalid", "duplicates": dup,
                                    "counts": {k: len(v) for k, v in raw_lists.items()}}
        if dup:
            warnings.append("ioc_dedup_check_failed")
    if "stix" in fmt_set:
        bundle = build_stix_bundle(indicators, report_id=report_id, report_title=title, case_id=report_rec.get("case_id"))
        errors, warns = validate_stix_bundle(bundle)
        _, r = _write_file(out, "stix2_bundle.json", bundle, files)
        r["format"] = "stix2.1"; r["schema_version"] = "STIX 2.1"; r["count"] = len([x for x in bundle["objects"] if x.get("type") == "indicator"])
        validations["stix"] = {"status": "valid" if not errors else "invalid", "errors": errors, "warnings": warns,
                               "objects": len(bundle["objects"]), "indicators": r["count"]}
        warnings.extend(warns)
    if "misp" in fmt_set:
        ev = build_misp_event(indicators, report_id=report_id, report_title=title, tlp=tlp)
        errors, warns = validate_misp_event(ev)
        _, r = _write_file(out, "misp_event.json", ev, files)
        r["format"] = "misp_event_json"; r["schema_version"] = "MISP-compatible event/1"; r["count"] = len(ev["Event"]["Attribute"])
        validations["misp"] = {"status": "valid" if not errors else "invalid", "errors": errors, "warnings": warns,
                               "attributes": r["count"], "published": False}
        warnings.extend(warns)
    if "attack_navigator" in fmt_set:
        mappings = []
        for m in ws.data.get("attack_mappings") or []:
            if isinstance(m, dict):
                mappings.append(m)
        for m in report_rec.get("attack_mappings") or []:
            if isinstance(m, dict):
                mappings.append(m)
        # de-duplicate by technique/concrete object digest
        uniq = {}
        for m in mappings:
            uniq[json.dumps(m, sort_keys=True, default=str)] = m
        layers = build_navigator_layers(list(uniq.values()), report_id=report_id)
        validations["attack_navigator"] = {"status": "valid" if layers else "valid_empty", "layers": {}}
        for dom, layer in layers.items():
            errors, warns = validate_navigator_layer(layer, dom)
            _, r = _write_file(out, f"attack_navigator_{dom}.json", layer, files)
            r["format"] = "attack_navigator_layer"; r["schema_version"] = "ATT&CK Navigator layer 4.5"; r["count"] = len(layer.get("techniques") or [])
            validations["attack_navigator"]["layers"][dom] = {"status": "valid" if not errors else "invalid", "errors": errors, "warnings": warns}
            warnings.extend(warns)
            if errors:
                validations["attack_navigator"]["status"] = "invalid"
    if "detections" in fmt_set:
        dets = report_rec.get("detections") or []
        det_records = []
        for d in dets:
            if isinstance(d, str):
                d = (ws.data.get("detections") or {}).get(d)
            if isinstance(d, dict):
                det_records.append(d)
        if not det_records:
            warnings.append("no_report_detections_to_export")
        validations["detections"] = {"status": "valid", "files": [], "states": {}}
        used_names = set()
        for d in det_records:
            fmt = d.get("format")
            if fmt not in DETECTION_FORMATS:
                continue
            ext = DETECTION_FORMATS[fmt]["extension"]
            base = f"{_slug(d.get('name') or d.get('detection_id'))}"
            rel = f"detections/{base}{ext}"
            n = 1
            while rel in used_names:
                n += 1; rel = f"detections/{base}_{n}{ext}"
            used_names.add(rel)
            _, r = _write_file(out, rel, d.get("logic") or "", files)
            r["format"] = f"detection:{fmt}"; r["schema_version"] = DETECTION_FORMATS[fmt]["label"]
            r["detection_id"] = d.get("detection_id"); r["validation_status"] = d.get("validation_status")
            validations["detections"]["files"].append({"detection_id": d.get("detection_id"), "path": rel, "format": fmt,
                                                        "validation_status": d.get("validation_status")})
            validations["detections"]["states"][d.get("validation_status")] = validations["detections"]["states"].get(d.get("validation_status"), 0) + 1
        if not validations["detections"]["files"]:
            validations["detections"]["status"] = "valid_empty"
    export_id = "exp_" + _hid({"report_id": report_id, "version": report_rec.get("version"), "fmt": sorted(fmt_set),
                               "files": files}, 14)
    manifest = {
        "schema_version": EXPORT_SCHEMA, "export_id": export_id, "report_id": report_id,
        "report_version": report_rec.get("version"), "workspace_id": ws.data.get("workspace_id"),
        "case_id": report_rec.get("case_id"), "exported_at": utc_now(), "out_dir": str(out),
        "tlp": tlp, "handling": copy.deepcopy(report_rec.get("handling") or {}),
        "formats": sorted(fmt_set), "files": files,
        "indicator_counts": report_rec.get("indicator_counts") or {},
        "validations": validations, "warnings": warnings,
        "external_publish_performed": False,
        "publication_boundary": "Local export only; no automatic upload/publication to external platforms or communities.",
        "defanging": {"markdown_iocs_defanged": True, "raw_machine_values_in_json_csv_ioc_txt": True,
                      "detection_rule_files_operational_exact_values": True},
        "status": "valid" if not any(v.get("status") == "invalid" for v in validations.values()) else "invalid",
    }
    # The manifest is excluded from its own hashed file list (a self-referential hash is impossible to keep stable);
    # manifest_file records the path and explicit exclusion semantics instead of a stale hash.
    man_files = list(files)
    manifest["files"] = man_files
    manifest["manifest_file"] = {"path": "export_manifest.json", "self_reference": True,
                                 "excluded_from_hash": True,
                                 "note": "Manifest is excluded from hashed files to avoid a recursive self-hash; validate listed artifacts with validate_exports."}
    Path(out, "export_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    ws.data.setdefault("report_exports", {})
    ws.data["report_exports"][export_id] = {k: manifest.get(k) for k in (
        "schema_version", "export_id", "report_id", "report_version", "exported_at", "tlp", "formats",
        "warnings", "status", "external_publish_performed", "indicator_counts")} | {"files": len(man_files),
                                                                                     "out_dir": str(out)}
    ws.data["report_exports"] = dict(list(ws.data["report_exports"].items())[-40:])
    return manifest


def validate_exports(manifest, out_dir=None):
    errors = []
    out = Path(out_dir or manifest.get("out_dir") or ".")
    for f in manifest.get("files") or []:
        p = out / f["path"]
        if not p.exists():
            errors.append(f"export_file_missing:{f['path']}")
            continue
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != f.get("sha256"):
            errors.append(f"export_file_hash_mismatch:{f['path']}")
        if f.get("path", "").endswith(".json"):
            try:
                json.loads(raw.decode("utf-8"))
            except Exception:
                errors.append(f"export_json_invalid:{f['path']}")
    if manifest.get("external_publish_performed"):
        errors.append("export_external_publication_forbidden")
    if manifest.get("status") != "valid":
        errors.append("export_manifest_status_invalid")
    return {"status": "valid" if not errors else "invalid", "errors": sorted(set(errors)),
            "file_count": len(manifest.get("files") or [])}


def _ensure_containers(ws):
    for k, default in (("report_exports", {}),):
        if k not in ws.data or ws.data[k] is None:
            ws.data[k] = copy.deepcopy(default)
