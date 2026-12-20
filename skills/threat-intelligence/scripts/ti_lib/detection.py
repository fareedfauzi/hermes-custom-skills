"""Phase 8A — ATT&CK mapping validation, evidence-driven detection/hunting engineering and validation.

No deployment, SIEM/EDR modification, intrusive hunting, sample execution or persistence.
Uses installed validators (yara, YARA-X yr, sigma CLI, chainsaw) when available; explicit
validation states avoid claiming operational effectiveness from syntax checks alone.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml

from .attribution import _assertive_forbidden, _redact, _short, _s
from .evidence import TLP_RANK, normalize_tlp
from .schemas import utc_now

DETECTION_SCHEMA = "hermes-ti.detection/1.0"
DETECTION_VALIDATION_SCHEMA = "hermes-ti.detection-validation/1.0"
ATTACK_MAPPING_SCHEMA = "hermes-ti.attack-mapping/1.0"
ATTACK_LOOKUP_SCHEMA = "hermes-ti.attack-lookup/1.0"

VALIDATION_STATES = (
    "generated_unvalidated", "syntax_validated", "fixture_tested", "environment_tested",
    "manual_review_required", "validation_unavailable_or_blocked",
)
ATTACK_DOMAINS = ("enterprise", "mobile", "ics")
ACTIVITY_BASES = ("observed_execution", "malware_capability", "source_reported_behavior",
                  "inferred_behavior", "derived_behavior", "unknown")
DETECTION_FORMATS = {
    "yara": {"label": "YARA", "extension": ".yar", "language": "yara", "kind": "file_malware",
             "platform": "YARA 4.x / compatible", "validator": "yara", "fixture_validator": "yara",
             "telemetry": "File bytes on disk / memory / sandbox; static artifact scanning"},
    "yara_x": {"label": "YARA-X", "extension": ".yar", "language": "yara", "kind": "file_malware",
               "platform": "YARA-X 1.x", "validator": "yr", "fixture_validator": "yr",
               "telemetry": "File bytes on disk / memory; YARA-X scanner"},
    "sigma": {"label": "Sigma", "extension": ".yml", "language": "yaml", "kind": "log_endpoint",
              "platform": "Sigma specification (pySigma/Chainsaw compatible)", "validator": "chainsaw_lint",
              "fixture_validator": "sigma_match",
              "telemetry": "Windows process creation / security / Sysmon / EDR log events mapped by logsource"},
    "sentinel_kql": {"label": "Microsoft Sentinel KQL", "extension": ".kql", "language": "kusto",
                     "kind": "log_endpoint", "platform": "Microsoft Sentinel (Log Analytics KQL schema)",
                     "telemetry": "Sentinel tables matching the query (e.g., SecurityEvent, DeviceProcessEvents, DnsEvents, CommonSecurityLog)"},
    "defender_xdr_kql": {"label": "Microsoft Defender XDR KQL", "extension": ".kql", "language": "kusto",
                         "kind": "log_endpoint", "platform": "Microsoft Defender XDR advanced hunting schema",
                         "telemetry": "Defender XDR tables matching the query (e.g., DeviceProcessEvents, DeviceNetworkEvents)"},
    "splunk_spl": {"label": "Splunk SPL", "extension": ".spl", "language": "spl", "kind": "log_endpoint",
                   "platform": "Splunk Enterprise / Splunk Cloud SPL", "telemetry": "Splunk indexes/sourcetypes for endpoint or network logs"},
    "elastic_esql": {"label": "Elastic ES|QL", "extension": ".esql", "language": "esql", "kind": "log_endpoint",
                     "platform": "Elasticsearch ES|QL (version-specific field mappings required)",
                     "telemetry": "Elastic indices/fields for process, network, DNS or file events"},
    "elastic_eql": {"label": "Elastic EQL", "extension": ".eql", "language": "eql", "kind": "log_endpoint",
                    "platform": "Elastic Endpoint/Defend EQL (event category fields)",
                    "telemetry": "Elastic event categories (process, network, file, registry)"},
    "elastic_kql": {"label": "Elastic KQL", "extension": ".kql", "language": "kibana_kql", "kind": "log_endpoint",
                    "platform": "Kibana Query Language", "telemetry": "Elastic index field mappings"},
    "elastic_lucene": {"label": "Elastic Lucene", "extension": ".lucene", "language": "lucene", "kind": "log_endpoint",
                       "platform": "Elasticsearch Lucene query syntax", "telemetry": "Elastic index field mappings"},
    "osquery": {"label": "osquery SQL", "extension": ".sql", "language": "sql", "kind": "endpoint_hunting",
                "platform": "osquery schema (table/column names vary by version and OS)",
                "telemetry": "Endpoint process_open_sockets, processes, file, autoruns, services tables"},
    "velociraptor": {"label": "Velociraptor VQL", "extension": ".vql", "language": "vql", "kind": "endpoint_hunting",
                     "platform": "Velociraptor VQL (artifact/plugin schema varies by version)",
                     "telemetry": "Velociraptor endpoint plugins/artifacts for process, file, registry, network telemetry"},
    "suricata": {"label": "Suricata", "extension": ".rules", "language": "suricata", "kind": "network",
                 "platform": "Suricata 6/7 rule syntax", "telemetry": "Network sensor traffic mirrored to Suricata; DNS/HTTP/TLS metadata"},
    "snort": {"label": "Snort", "extension": ".rules", "language": "snort", "kind": "network",
              "platform": "Snort 2/3 rule syntax", "telemetry": "Network sensor traffic; DNS/HTTP/TLS metadata"},
    "zeek": {"label": "Zeek", "extension": ".zeek", "language": "zeek", "kind": "network",
             "platform": "Zeek script language (event handlers vary by Zeek version)",
             "telemetry": "Zeek conn/dns/http/tls logs or packet events"},
    "hunting_hypothesis": {"label": "ATT&CK-aligned hunting hypothesis / query", "extension": ".json", "language": "json",
                           "kind": "behavioral_forensic_hunting", "platform": "Analyst hunting workflow / SIEM or EDR agnostic",
                           "telemetry": "Data sources listed in the hypothesis/query"},
    "hash_artifact_match": {"label": "Hash/artifact match", "extension": ".json", "language": "json",
                            "kind": "file_malware", "platform": "EDR/SIEM/DFIR hash or artifact match capability",
                            "telemetry": "File hash/artifact telemetry at endpoint, sandbox or network gateway"},
    "string_signature": {"label": "Distinctive string/signature match", "extension": ".json", "language": "json",
                         "kind": "file_malware", "platform": "File/content scanner or DFIR string search",
                         "telemetry": "File bytes/content or extracted strings telemetry"},
}
GENERIC_DETECTION_TOKENS = {
    "cmd.exe", "cmd", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "svchost.exe", "rundll32.exe",
    "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "explorer.exe", "winword.exe", "excel.exe",
    "http", "https", "http://", "https://", "powershell -enc", "encodedcommand", "temp", "windows",
    "system32", "*.exe", "*.dll", "*.ps1", "*.js", "*.vbs", "*.bat", "*.cmd",
}

# Curated stable subset of MITRE ATT&CK deprecated/revoked technique IDs. On-demand MITRE lookup is
# preferred for current status; this table prevents known deprecated/revoked IDs from passing silently offline.
ATTACK_DEPRECATED_REVOKED = {
    "T1086": {"status": "deprecated", "replacement": "T1059.001", "note": "PowerShell technique superseded by Command and Scripting Interpreter: PowerShell."},
    "T1085": {"status": "deprecated", "replacement": "T1218.011", "note": "Rundll32 superseded by System Binary Proxy Execution: Rundll32."},
    "T1035": {"status": "deprecated", "replacement": "T1569.002", "note": "Service Execution superseded by System Services: Service Execution."},
    "T1031": {"status": "deprecated", "replacement": "T1543.003", "note": "Modify Existing Service superseded by Windows Service."},
    "T1089": {"status": "deprecated", "replacement": "T1562.001", "note": "Disabling Security Tools superseded by Impair Defenses: Disable or Modify Tools."},
    "T1100": {"status": "deprecated", "replacement": "T1505.003", "note": "Web Shell superseded by Server Software Component: Web Shell."},
    "T1101": {"status": "deprecated", "replacement": "T1547.005", "note": "Security Support Provider superseded by Boot or Logon Autostart Execution: Security Support Provider."},
    "T1117": {"status": "deprecated", "replacement": "T1218.010", "note": "Regsvr32 superseded by System Binary Proxy Execution: Regsvr32."},
    "T1118": {"status": "deprecated", "replacement": "T1218.004", "note": "InstallUtil superseded by System Binary Proxy Execution: InstallUtil."},
    "T1121": {"status": "deprecated", "replacement": "T1218.009", "note": "Regsvcs/Regasm superseded by System Binary Proxy Execution: Regsvcs/Regasm."},
    "T1131": {"status": "deprecated", "replacement": "T1547.002", "note": "Authentication Package superseded by Boot or Logon Autostart Execution: Authentication Package."},
    "T1146": {"status": "deprecated", "replacement": "T1070.003", "note": "Clear Command History superseded by Indicator Removal: Clear Command History."},
    "T1151": {"status": "deprecated", "replacement": "T1036.006", "note": "Space after Filename superseded by Masquerading: Space after Filename."},
    "T1174": {"status": "deprecated", "replacement": "T1556.002", "note": "Password Filter DLL superseded by Modify Authentication Process: Password Filter DLL."},
    "T1055.012": {"status": "deprecated", "replacement": "T1055.012", "note": "Verify current ATT&CK status online; curated table marks legacy sub-technique names for review."},
}
ATTACK_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


class DetectionInputError(ValueError):
    """Strict input/CLI/schema error for detection/ATT&CK operations."""


def _arg_redact(v):
    return _redact(v)


def _ref_pools(ws):
    return {
        "claims": ws.data.get("claims") or {},
        "observations": ws.data.get("observations") or {},
        "evidence": ws.data.get("evidence") or {},
        "features": ws.data.get("attribution_features") or {},
        "comparisons": ws.data.get("attribution_comparisons") or {},
        "candidates": ws.data.get("attribution_candidates") or {},
        "clusters": ws.data.get("attribution_clusters") or {},
        "events": ws.data.get("attribution_events") or {},
        "findings": ws.data.get("integrated_findings") or {},
        "integration_iocs": ws.data.get("integration_iocs") or {},
        "integration_timeline": _timeline_records(ws),
        "cross_skill": ws.data.get("cross_skill_evidence") or {},
        "assessments": ws.data.get("assessments") or {},
        "attribution_assessments": ws.data.get("attribution_assessments") or {},
        "gaps": ws.data.get("gaps") or [],
        "detections": ws.data.get("detections") or {},
        "reports": ws.data.get("reports") or {},
    }


def _timeline_records(ws):
    out = {}
    for sid, blob in (ws.data.get("integration_timeline") or {}).items():
        if isinstance(blob, dict):
            for xid in blob.get("cross_skill_ids") or []:
                rec = (ws.data.get("cross_skill_evidence") or {}).get(xid)
                if rec:
                    out[xid] = rec
        elif isinstance(blob, list):
            for rec in blob:
                if isinstance(rec, dict) and rec.get("xsk_id"):
                    out[rec["xsk_id"]] = rec
    return out


def _ref_exists(ws, ref):
    ref = _s(ref)
    if not ref:
        return False
    pools = _ref_pools(ws)
    if ref in pools["gaps"] if isinstance(pools["gaps"], list) else False:
        return True
    for pool in pools.values():
        if isinstance(pool, dict) and ref in pool:
            return True
    return False


def _ref_is_evidence(ws, ref, *, allow_gap=False):
    """True if ref points to record usable as factual evidence (not only gap/assessment)."""
    ref = _s(ref)
    pools = _ref_pools(ws)
    for name in ("claims", "observations", "evidence", "features", "comparisons", "findings",
                 "integration_iocs", "integration_timeline", "cross_skill"):
        if ref in (pools.get(name) or {}):
            if name == "claims":
                c = pools["claims"][ref]
                if c.get("validation_status") == "invalid":
                    return False
            return True
    if allow_gap and (ref in (pools.get("gaps") or [])):
        return True
    return bool(ref in (pools.get("assessments") or {}) or ref in (pools.get("attribution_assessments") or {}) or
                ref in (pools.get("candidates") or {}) or ref in (pools.get("clusters") or {}) or ref in (pools.get("events") or {}))


def _ref_description(ws, ref):
    pools = _ref_pools(ws)
    for name, pool in pools.items():
        if isinstance(pool, dict) and ref in pool:
            item = pool[ref]
            if isinstance(item, dict):
                return {"ref": ref, "pool": name,
                        "statement": _short(item.get("statement") or item.get("claim_text") or item.get("title") or
                                            item.get("value") or "", 300),
                        "tlp": item.get("tlp") or (item.get("handling") or {}).get("tlp"),
                        "validation_status": item.get("validation_status")}
    if isinstance(pools.get("gaps"), list):
        for g in pools["gaps"]:
            if isinstance(g, dict) and g.get("gap_id") == ref:
                return {"ref": ref, "pool": "gaps", "statement": _short(g.get("reason"), 300)}
    return None


def _workspace_tlp(ws):
    tlp = _s((ws.data.get("handling") or {}).get("tlp") or "TLP:UNKNOWN")
    return tlp if tlp in TLP_RANK else "TLP:UNKNOWN"


def _strictest_tlp(ws, refs=None):
    tlp = _workspace_tlp(ws)
    best = TLP_RANK.get(tlp, -1)
    vals = [tlp]
    pools = _ref_pools(ws)
    if refs:
        for ref in refs:
            for name in ("claims", "observations", "evidence", "features", "findings", "integration_iocs", "cross_skill"):
                item = (pools.get(name) or {}).get(ref)
                if isinstance(item, dict):
                    t = item.get("tlp") or (item.get("handling") or {}).get("tlp") or item.get("source_tlp")
                    if t in TLP_RANK:
                        vals.append(t)
                        if TLP_RANK[t] > best:
                            best = TLP_RANK[t]; tlp = t
    for obs in (ws.data.get("observations") or {}).values():
        t = obs.get("tlp") or (obs.get("handling") or {}).get("tlp")
        if t in TLP_RANK and TLP_RANK[t] > best:
            best = TLP_RANK[t]; tlp = t
    return tlp


def _slug(text, maxlen=48):
    s = re.sub(r"[^A-Za-z0-9]+", "_", _s(text)).strip("_").lower()
    return (s or "detection")[:maxlen]


def _hid(obj, n=12):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


# ---------------------------------------------------------------------------
# ATT&CK mapping validation and on-demand lookup
# ---------------------------------------------------------------------------

def _attack_lookup_ws(ws, tid):
    tid = tid.upper()
    for oid, obs in (ws.data.get("observations") or {}).items():
        if obs.get("observation_type") != "knowledge_lookup":
            continue
        val = obs.get("value") if isinstance(obs.get("value"), dict) else {}
        pf = obs.get("provider_fields") if isinstance(obs.get("provider_fields"), dict) else {}
        src = _s(pf.get("source") or val.get("source") or "").lower()
        if "mitre_attack" not in src and "attack" not in src:
            continue
        ids = [str(x).upper() for x in (val.get("external_ids") or [])]
        if _s(val.get("external_id") or "").upper() == tid or tid in ids or _s(pf.get("external_id") or "").upper() == tid:
            excerpt = _s(val.get("page_excerpt") or "") + " " + _s(val.get("description") or "")
            return {
                "technique_id": tid, "found": True, "source": "workspace_knowledge",
                "observation_id": oid, "name": _short(val.get("name") or val.get("title") or "", 240),
                "description": _short(val.get("description") or "", 600),
                "tactics": list(val.get("tactics") or [])[:10],
                "platforms": list(val.get("platforms") or [])[:15],
                "url": val.get("url") or (f"https://attack.mitre.org/techniques/{tid.split('.')[0]}/" +
                                           (f"{tid.split('.')[1]}/" if "." in tid else "")),
                "deprecated": bool(val.get("deprecated")) or bool(re.search(r"(?i)\bdeprecated\b", excerpt)),
                "revoked": bool(val.get("revoked")) or bool(re.search(r"(?i)\brevoked\b", excerpt)),
                "retrieved_at": obs.get("retrieved_at") or obs.get("ingested_at"),
                "untrusted_content": False,
                "trusted": True,
            }
    return None


def attack_lookup(ws, ids, *, online=False):
    """Validate/lookup ATT&CK IDs using workspace knowledge first; optional on-demand MITRE page retrieval."""
    if isinstance(ids, str):
        ids = [x.strip() for x in re.split(r"[,\s]+", ids) if x.strip()]
    out, errors, warnings = {}, [], []
    env = None
    adapter = executor = None
    if online:
        try:
            from .config import Redactor, Settings, load_env
            from .health import HealthTracker
            from .http import HttpExecutor
            from .registry import PROVIDERS
            from .providers.knowledge import KnowledgeAdapter
            settings = Settings.from_env()
            env = load_env(settings.env_path)
            redactor = Redactor(env)
            health = HealthTracker(settings, redactor)
            executor = HttpExecutor(settings, redactor, health=health)
            provider = next((p for p in PROVIDERS if p["id"] == "knowledge"), None)
            if not provider:
                raise RuntimeError("knowledge provider not registered")
            adapter = KnowledgeAdapter(provider, env, settings, redactor, executor)
        except Exception as exc:
            warnings.append(f"online_attack_lookup_unavailable:{type(exc).__name__}")
    for raw_id in ids:
        tid = _s(raw_id).upper().strip()
        if not ATTACK_TECHNIQUE_RE.match(tid):
            errors.append({"technique_id": raw_id, "code": "invalid_attack_technique_id",
                           "message": "ATT&CK technique IDs must match T#### or T####.###"})
            out[tid] = {"technique_id": tid, "found": False, "valid_syntax": False, "source": "syntax_check",
                        "deprecated": False, "revoked": False, "status": "invalid_syntax"}
            continue
        base_id = tid.split(".")[0]
        deprecated_map = ATTACK_DEPRECATED_REVOKED.get(tid) or ATTACK_DEPRECATED_REVOKED.get(base_id)
        entry = {"technique_id": tid, "found": False, "valid_syntax": True, "source": "unverified_offline",
                 "deprecated": bool(deprecated_map and deprecated_map.get("status") == "deprecated"),
                 "revoked": bool(deprecated_map and deprecated_map.get("status") == "revoked"),
                 "curated_note": deprecated_map.get("note") if deprecated_map else None,
                 "replacement": deprecated_map.get("replacement") if deprecated_map else None,
                 "status": "valid_syntax_unverified"}
        ws_hit = _attack_lookup_ws(ws, tid)
        if ws_hit:
            entry.update(ws_hit)
            entry["status"] = "deprecated" if entry["deprecated"] else ("revoked" if entry["revoked"] else "verified")
        elif online and adapter and executor:
            try:
                q = adapter.make_provider_query("lookup", {"type": "query", "canonical": tid},
                                                {"source": "mitre_attack", "query": tid})
                req = adapter.build_request("lookup", {"type": "query", "canonical": tid},
                                            {"source": "mitre_attack", "query": tid})
                q = req.pop("query", None) or q
                res = executor.request(req.pop("provider"), req.pop("method"), req.pop("url"), **req)
                parsed = adapter.parse_response(res, q)
                obs_list = parsed.get("observations") or []
                if obs_list:
                    val = obs_list[0].get("value") if isinstance(obs_list[0].get("value"), dict) else {}
                    txt = _s(val.get("page_excerpt") or "") + " " + _s(val.get("description") or "")
                    entry.update({
                        "found": True, "source": "mitre_attack_online", "name": _short(val.get("name") or "", 240),
                        "description": _short(val.get("description") or "", 600),
                        "tactics": list(val.get("tactics") or [])[:10],
                        "platforms": list(val.get("platforms") or [])[:15], "url": val.get("url"),
                        "deprecated": bool(re.search(r"(?i)\bdeprecated\b", txt)) or entry["deprecated"],
                        "revoked": bool(re.search(r"(?i)\brevoked\b", txt)) or entry["revoked"],
                        "retrieved_at": utc_now(), "trusted": True, "untrusted_content": False,
                    })
                    entry["status"] = "deprecated" if entry["deprecated"] else ("revoked" if entry["revoked"] else "verified")
                else:
                    entry["error"] = _short(res.error if hasattr(res, "error") else "", 180) or "no ATT&CK page result"
            except Exception as exc:
                entry["error"] = _arg_redact(f"{type(exc).__name__}: {exc}")[:200]
                warnings.append(f"online_attack_lookup_failed:{tid}")
        elif deprecated_map:
            entry["status"] = deprecated_map.get("status")
        out[tid] = entry
        if entry.get("deprecated") or entry.get("revoked") or entry.get("status") in ("deprecated", "revoked"):
            errors.append({"technique_id": tid, "code": "attack_technique_deprecated_or_revoked",
                           "message": f"{tid} is marked {entry.get('status')}" +
                                      (f"; replacement/review: {entry.get('replacement')}" if entry.get("replacement") else "")})
        elif online and not entry.get("found"):
            warnings.append(f"attack_online_lookup_not_found_or_failed:{tid}")
    ws_lookups = ws.data.setdefault("attack_lookups", {})
    for tid, entry in out.items():
        if entry.get("source") == "mitre_attack_online":
            ws_lookups[tid] = {k: entry.get(k) for k in ("technique_id", "name", "tactics", "platforms", "url",
                                                         "deprecated", "revoked", "status", "retrieved_at", "source")}
    ws.data["attack_lookups"] = dict(list(ws_lookups.items())[-150:])
    return {"schema_version": ATTACK_LOOKUP_SCHEMA, "lookups": out, "errors": errors, "warnings": warnings,
            "online_attempted": bool(online), "online_available": bool(adapter and executor)}


ATTACK_MAPPING_FIELDS = {
    "schema_version", "mapping_id", "technique_id", "domain", "tactic", "procedure",
    "mapping_rationale", "evidence_refs", "activity_basis", "confidence", "detection_opportunities",
    "telemetry_requirements", "status", "source_reported", "limitations", "deprecated", "revoked",
    "replacement", "lookup_source", "lookup_status",
}


def validate_attack_mapping(ws, raw, *, online=False, lookups=None):
    if not isinstance(raw, dict):
        raise DetectionInputError("ATT&CK mapping must be an object")
    unknown = set(raw) - ATTACK_MAPPING_FIELDS
    if unknown:
        raise DetectionInputError(f"ATT&CK mapping unknown field(s): {','.join(sorted(unknown)[:6])}")
    errors, warnings = [], []
    tid = _s(raw.get("technique_id") or "").strip().upper()
    if not tid:
        errors.append({"code": "attack_technique_id_required", "message": "technique_id is required"})
        return None, errors, warnings
    domain = _s(raw.get("domain") or "enterprise").lower()
    if domain not in ATTACK_DOMAINS:
        errors.append({"code": "invalid_attack_domain", "message": f"domain must be one of {', '.join(ATTACK_DOMAINS)}"})
    procedure = _s(raw.get("procedure") or "").strip()
    if len(procedure) < 8:
        errors.append({"code": "attack_procedure_required", "message": "procedure-level description is required (not only technique name/ID)"})
    rationale = _s(raw.get("mapping_rationale") or "").strip()
    if not rationale:
        errors.append({"code": "attack_mapping_rationale_required", "message": "mapping_rationale is required"})
    basis = _s(raw.get("activity_basis") or "").lower()
    if basis not in ACTIVITY_BASES:
        errors.append({"code": "invalid_activity_basis", "message": f"activity_basis must be one of {', '.join(ACTIVITY_BASES)}"})
    refs = raw.get("evidence_refs")
    if not isinstance(refs, list) or not refs:
        errors.append({"code": "attack_mapping_evidence_required", "message": "evidence_refs must be a non-empty list"})
        refs = []
    for ref in refs:
        if not _ref_exists(ws, ref):
            errors.append({"code": "attack_mapping_unknown_evidence_ref", "message": f"unknown evidence reference: {ref}"})
        elif not _ref_is_evidence(ws, ref):
            errors.append({"code": "attack_mapping_non_evidence_ref", "message": f"reference is not usable factual evidence: {ref}"})
    # Actor/family-only evidence is not sufficient to infer a technique.
    behavior_refs = []
    actor_only_refs = []
    for ref in refs:
        pools = _ref_pools(ws)
        feat = (pools.get("features") or {}).get(ref)
        cand = (pools.get("candidates") or {}).get(ref)
        if feat and feat.get("subtype") in ("source_reported_actor", "observed_actor_label") or \
                cand and cand.get("candidate_type") in ("known_actor", "provisional_actor"):
            actor_only_refs.append(ref)
        else:
            behavior_refs.append(ref)
    if refs and not behavior_refs:
        errors.append({"code": "technique_inferred_from_actor_or_family_alone",
                       "message": "ATT&CK mappings require behavioral/technical evidence, not actor/family labels alone"})
    # Forbidden overclaims / numeric percentages / actor assertions in narrative fields.
    for field in ("procedure", "mapping_rationale"):
        for code in _assertive_forbidden(_s(raw.get(field))):
            errors.append({"code": f"attack_mapping_{code}",
                           "message": f"Unsupported assertion in {field}"})
    if not _s(raw.get("detection_opportunities")):
        warnings.append("attack_mapping_detection_opportunities_empty")
    if not _s(raw.get("telemetry_requirements")):
        warnings.append("attack_mapping_telemetry_requirements_empty")
    confidence = _s(raw.get("confidence") or "low")
    if confidence not in ("unassessed", "low", "moderate", "high"):
        errors.append({"code": "invalid_attack_mapping_confidence", "message": "confidence must be qualitative"})
    lk = (lookups or {}).get(tid) or ((ws.data.get("attack_lookups") or {}).get(tid))
    if not lk:
        lk = attack_lookup(ws, [tid], online=False)["lookups"].get(tid)
    if lk.get("deprecated") or lk.get("revoked") or lk.get("status") in ("deprecated", "revoked"):
        errors.append({"code": "attack_technique_deprecated_or_revoked",
                       "message": f"{tid} is {lk.get('status') or 'deprecated/revoked'}" +
                                  (f" (replacement/review: {lk.get('replacement')})" if lk.get("replacement") else "")})
    if lk.get("status") == "valid_syntax_unverified" or not lk.get("valid_syntax", True):
        warnings.append(f"attack_deprecation_status_unverified_offline:{tid}")
    if lk.get("source") and lk.get("source") != "unverified_offline":
        pass
    else:
        warnings.append(f"attack_lookup_not_retrieved_on_demand:{tid}")
    rec = {
        "schema_version": ATTACK_MAPPING_SCHEMA,
        "mapping_id": raw.get("mapping_id") or ("amap_" + _hid({"tid": tid, "domain": domain, "proc": procedure,
                                                              "refs": sorted(map(str, refs))}, 14)),
        "technique_id": tid, "domain": domain, "tactic": _short(_redact(raw.get("tactic") or ""), 120),
        "procedure": _short(_redact(procedure), 700),
        "mapping_rationale": _short(_redact(rationale), 700),
        "evidence_refs": sorted(set(map(str, refs))),
        "activity_basis": basis, "confidence": confidence,
        "detection_opportunities": _short(_redact(raw.get("detection_opportunities") or ""), 600),
        "telemetry_requirements": _short(_redact(raw.get("telemetry_requirements") or ""), 500),
        "status": "validated" if not errors else "rejected",
        "source_reported": bool(raw.get("source_reported") or basis == "source_reported_behavior"),
        "limitations": _short(_redact(raw.get("limitations") or ""), 500),
        "deprecated": bool(lk.get("deprecated")), "revoked": bool(lk.get("revoked")),
        "replacement": lk.get("replacement"),
        "lookup_source": lk.get("source"), "lookup_status": lk.get("status"),
        "lookup_url": lk.get("url"), "lookup_name": lk.get("name"),
        "validated_at": utc_now(), "validation_errors": errors, "validation_warnings": warnings,
    }
    return rec, errors, warnings


DETECTION_INPUT_FIELDS = {
    "schema_version", "detection_id", "format", "name", "description", "detection_objective",
    "objective", "targeted_behavior", "evidence_refs", "context", "telemetry", "attack_mappings",
    "logic", "field_assumptions", "platform", "schema_version_requirements", "expected_positive",
    "potential_false_positives", "false_positives", "benign_explanations", "limitations", "blind_spots",
    "tuning_recommendations", "severity", "tags", "confidence", "fixtures", "validation_method",
    "source_reported", "provenance", "notes",
}
FIXTURE_FIELDS = {"positive_text", "negative_text", "positive_events", "negative_events",
                  "product", "category", "service", "positive_hash", "negative_hash"}
REQUIRED_LIST_FIELDS = ("telemetry", "potential_false_positives", "limitations", "tuning_recommendations")
QUERY_FORMATS = {"sigma", "sentinel_kql", "defender_xdr_kql", "splunk_spl", "elastic_esql", "elastic_eql",
                 "elastic_kql", "elastic_lucene", "osquery", "velociraptor", "suricata", "snort", "zeek",
                 "hunting_hypothesis"}
VALIDATION_STATE_LABELS = {
    "generated_unvalidated": "Generated / unvalidated",
    "syntax_validated": "Syntax validated",
    "fixture_tested": "Fixture tested",
    "environment_tested": "Environment tested",
    "manual_review_required": "Manual review required",
    "validation_unavailable_or_blocked": "Validation unavailable or blocked",
}


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [v] if v.strip() else []
    if isinstance(v, list):
        return [_s(x) for x in v if _s(x).strip()]
    return [_s(v)]


def _norm_fixtures(raw):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DetectionInputError("fixtures must be an object")
    unk = set(raw) - FIXTURE_FIELDS
    if unk:
        raise DetectionInputError(f"fixtures unknown field(s): {','.join(sorted(unk))}")
    out = {}
    for k in ("positive_text", "negative_text", "product", "category", "service", "positive_hash", "negative_hash"):
        if raw.get(k) not in (None, ""):
            if not isinstance(raw.get(k), str):
                raise DetectionInputError(f"fixtures.{k} must be a string")
            out[k] = _short(raw[k], 16000)
    for k in ("positive_events", "negative_events"):
        if raw.get(k) is not None:
            if not isinstance(raw.get(k), list) or len(raw[k]) > 20:
                raise DetectionInputError(f"fixtures.{k} must be a list of <= 20 event objects")
            if not all(isinstance(x, dict) for x in raw[k]):
                raise DetectionInputError(f"fixtures.{k} entries must be JSON objects")
            out[k] = raw[k]
    return out


def _spec_validate_fields(ws, raw, *, online_attack=False):
    if not isinstance(raw, dict):
        raise DetectionInputError("detection specification must be an object")
    unknown = set(raw) - DETECTION_INPUT_FIELDS
    if unknown:
        raise DetectionInputError(f"detection unknown field(s): {','.join(sorted(unknown)[:8])}")
    fmt = _s(raw.get("format") or "").lower().replace("-", "_")
    if fmt not in DETECTION_FORMATS:
        raise DetectionInputError(f"unsupported detection format: {fmt or '(missing)'} (choose from {', '.join(sorted(DETECTION_FORMATS))})")
    name = _s(raw.get("name")).strip()
    if not name or len(name) > 180:
        raise DetectionInputError("detection name is required (<=180 chars)")
    logic = raw.get("logic")
    if isinstance(logic, (dict, list)):
        logic = json.dumps(logic, ensure_ascii=False, indent=2)
    logic = _s(logic)
    if not logic.strip():
        raise DetectionInputError(f"detection {name}: logic is required")
    errs = []
    fmeta = DETECTION_FORMATS[fmt]
    description = _short(_redact(raw.get("description") or ""), 700)
    objective = _short(_redact(raw.get("detection_objective") or raw.get("objective") or ""), 600)
    targeted = _short(_redact(raw.get("targeted_behavior") or ""), 600)
    context = _short(_redact(raw.get("context") or ""), 700)
    if not objective.strip():
        errs.append({"code": "detection_objective_required", "message": "detection_objective is required"})
    if not targeted.strip():
        errs.append({"code": "detection_targeted_behavior_required", "message": "targeted_behavior is required"})
    if not description.strip():
        errs.append({"code": "detection_description_required", "message": "description is required"})
    if not context.strip():
        errs.append({"code": "detection_context_required", "message": "applicable context is required"})
    refs = raw.get("evidence_refs")
    if not isinstance(refs, list) or not refs:
        errs.append({"code": "detection_evidence_required", "message": "evidence_refs must be a non-empty list"})
        refs = []
    refs = [str(r) for r in refs]
    if len(refs) > 30:
        raise DetectionInputError("detection evidence_refs exceeds 30 references")
    for ref in refs:
        if not _ref_exists(ws, ref):
            errs.append({"code": "detection_unknown_evidence_ref", "message": f"unknown evidence reference: {ref}"})
        elif not _ref_is_evidence(ws, ref):
            errs.append({"code": "detection_non_evidence_ref", "message": f"reference is not usable factual evidence: {ref}"})
    # Reject actor/family-label-only evidence as detection basis.
    pools = _ref_pools(ws)
    behavior_refs = []
    for ref in refs:
        f = (pools.get("features") or {}).get(ref)
        c = (pools.get("candidates") or {}).get(ref)
        if (f and f.get("subtype") in ("source_reported_actor", "observed_actor_label")) or \
                (c and c.get("candidate_type") in ("known_actor", "provisional_actor")):
            continue
        behavior_refs.append(ref)
    if refs and not behavior_refs:
        errs.append({"code": "detection_evidence_actor_label_only",
                     "message": "detections require technical/behavioral evidence, not actor/family labels alone"})
    lists = {}
    for f in ("telemetry", "field_assumptions", "potential_false_positives", "benign_explanations",
              "limitations", "blind_spots", "tuning_recommendations"):
        src = raw.get(f)
        if f == "potential_false_positives" and src is None:
            src = raw.get("false_positives")
        lists[f] = _as_list(src)
    for f in ("telemetry", "field_assumptions", "potential_false_positives", "benign_explanations",
              "limitations", "blind_spots", "tuning_recommendations"):
        if not lists[f]:
            errs.append({"code": f"detection_{f}_required", "message": f"{f} must be non-empty"})
    expected_positive = _short(_redact(raw.get("expected_positive") or ""), 500)
    if not expected_positive.strip():
        errs.append({"code": "detection_expected_positive_required", "message": "expected_positive description is required"})
    attack_ids = raw.get("attack_mappings")
    if isinstance(attack_ids, str):
        attack_ids = [x.strip() for x in re.split(r"[,\s]+", attack_ids) if x.strip()]
    if not isinstance(attack_ids, list) or not attack_ids:
        errs.append({"code": "detection_attack_mapping_required", "message": "attack_mappings must contain at least one ATT&CK technique ID"})
        attack_ids = []
    attack_ids = [str(x).strip().upper() for x in attack_ids if _s(x).strip()]
    attack_lookups = attack_lookup(ws, attack_ids, online=online_attack) if attack_ids else {"lookups": {}, "errors": [], "warnings": []}
    for e in attack_lookups.get("errors") or []:
        errs.append({"code": "detection_" + e.get("code", "attack_error"),
                     "message": f"ATT&CK mapping {e.get('technique_id')}: {e.get('message')}"})
    for field in ("name", "description", "detection_objective", "targeted_behavior", "context", "expected_positive"):
        val = {"name": name, "description": description, "detection_objective": objective,
               "targeted_behavior": targeted, "context": context, "expected_positive": expected_positive}.get(field, "")
        for code in _assertive_forbidden(_s(val)):
            errs.append({"code": f"detection_{code}", "message": f"unsupported assertion in {field}"})
    # Actor-specific claim in detection metadata requires source-reported actor grounding.
    actor_claim = re.search(r"(?i)\b(?:attributed to|associated with|used by|operated by|linked to)\s+(?:apt|unc|fin|ta\d|group|actor|threat actor)\b|\bapt[- ]?\d+\b|\bunc\d{4}\b|\bfin\d{1,2}\b", " ".join([name, description, context, objective]))
    if actor_claim:
        grounded = False
        for ref in refs:
            f = (pools.get("features") or {}).get(ref)
            if f and f.get("subtype") in ("source_reported_actor", "observed_actor_label"):
                grounded = True
            for aid, a in (pools.get("attribution_assessments") or {}).items():
                if ref == aid and any((sc or {}).get("conclusion_status") in ("assessed", "provisional")
                                      for s, sc in (a.get("attribution_conclusions_by_scope") or {}).items()
                                      if s in ("threat_actor_association", "campaign_association", "activity_cluster")):
                    grounded = True
        if not grounded:
            errs.append({"code": "detection_unsupported_actor_claim",
                         "message": "actor-specific detection context requires source-reported actor evidence or accepted attribution scope"})
    severity = _s(raw.get("severity") or "medium").lower()
    if severity not in ("informational", "low", "medium", "high", "critical"):
        errs.append({"code": "invalid_detection_severity", "message": "severity must be informational|low|medium|high|critical"})
    confidence = _s(raw.get("confidence") or "low").lower()
    if confidence not in ("unassessed", "low", "moderate", "high"):
        errs.append({"code": "invalid_detection_confidence", "message": "confidence must be unassessed|low|moderate|high"})
    tags = _as_list(raw.get("tags"))[:15]
    platform = _short(_redact(raw.get("platform") or fmeta["platform"]), 300)
    schema_req = _short(_redact(raw.get("schema_version_requirements") or
                                f"{fmeta['label']} compatible schema/version as stated by platform; field names require environment mapping"), 500)
    fixtures = _norm_fixtures(raw.get("fixtures"))
    tlp = _strictest_tlp(ws, refs)
    logic = _short(_redact(logic), 30000)
    spec = {
        "format": fmt, "name": _short(_redact(name), 180), "description": description,
        "detection_objective": objective, "targeted_behavior": targeted, "context": context,
        "evidence_refs": sorted(set(refs)), "telemetry": lists["telemetry"][:25],
        "field_assumptions": lists["field_assumptions"][:25], "potential_false_positives": lists["potential_false_positives"][:25],
        "benign_explanations": lists["benign_explanations"][:25], "limitations": lists["limitations"][:25],
        "blind_spots": lists["blind_spots"][:25], "tuning_recommendations": lists["tuning_recommendations"][:25],
        "expected_positive": expected_positive, "attack_mappings": attack_ids,
        "logic": logic, "platform": platform, "schema_version_requirements": schema_req,
        "severity": severity, "tags": tags, "confidence": confidence, "fixtures": fixtures,
        "validation_method": _short(_redact(raw.get("validation_method") or "deterministic validation pipeline"), 400),
        "source_reported": bool(raw.get("source_reported")),
        "provenance": raw.get("provenance") if isinstance(raw.get("provenance"), list) else [{"source": "detection_input"}],
        "notes": _short(_redact(raw.get("notes") or ""), 500), "tlp": tlp,
        "attack_lookups": attack_lookups,
    }
    return spec, errs, attack_lookups


def _generic_detection_issues(spec):
    fmt, logic = spec["format"], spec["logic"]
    issues = []
    def generic_val(v):
        s = _s(v).strip().lower().strip("'\"")
        return s in GENERIC_DETECTION_TOKENS or len(s) < 4
    if fmt in ("yara", "yara_x"):
        if not re.search(r"(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*", logic):
            issues.append("yara_rule_declaration_missing")
        if not re.search(r"(?m)^\s*condition\s*:", logic):
            issues.append("yara_condition_missing")
        strings = re.findall(r'\$[A-Za-z0-9_]+\s*=\s*"([^"]*)"', logic)
        if not strings and not re.search(r'hashi?\.(?:sha256|md5|sha1)|hash\.', logic) and "hash." not in logic:
            issues.append("yara_rule_has_no_strings_or_hash_evidence")
        if strings and all((len(s) < 8 or generic_val(s)) for s in strings) and "hash." not in logic:
            issues.append("yara_rule_only_generic_or_short_strings")
        if re.search(r"(?i)condition\s*:\s*true\b", logic):
            issues.append("yara_rule_unconditional_match_all")
        if any(len(s) > 200 for s in strings):
            issues.append("yara_string_too_long")
    elif fmt == "sigma":
        try:
            doc = yaml.safe_load(logic)
        except Exception as exc:
            issues.append(f"sigma_yaml_invalid:{type(exc).__name__}")
            return issues
        if not isinstance(doc, dict):
            issues.append("sigma_rule_not_mapping")
            return issues
        for k in ("title", "logsource", "detection", "level"):
            if not doc.get(k):
                issues.append(f"sigma_{k}_missing")
        det = doc.get("detection") if isinstance(doc.get("detection"), dict) else {}
        sel_keys = [k for k in det if k != "condition"]
        if not sel_keys:
            issues.append("sigma_detection_selection_missing")
        all_vals = []
        selective = False
        for k in sel_keys:
            block = det.get(k)
            if isinstance(block, dict):
                for fld, val in block.items():
                    vals = val if isinstance(val, list) else [val]
                    for v in vals:
                        all_vals.append(v)
                        if not isinstance(v, str):
                            continue
                        sv = v.strip("*'\"")
                        if len(sv) < 6 or generic_val(sv):
                            continue
                        fl = str(fld).lower()
                        if "|endswith" in fl or "|startswith" in fl:
                            if sv.lower().endswith((".exe", ".dll", ".ps1", ".js", ".vbs", ".bat", ".cmd")) and "\\" not in sv and "/" not in sv:
                                continue
                            selective = True
                        elif any(x in fl for x in ("contains", "matches", "re", "base64", "crc32", "imphash")):
                            selective = True
                        elif fl.startswith("image") and ("\\" in sv or "/" in sv) and len(sv) >= 10:
                            selective = True
                        elif fl in ("commandline", "parentcommandline", "targetfilename", "registrykey") and len(sv) >= 10:
                            selective = True
            elif isinstance(block, list):
                all_vals.extend(block)
        # Explicit distinctive combination: path + filename or observed unique command substring.
        joined = json.dumps(det, default=str).lower()
        if len(sel_keys) >= 1 and len(det.get(sel_keys[0]) if isinstance(det.get(sel_keys[0]), dict) else {}) >= 2:
            selective = selective or any(len(_s(v).strip("*'\"")) >= 6 and not generic_val(v) for v in all_vals)
        if not selective:
            issues.append("sigma_rule_broad_or_generic_selection")
        cond = _s(det.get("condition") or "")
        if not cond.strip():
            issues.append("sigma_condition_missing")
        if cond.strip() in ("them", "all of them") and not selective:
            issues.append("sigma_rule_broad_condition")
        if doc.get("level") and str(doc.get("level")).lower() not in ("informational", "low", "medium", "high", "critical"):
            issues.append("sigma_level_invalid")
    elif fmt in ("hash_artifact_match",):
        try:
            obj = json.loads(logic)
        except Exception:
            issues.append("hash_artifact_logic_not_json")
            return issues
        if not isinstance(obj, dict):
            issues.append("hash_artifact_logic_not_object"); return issues
        has = [v for v in (obj.get("sha256") or []) if isinstance(v, str)]
        vals = []
        if isinstance(obj.get("sha256"), str): has = [obj["sha256"]]
        for h in has:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", h):
                issues.append("hash_artifact_invalid_sha256")
        for k, ln in (("md5", 32), ("sha1", 40)):
            vs = obj.get(k) if isinstance(obj.get(k), list) else ([obj[k]] if obj.get(k) else [])
            for h in vs:
                if not isinstance(h, str) or not re.fullmatch(rf"[0-9a-fA-F]{{{ln}}}", h):
                    issues.append(f"hash_artifact_invalid_{k}")
                vals.append(h)
        if not has and not any(obj.get(k) for k in ("md5", "sha1")):
            names = obj.get("filenames") or obj.get("artifact_names") or []
            names = names if isinstance(names, list) else [names]
            if not names or all(generic_val(n) for n in names):
                issues.append("hash_artifact_requires_valid_hash_or_distinctive_artifact")
    elif fmt == "string_signature":
        try:
            obj = json.loads(logic)
            vals = obj if isinstance(obj, list) else (obj.get("strings") if isinstance(obj, dict) else None)
        except Exception:
            vals = [logic] if logic.strip() else []
        if not isinstance(vals, list) or not vals:
            issues.append("string_signature_empty")
        else:
            strs = [_s(v) for v in vals if _s(v).strip()]
            if not strs or all(len(s) < 8 or generic_val(s) for s in strs):
                issues.append("string_signature_only_generic_or_short_strings")
    elif fmt in ("sentinel_kql", "defender_xdr_kql"):
        if not logic.strip():
            issues.append("query_empty")
        if len(logic) > 20000:
            issues.append("query_too_long")
        if not re.search(r"\b(where|search|filter|project|summarize|find|take)\b", logic, re.I):
            issues.append("kql_query_missing_filter_or_projection")
        if re.search(r"(?i)^\s*(?:search\s+)?\*\s*$", logic):
            issues.append("kql_query_match_all")
    elif fmt in ("splunk_spl",):
        if "|" not in logic and not re.search(r"(?i)^\s*search\s+\S+", logic):
            issues.append("splunk_query_missing_search_or_pipe")
        if re.search(r"(?i)^\s*search\s+\*\s*$", logic) or "index=*" in logic.lower() and "|" not in logic:
            issues.append("splunk_query_match_all")
    elif fmt in ("elastic_esql",):
        if not re.search(r"(?i)^\s*(from|row)\b", logic):
            issues.append("esql_query_must_start_with_from_or_row")
        if not re.search(r"\bwhere\b|\blimit\b|\beval\b|\benrich\b|\bdissect\b|\bgrok\b", logic, re.I):
            issues.append("esql_query_missing_filter_or_transform")
    elif fmt in ("elastic_eql",):
        if not re.search(r"(?i)\b(sequence|any|where|by)\b", logic):
            issues.append("eql_query_missing_event_condition")
    elif fmt in ("elastic_lucene", "elastic_kql"):
        if not (re.search(r"[A-Za-z0-9_]+:\s*\S+", logic) or re.search(r"\b(where|search|filter|project)\b", logic, re.I)):
            issues.append("elastic_query_missing_field_value_or_filter")
        if re.fullmatch(r"\s*\*.*", logic) and ":" not in logic:
            issues.append("elastic_query_match_all")
    elif fmt in ("osquery",):
        if not re.search(r"(?i)^\s*select\b", logic) or not re.search(r"(?i)^\s*select\b[\s\S]*\bfrom\b", logic):
            issues.append("osquery_requires_select_from")
        if not re.search(r"(?i)\bwhere\b", logic):
            issues.append("osquery_query_missing_where_clause")
    elif fmt in ("velociraptor",):
        if not re.search(r"(?i)\bselect\b", logic) or not re.search(r"(?i)\bfrom\b", logic):
            issues.append("vql_requires_select_from")
        if not re.search(r"(?i)\bwhere\b", logic):
            issues.append("vql_query_missing_where_clause")
    elif fmt in ("suricata", "snort"):
        if not re.match(r"^\s*alert\s+\w+\s+\S+\s+\S+\s+->\s+\S+\s+\S+\s*\(", logic):
            issues.append(f"{fmt}_rule_header_invalid")
        if "sid:" not in logic or ";" not in logic:
            issues.append(f"{fmt}_rule_sid_or_options_missing")
        if not re.search(r'(?i)\bcontent:\s*"[^"]{6,}"', logic) and not re.search(r"(?i)\b(pcre|xbits|byte_test|ja3|dns_query):", logic):
            issues.append(f"{fmt}_rule_missing_distinctive_match")
    elif fmt == "zeek":
        if "module " not in logic and "event " not in logic:
            issues.append("zeek_script_missing_module_or_event")
        if len(logic) < 40:
            issues.append("zeek_script_too_short")
    elif fmt == "hunting_hypothesis":
        try:
            obj = json.loads(logic)
        except Exception:
            issues.append("hunting_hypothesis_logic_must_be_json"); return issues
        if not isinstance(obj, dict):
            issues.append("hunting_hypothesis_not_object"); return issues
        for k in ("hypothesis", "data_sources", "queries"):
            if not obj.get(k):
                issues.append(f"hunting_hypothesis_{k}_missing")
        if not any(_s(q).strip() for q in (obj.get("queries") if isinstance(obj.get("queries"), list) else [obj.get("queries")])):
            issues.append("hunting_hypothesis_queries_empty")
    return issues


def _static_structure_issues(fmt, logic):
    if fmt in ("yara", "yara_x", "sigma"):
        return _generic_detection_issues({"format": fmt, "logic": logic})
    # For platform formats, reuse generic checks (structural only; no authoritative validator).
    return _generic_detection_issues({"format": fmt, "logic": logic})


def _run(cmd, timeout=25):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"cmd": [str(x) for x in cmd], "rc": r.returncode,
                "stdout": _short(r.stdout or "", 4000), "stderr": _short(r.stderr or "", 2000)}
    except FileNotFoundError:
        return {"cmd": [str(x) for x in cmd], "rc": 127, "stdout": "", "stderr": "validator binary not found"}
    except subprocess.TimeoutExpired:
        return {"cmd": [str(x) for x in cmd], "rc": 124, "stdout": "", "stderr": "validator timed out"}
    except Exception as exc:
        return {"cmd": [str(x) for x in cmd], "rc": 125, "stdout": "", "stderr": _arg_redact(f"{type(exc).__name__}: {exc}")[:300]}


def _validator_versions(disabled=None):
    disabled = set(disabled or ())
    out = {}
    for name, cmd in (("yara", ["yara", "--version"]), ("yr", ["yr", "--version"]),
                      ("sigma", ["sigma", "version"]), ("chainsaw", ["chainsaw", "--version"])):
        if name in disabled:
            out[name] = {"available": False, "version": None, "disabled": True}
            continue
        exe = shutil.which(cmd[0])
        if not exe:
            out[name] = {"available": False, "version": None, "path": None}
            continue
        r = _run([exe] + cmd[1:], timeout=8)
        ver = (r.get("stdout") or r.get("stderr") or "").strip().splitlines()
        out[name] = {"available": r.get("rc") == 0 or name == "sigma", "version": (ver[0] if ver else None),
                     "path": exe}
    return out


def _rule_name_yara(logic):
    m = re.search(r"(?m)^\s*rule\s+([A-Za-z_][A-Za-z0-9_]*)", logic)
    return m.group(1) if m else None


def _validate_yara(spec, fmt, tmp, *, disabled=None):
    disabled = set(disabled or ())
    vname = "yara" if fmt == "yara" else "yr"
    details = {"validator": vname, "checks": {}, "errors": [], "warnings": []}
    has_fixture = bool(spec["fixtures"].get("positive_text") is not None and spec["fixtures"].get("negative_text") is not None)
    if vname in disabled or not shutil.which(vname):
        details["status"] = "validation_unavailable_or_blocked"
        details["reason"] = f"{vname} validator unavailable or disabled"
        return details, None
    rule_file = Path(tmp) / f"rule_{_hid(spec['logic'], 8)}.yar"
    rule_file.write_text(spec["logic"], encoding="utf-8")
    probe = Path(tmp) / "probe.bin"
    probe.write_bytes(b"MZ\x90\x00")
    rule_name = _rule_name_yara(spec["logic"])
    if fmt == "yara":
        r = _run(["yara", "-w", str(rule_file), str(probe)])
        details["checks"]["syntax"] = r
        if r["rc"] != 0:
            details["errors"].append(f"yara_syntax_invalid:{_short((r['stderr'] or r['stdout']).strip(), 300)}")
            details["status"] = "generated_unvalidated"
            return details, None
        details["syntax_valid"] = True
        if has_fixture:
            pos = Path(tmp) / "pos.bin"; neg = Path(tmp) / "neg.bin"
            pos.write_bytes(spec["fixtures"]["positive_text"].encode("utf-8", "replace"))
            neg.write_bytes(spec["fixtures"]["negative_text"].encode("utf-8", "replace"))
            rp = _run(["yara", "-w", str(rule_file), str(pos)])
            rn = _run(["yara", "-w", str(rule_file), str(neg)])
            details["checks"]["fixture_positive"] = rp; details["checks"]["fixture_negative"] = rn
            pos_ok = rp["rc"] == 0 and (rule_name and rule_name in rp["stdout"] or bool(rp["stdout"].strip()))
            neg_ok = rn["rc"] == 0 and not (rule_name and rule_name in rn["stdout"]) and not bool(rn["stdout"].strip())
            details["fixture_tested"] = bool(pos_ok and neg_ok)
            details["positive_match"] = bool(pos_ok); details["negative_match"] = bool(neg_ok)
            if not pos_ok:
                details["errors"].append("detection_positive_fixture_not_matched")
            if not neg_ok:
                details["errors"].append("detection_negative_fixture_matched")
            details["status"] = "fixture_tested" if pos_ok and neg_ok else "generated_unvalidated"
        else:
            details["status"] = "syntax_validated"
        return details, None
    else:
        r = _run(["yr", "check", str(rule_file)])
        details["checks"]["syntax"] = r
        if r["rc"] != 0:
            details["errors"].append(f"yara_x_syntax_invalid:{_short((r['stderr'] or r['stdout']).strip(), 300)}")
            details["status"] = "generated_unvalidated"
            return details, None
        details["syntax_valid"] = True
        if has_fixture:
            pos = Path(tmp) / "pos.bin"; neg = Path(tmp) / "neg.bin"
            pos.write_bytes(spec["fixtures"]["positive_text"].encode("utf-8", "replace"))
            neg.write_bytes(spec["fixtures"]["negative_text"].encode("utf-8", "replace"))
            rp = _run(["yr", "scan", str(rule_file), str(pos)])
            rn = _run(["yr", "scan", str(rule_file), str(neg)])
            details["checks"]["fixture_positive"] = rp; details["checks"]["fixture_negative"] = rn
            pos_ok = rp["rc"] == 0 and (rule_name and rule_name in rp["stdout"] or bool(rp["stdout"].strip()))
            neg_ok = rn["rc"] == 0 and not (rule_name and rule_name in rn["stdout"]) and not bool(rn["stdout"].strip())
            details["fixture_tested"] = bool(pos_ok and neg_ok)
            details["positive_match"] = bool(pos_ok); details["negative_match"] = bool(neg_ok)
            if not pos_ok:
                details["errors"].append("detection_positive_fixture_not_matched")
            if not neg_ok:
                details["errors"].append("detection_negative_fixture_matched")
            details["status"] = "fixture_tested" if pos_ok and neg_ok else "generated_unvalidated"
        else:
            details["status"] = "syntax_validated"
        return details, None


def _sigma_match_count(stdout):
    txt = stdout or ""
    ms = [int(m.group(1)) for m in re.finditer(r"(\d+)\s+match(?:es)?\s+of", txt)]
    if ms:
        return sum(ms)
    # Some versions report individual match blocks; fall back to event match sections.
    return len(re.findall(r"(?m)^\s*event:\s", txt))


def _validate_sigma(spec, tmp, *, disabled=None):
    disabled = set(disabled or ())
    details = {"validator": "chainsaw_lint+sigma_match", "checks": {}, "errors": [], "warnings": []}
    fx = spec["fixtures"]
    has_fixture = bool(fx.get("positive_events") and fx.get("negative_events"))
    try:
        doc = yaml.safe_load(spec["logic"])
    except Exception as exc:
        details["errors"].append(f"sigma_yaml_invalid:{type(exc).__name__}")
        details["status"] = "generated_unvalidated"; return details
    if not isinstance(doc, dict):
        details["errors"].append("sigma_rule_not_mapping")
        details["status"] = "generated_unvalidated"; return details
    if "chainsaw" in disabled or not shutil.which("chainsaw"):
        details["status"] = "validation_unavailable_or_blocked"
        details["reason"] = "chainsaw validator unavailable or disabled"
        return details
    rule_file = Path(tmp) / f"rule_{_hid(spec['logic'], 8)}.yml"
    rule_file.write_text(spec["logic"], encoding="utf-8")
    r = _run(["chainsaw", "lint", "--kind", "sigma", str(rule_file)])
    details["checks"]["syntax"] = r
    if r["rc"] != 0:
        details["errors"].append(f"sigma_syntax_invalid:{_short((r['stderr'] or r['stdout']).strip(), 300)}")
        details["status"] = "generated_unvalidated"; return details
    details["syntax_valid"] = True
    if not has_fixture:
        details["status"] = "syntax_validated"
        details["warnings"].append("sigma_fixture_events_not_provided")
        return details
    if "sigma" in disabled or not shutil.which("sigma"):
        details["status"] = "validation_unavailable_or_blocked"
        details["reason"] = "sigma CLI fixture validator unavailable or disabled"
        return details
    ls = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
    category = fx.get("category") or ls.get("category")
    product = fx.get("product") or ls.get("product")
    service = fx.get("service") or ls.get("service")
    args = []
    if category: args += ["--category", str(category)]
    if product: args += ["--product", str(product)]
    if service: args += ["--service", str(service)]
    def run_match(events, label):
        ef = Path(tmp) / f"{label}.jsonl"
        ef.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")
        return _run(["sigma", "match", str(rule_file), "-e", str(ef)] + args, timeout=30)
    rp = run_match(fx["positive_events"], "positive")
    rn = run_match(fx["negative_events"], "negative")
    details["checks"]["fixture_positive"] = rp; details["checks"]["fixture_negative"] = rn
    pos_count = _sigma_match_count(rp.get("stdout", "")); neg_count = _sigma_match_count(rn.get("stdout", ""))
    pos_ok = rp["rc"] == 0 and pos_count >= 1
    neg_ok = rn["rc"] == 0 and neg_count == 0
    details["fixture_tested"] = bool(pos_ok and neg_ok)
    details["positive_match"] = bool(pos_ok); details["negative_match"] = bool(neg_ok)
    details["positive_match_count"] = pos_count; details["negative_match_count"] = neg_count
    if not pos_ok:
        details["errors"].append("detection_positive_fixture_not_matched")
    if not neg_ok:
        details["errors"].append("detection_negative_fixture_matched")
    if rp["rc"] != 0 or rn["rc"] != 0:
        details["status"] = "validation_unavailable_or_blocked"
        details["reason"] = "sigma match execution error"
    else:
        details["status"] = "fixture_tested" if pos_ok and neg_ok else "generated_unvalidated"
    return details


def _validate_hash_string(spec, fmt):
    details = {"validator": "deterministic_spec_matcher", "checks": {}, "errors": [], "warnings": []}
    fx = spec["fixtures"]
    pos = fx.get("positive_text")
    neg = fx.get("negative_text")
    if fmt == "hash_artifact_match":
        try:
            obj = json.loads(spec["logic"])
        except Exception:
            details["errors"].append("hash_artifact_logic_not_json"); details["status"] = "generated_unvalidated"; return details
        hashes = []
        for k in ("sha256", "md5", "sha1"):
            v = obj.get(k)
            hashes += (v if isinstance(v, list) else ([v] if v else []))
        hashes = [str(x).lower() for x in hashes if x]
        details["syntax_valid"] = True
        if pos is not None and neg is not None:
            hpos = hashlib.sha256(pos.encode()).hexdigest(); hneg = hashlib.sha256(neg.encode()).hexdigest()
            md5pos = hashlib.md5(pos.encode()).hexdigest(); md5neg = hashlib.md5(neg.encode()).hexdigest()
            sha1pos = hashlib.sha1(pos.encode()).hexdigest(); sha1neg = hashlib.sha1(neg.encode()).hexdigest()
            def matches(h):
                hl = h.lower()
                return hl in hashes or hl in (hpos, md5pos, sha1pos)
            pos_ok = any(h.lower() in hashes for h in (hpos, md5pos, sha1pos))
            neg_ok = not any(h.lower() in hashes for h in (hneg, md5neg, sha1neg))
            details["positive_match"] = pos_ok; details["negative_match"] = neg_ok
            details["fixture_tested"] = bool(pos_ok and neg_ok)
            if not pos_ok: details["errors"].append("detection_positive_fixture_not_matched")
            if not neg_ok: details["errors"].append("detection_negative_fixture_matched")
            details["status"] = "fixture_tested" if pos_ok and neg_ok else "generated_unvalidated"
        else:
            details["status"] = "syntax_validated"
            details["warnings"].append("hash_fixture_preimage_not_provided_precomputed_hashes_allow_fixture_test")
        return details
    # string_signature
    try:
        obj = json.loads(spec["logic"])
        vals = obj if isinstance(obj, list) else (obj.get("strings") if isinstance(obj, dict) else None)
    except Exception:
        vals = [spec["logic"]]
    vals = [_s(v) for v in (vals or []) if _s(v)]
    details["syntax_valid"] = True
    if pos is not None and neg is not None:
        pos_ok = any(v in pos for v in vals)
        neg_ok = not any(v in neg for v in vals)
        details["positive_match"] = pos_ok; details["negative_match"] = neg_ok
        details["fixture_tested"] = bool(pos_ok and neg_ok)
        if not pos_ok: details["errors"].append("detection_positive_fixture_not_matched")
        if not neg_ok: details["errors"].append("detection_negative_fixture_matched")
        details["status"] = "fixture_tested" if pos_ok and neg_ok else "generated_unvalidated"
    else:
        details["status"] = "syntax_validated"
    return details


def _validate_no_external_format(spec, fmt, *, use_external_validators=True, disabled=None):
    details = {"validator": "static_structure_check", "checks": {}, "errors": [], "warnings": []}
    issues = _static_structure_issues(fmt, spec["logic"])
    details["static_issues"] = issues
    details["checks"]["static_structure"] = {"issues": issues, "passed": not issues}
    if issues:
        details["errors"].extend(f"detection_static_syntax_invalid:{x}" for x in issues)
        details["status"] = "generated_unvalidated"
        return details
    details["syntax_valid"] = True
    if not use_external_validators:
        details["status"] = "generated_unvalidated"
        details["warnings"].append("external_validation_not_requested")
    else:
        details["status"] = "manual_review_required"
        details["warnings"].append("no_authoritative_platform_validator_available_static_checks_only")
    return details


def _normalize_attack_validation_entry(ws, mapping, spec, lk_entry):
    basis = "observed_execution" if any(
        ((ws.data.get("claims") or {}).get(r) or (ws.data.get("cross_skill_evidence") or {}).get(r) or {})
        .get("activity_basis") in ("observed_execution", "forensic_artifact") for r in spec["evidence_refs"]) else "derived_behavior"
    if re.search(r"(?i)\b(?:observed|executed|process creation|command line)\b", spec["targeted_behavior"] + " " + spec["context"]):
        basis = "observed_execution"
    return {
        "mapping_id": mapping.get("mapping_id") if isinstance(mapping, dict) else None,
        "technique_id": _s(mapping.get("technique_id") if isinstance(mapping, dict) else mapping).upper(),
        "domain": (mapping.get("domain") if isinstance(mapping, dict) else None) or "enterprise",
        "procedure": (mapping.get("procedure") if isinstance(mapping, dict) else None) or spec["targeted_behavior"],
        "mapping_rationale": (mapping.get("mapping_rationale") if isinstance(mapping, dict) else None) or
                             "Behavioral mapping for detection objective; validate procedure-level relevance in analyst review.",
        "evidence_refs": list(spec["evidence_refs"]),
        "activity_basis": (mapping.get("activity_basis") if isinstance(mapping, dict) else None) or basis,
        "confidence": (mapping.get("confidence") if isinstance(mapping, dict) else None) or spec["confidence"],
        "status": "validated" if not (lk_entry.get("errors")) else "rejected",
        "lookup_source": lk_entry.get("source"), "lookup_status": lk_entry.get("status"),
        "deprecated": lk_entry.get("deprecated"), "revoked": lk_entry.get("revoked"),
        "replacement": lk_entry.get("replacement"), "lookup_url": lk_entry.get("url"),
        "warning": "deprecated_or_revoked_offline_status_unverified" if lk_entry.get("status") == "valid_syntax_unverified" else None,
    }


def validate_detection_spec(ws, raw, *, online_attack=False, use_external_validators=True, disabled_validators=None):
    spec, errors, lookups = _spec_validate_fields(ws, raw, online_attack=online_attack)
    fmt = spec["format"]
    generic_issues = _generic_detection_issues(spec)
    for gi in generic_issues:
        if gi.startswith(("sigma_yaml_invalid", "hash_artifact_logic_not_json", "hash_artifact_logic_not_object")):
            continue
        errors.append({"code": gi, "message": f"Detection rule quality gate failed: {gi}"})
    attack_entries = []
    for aid in spec["attack_mappings"]:
        lk = (lookups.get("lookups") or {}).get(aid) or {}
        for e in lookups.get("errors") or []:
            if e.get("technique_id") == aid and not any(x.get("message", "").endswith(aid) for x in errors):
                errors.append({"code": "detection_" + e.get("code", "attack_error"), "message": f"ATT&CK mapping {aid}: {e.get('message')}"})
        ae = _normalize_attack_validation_entry(ws, {"technique_id": aid}, spec, lk)
        if ae.get("lookup_status") in ("deprecated", "revoked"):
            # error already added from lookups, ensure explicit
            if not any("deprecated" in e.get("code", "") for e in errors):
                errors.append({"code": "detection_attack_technique_deprecated_or_revoked",
                               "message": f"ATT&CK mapping {aid} is deprecated/revoked"})
        attack_entries.append(ae)
    details = None
    warnings = list(lookups.get("warnings") or [])
    if fmt in ("yara", "yara_x"):
        if not use_external_validators:
            details = {"validator": DETECTION_FORMATS[fmt]["validator"], "status": "generated_unvalidated",
                       "checks": {}, "errors": [], "warnings": ["external_validation_not_requested"]}
        else:
            with tempfile.TemporaryDirectory(prefix="ti_det_") as tmp:
                details, _ = _validate_yara(spec, fmt, tmp, disabled=disabled_validators)
        if details.get("status") == "generated_unvalidated" and not details.get("errors") and not use_external_validators:
            pass
        errors.extend({"code": x.split(":")[0], "message": x} for x in details.get("errors") or [])
        warnings.extend(details.get("warnings") or [])
    elif fmt == "sigma":
        if not use_external_validators:
            details = {"validator": "chainsaw_lint+sigma_match", "status": "generated_unvalidated",
                       "checks": {}, "errors": [], "warnings": ["external_validation_not_requested"]}
        else:
            with tempfile.TemporaryDirectory(prefix="ti_det_") as tmp:
                details = _validate_sigma(spec, tmp, disabled=disabled_validators)
        errors.extend({"code": x.split(":")[0], "message": x} for x in details.get("errors") or [])
        warnings.extend(details.get("warnings") or [])
    elif fmt in ("hash_artifact_match", "string_signature"):
        if not use_external_validators:
            details = {"validator": "deterministic_spec_matcher", "status": "generated_unvalidated",
                       "checks": {}, "errors": [], "warnings": ["validation_not_requested"]}
        else:
            details = _validate_hash_string(spec, fmt)
        errors.extend({"code": x.split(":")[0], "message": x} for x in details.get("errors") or [])
        warnings.extend(details.get("warnings") or [])
    else:
        details = _validate_no_external_format(spec, fmt, use_external_validators=use_external_validators,
                                               disabled=disabled_validators)
        errors.extend({"code": x.split(":")[0], "message": x} for x in details.get("errors") or [])
        warnings.extend(details.get("warnings") or [])
    status = details.get("status", "generated_unvalidated")
    if errors and status in ("syntax_validated", "fixture_tested", "manual_review_required"):
        # Input/evidence/generic errors mean not accepted; keep validation status accurate about validator state.
        pass
    det_key = {"format": fmt, "name": spec["name"], "logic_hash": _hid(spec["logic"], 32),
               "evidence_refs": spec["evidence_refs"]}
    det_id = raw.get("detection_id") if isinstance(raw, dict) and raw.get("detection_id") else ("det_" + _hid(det_key, 14))
    rule_sha = hashlib.sha256(spec["logic"].encode("utf-8", "replace")).hexdigest()
    rec = {
        "schema_version": DETECTION_SCHEMA, "detection_id": det_id, "version": 1,
        "workspace_id": ws.data.get("workspace_id"), "case_id": ws.data.get("case_id"),
        "format": fmt, "format_label": DETECTION_FORMATS[fmt]["label"],
        "kind": DETECTION_FORMATS[fmt]["kind"], "language": DETECTION_FORMATS[fmt]["language"],
        "extension": DETECTION_FORMATS[fmt]["extension"], "name": spec["name"], "slug": _slug(spec["name"]),
        "description": spec["description"], "detection_objective": spec["detection_objective"],
        "targeted_behavior": spec["targeted_behavior"], "evidence_refs": spec["evidence_refs"],
        "evidence_summary": [_ref_description(ws, r) for r in spec["evidence_refs"]],
        "context": spec["context"], "telemetry": spec["telemetry"],
        "attack_mappings": spec["attack_mappings"], "attack_validation": attack_entries,
        "logic": spec["logic"], "rule_sha256": rule_sha, "field_assumptions": spec["field_assumptions"],
        "platform": spec["platform"], "schema_version_requirements": spec["schema_version_requirements"],
        "expected_positive": spec["expected_positive"],
        "potential_false_positives": spec["potential_false_positives"],
        "benign_explanations": spec["benign_explanations"], "limitations": spec["limitations"],
        "blind_spots": spec["blind_spots"], "tuning_recommendations": spec["tuning_recommendations"],
        "validation_method": spec["validation_method"], "validation_status": status,
        "validation_state_label": VALIDATION_STATE_LABELS.get(status, status),
        "validation_details": {
            "validator": details.get("validator"), "status": status,
            "syntax_valid": details.get("syntax_valid", False),
            "fixture_tested": bool(details.get("fixture_tested", False)),
            "positive_match": details.get("positive_match"), "negative_match": details.get("negative_match"),
            "positive_match_count": details.get("positive_match_count"),
            "negative_match_count": details.get("negative_match_count"),
            "checks": details.get("checks") or {}, "static_issues": details.get("static_issues") or [],
            "errors": details.get("errors") or [], "warnings": warnings,
            "reason": details.get("reason"),
            "validators_skipped": not use_external_validators,
            "production_ready_claimed": False, "operational_effectiveness_claimed": False,
            "validator_versions": _validator_versions(disabled_validators),
        },
        "fixtures": {
            "provided": bool(spec["fixtures"]),
            "inputs": copy.deepcopy(spec["fixtures"]),
            "positive_text_sha256": hashlib.sha256(spec["fixtures"]["positive_text"].encode()).hexdigest()
            if spec["fixtures"].get("positive_text") is not None else None,
            "negative_text_sha256": hashlib.sha256(spec["fixtures"]["negative_text"].encode()).hexdigest()
            if spec["fixtures"].get("negative_text") is not None else None,
            "positive_event_count": len(spec["fixtures"].get("positive_events") or []),
            "negative_event_count": len(spec["fixtures"].get("negative_events") or []),
            "notes": "Controlled synthetic fixtures only; fixture passing does not establish production efficacy.",
        },
        "severity": spec["severity"], "tags": spec["tags"], "confidence": spec["confidence"],
        "tlp": spec["tlp"], "handling": copy.deepcopy((ws.data.get("handling") or {})),
        "source_reported": spec["source_reported"], "provenance": spec["provenance"], "notes": spec["notes"],
        "input_digest": _hid({"spec": raw, "rule_sha": rule_sha}, 32),
        "validation_errors": errors, "validation_warnings": sorted(set(map(str, warnings))),
        "status": "accepted" if not errors else "rejected",
        "generated_at": utc_now(), "updated_at": utc_now(),
        "automation_boundary": "no deployment, no SIEM/EDR modification, no intrusive execution",
    }
    return rec, errors, warnings


def _ensure_ws_containers(ws):
    for k, default in (("detections", {}), ("detection_history", {}), ("detection_rejections", []),
                       ("detection_runs", []), ("attack_lookups", {})):
        if k not in ws.data or (default is not None and ws.data[k] is None):
            ws.data[k] = copy.deepcopy(default)


def _top_attack_ids(ws, limit=4):
    ids = []
    for f in (ws.data.get("attribution_features") or {}).values():
        if f.get("subtype") == "attack_technique" and ATTACK_TECHNIQUE_RE.match(_s(f.get("value")).upper()):
            tid = _s(f.get("value")).upper()
            if tid not in ids:
                ids.append(tid)
    for f in (ws.data.get("integrated_findings") or {}).values():
        for m in f.get("mitre_mappings") or []:
            tid = _s((m or {}).get("technique_id") if isinstance(m, dict) else m).upper()
            if ATTACK_TECHNIQUE_RE.match(tid) and tid not in ids:
                ids.append(tid)
    for e in (ws.data.get("integration_enrichment") or {}).values():
        for b in (e.get("behavioral_findings") or []):
            for m in b.get("attack") or []:
                tid = _s((m or {}).get("technique_id")).upper()
                if ATTACK_TECHNIQUE_RE.match(tid) and tid not in ids:
                    ids.append(tid)
    return [x for x in ids if not (ATTACK_DEPRECATED_REVOKED.get(x) or ATTACK_DEPRECATED_REVOKED.get(x.split(".")[0]))][:limit]


def _evidence_refs_for_feature(ws, f):
    refs = [f["feature_id"]] if f.get("feature_id") else []
    er = f.get("evidence_refs") or {}
    for k in ("claims", "observations", "cross_skill", "integration", "evidence"):
        for r in (er.get(k) or [])[:4]:
            if r not in refs and _ref_exists(ws, r):
                refs.append(r)
    return refs[:8]


def _auto_yara_spec(ws, fmt, attack_ids):
    feats = ws.data.get("attribution_features") or {}
    hashes, hash_refs = [], []
    strings, str_refs = [], []
    for fid, f in sorted(feats.items()):
        if f.get("category") == "malware_code" and f.get("subtype") == "file_hash" and re.fullmatch(r"[0-9a-fA-F]{64}", _s(f.get("value"))):
            if f["value"].lower() not in hashes:
                hashes.append(f["value"].lower()); hash_refs.extend(_evidence_refs_for_feature(ws, f))
        if f.get("subtype") in ("embedded_string", "string_signature", "configuration_structure", "mutex"):
            val = _s(f.get("value")).strip().strip('"')
            if 12 <= len(val) <= 120 and val.lower() not in GENERIC_DETECTION_TOKENS and " " not in val[:4] and \
                    any(ch.isalpha() for ch in val) and val not in strings:
                strings.append(val); str_refs.extend(_evidence_refs_for_feature(ws, f))
    if not hashes and not strings:
        return None, "no_file_hash_or_distinctive_string_evidence_for_yara"
    if hashes and len(hashes) > 6:
        hashes = hashes[:6]
    if strings and len(strings) > 4:
        strings = strings[:4]
    refs = sorted(set(hash_refs + str_refs))[:10]
    if not attack_ids:
        return None, "no_validated_attack_technique_evidence_for_auto_detection"
    name = f"Hermes_TI_{_slug(ws.data.get('case_id') or ws.data.get('workspace_id') or 'case')}_{('Hash' if hashes else 'String')}"
    lines = []
    if hashes:
        lines.append('import "hash"')
        lines.append("")
    title_name = re.sub(r"[^A-Za-z0-9_]", "_", name)
    lines += [f"rule {title_name} {{", "  meta:", '    author = "Hermes TI"',
              f'    description = "Detects observed malware artifact evidence in case workspace"',
              f'    evidence = "{", ".join(refs[:4])}"', f'    reference_rule_sha = "pending"', ""]
    if strings:
        lines.append("  strings:")
        for i, s in enumerate(strings):
            esc = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'    $s{i} = "{esc}" ascii')
        lines.append("")
    conds = []
    if hashes:
        conds.append(" or ".join(f'hash.sha256(0, filesize) == "{h}"' for h in hashes))
    if strings:
        conds.append("any of them")
    lines.append("  condition:")
    lines.append("    " + " or ".join(conds))
    lines.append("}")
    logic = "\n".join(lines) + "\n"
    fixtures = {}
    if strings:
        fixtures = {"positive_text": "benign header " + strings[0] + " benign footer",
                    "negative_text": "unrelated benign document content"}
    spec = {
        "format": fmt, "name": name, "description": "Detects artifacts matching validated case evidence; hash and/or distinctive strings are derived from workspace evidence.",
        "detection_objective": "Identify file artifacts matching evidence recorded in the investigation workspace",
        "targeted_behavior": "Presence of observed malware artifact hash or distinctive embedded string from validated evidence",
        "context": "Case-scoped detection generated from validated workspace evidence; not proof of actor identity or operational readiness",
        "evidence_refs": refs, "telemetry": [DETECTION_FORMATS[fmt]["telemetry"]],
        "attack_mappings": attack_ids,
        "logic": logic, "field_assumptions": ["File bytes are accessible to the scanner", "SHA-256 computed over entire file; strings scanned as ASCII"],
        "expected_positive": "File matching an observed validated SHA-256 or containing the observed distinctive string matches",
        "potential_false_positives": ["Legal/packaged software sharing the observed distinctive string", "Hash collision is computationally implausible"],
        "benign_explanations": ["Legitimate software may embed a shared component if only a common string were used; hashes are exact-artifact indicators"],
        "limitations": ["Hash rule detects only identical files; string rule may miss variants or encoded strings"],
        "blind_spots": ["Packed/encrypted variants", "In-memory-only execution not represented on disk"],
        "tuning_recommendations": ["Combine with behavioral detections and parent-process context", "Review scope before production use"],
        "severity": "high", "tags": ["malware", "file", "case-scoped"], "confidence": "low",
        "fixtures": fixtures, "validation_method": "yara compile/scan with controlled text fixtures (hash preimage unavailable for exact hash-only rules)",
        "provenance": [{"source": "deterministic_auto_detection_generator", "workspace_id": ws.data.get("workspace_id")}],
    }
    return spec, None


def _auto_sigma_spec(ws, attack_ids):
    if not attack_ids:
        return None, "no_validated_attack_technique_evidence_for_auto_detection"
    feats = ws.data.get("attribution_features") or {}
    chosen = None
    for sid, enr in (ws.data.get("integration_enrichment") or {}).items():
        for rawp in enr.get("suspicious_processes_commands_scripts") or []:
            p = _s(rawp).strip()
            if "\\" not in p or len(p) < 8:
                continue
            low = p.lower()
            fname = low.rsplit("\\", 1)[-1]
            if fname in GENERIC_DETECTION_TOKENS or fname in ("notepad.exe", "calc.exe", "mspaint.exe", "whoami.exe"):
                continue
            matchf = next((f for f in feats.values() if f.get("subtype") == "process_or_script_artifact" and
                           (_s(f.get("value")).lower() == low or _s(f.get("value")).lower() == fname or
                            _s(f.get("value")).lower() in low)), None)
            if not matchf:
                continue
            refs = _evidence_refs_for_feature(ws, matchf)
            # add DFIR enrichment finding refs for context
            for b in enr.get("behavioral_findings") or []:
                if b.get("finding_ref_id") and _ref_exists(ws, b["finding_ref_id"]) and b["finding_ref_id"] not in refs:
                    refs.append(b["finding_ref_id"])
            chosen = (p, fname, matchf, refs[:8], sid)
            break
        if chosen:
            break
    if not chosen:
        return None, "no_distinctive_process_or_command_evidence_for_sigma"
    path, fname, matchf, refs, sid = chosen
    parts = [x for x in path.split("\\") if x and not x.endswith(":")]
    suffix = "\\" + "\\".join(parts[-2:]) if len(parts) >= 2 else "\\" + fname
    if len(suffix) > 120:
        suffix = "\\" + fname
    rule_name = f"Case-Scoped Suspicious Process - {fname}"
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"hermes-ti:sigma:{path}:{','.join(refs)}"))
    logic = f"""title: {rule_name}
id: {rule_id}
status: experimental
description: Detects process execution associated with case-scoped observed DFIR process artifact evidence. Evidence refs {', '.join(refs[:3])}
author: Hermes TI
date: {datetime.now(timezone.utc).strftime('%Y/%m/%d')}
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '{suffix}'
  condition: selection
fields:
  - Image
  - CommandLine
  - ParentImage
  - User
falsepositives:
  - Legitimate binaries with the same filename in the same path pattern; verify case context and signer
  - Analyst testing or sandbox execution
level: high
tags:
  - attack.execution
"""
    positive_event = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "CASE-HOST",
                      "Image": path, "CommandLine": f'"{path}"', "ParentImage": "C:\\Windows\\explorer.exe", "User": "CASE\\user"}
    negative_event = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "CASE-HOST",
                      "Image": "C:\\Windows\\System32\\notepad.exe", "CommandLine": "notepad.exe note.txt",
                      "ParentImage": "C:\\Windows\\explorer.exe", "User": "CASE\\user"}
    spec = {
        "format": "sigma", "name": rule_name,
        "description": "Case-scoped Windows process creation rule for a suspicious process artifact observed in DFIR enrichment.",
        "detection_objective": "Detect execution of the observed suspicious process path on Windows endpoints",
        "targeted_behavior": f"Process execution with image path ending '{suffix}' observed in DFIR case evidence",
        "context": "Generated from validated DFIR case evidence; suspicious observation is not by itself proof of malicious intent or actor identity",
        "evidence_refs": refs, "telemetry": ["Windows process creation telemetry (Sysmon EventID 1 or Security EventID 4688) mapped by Sigma logsource"],
        "attack_mappings": attack_ids,
        "logic": logic,
        "field_assumptions": ["Image field contains the full executable path", "Sigma Windows process_creation logsource is mapped to the endpoint log source"],
        "expected_positive": "Process creation event whose Image ends with the observed path suffix",
        "potential_false_positives": ["Legitimate binaries sharing the name/path pattern", "Authorized administrative or lab testing"],
        "benign_explanations": ["Software with identical filename under a similar path", "Security testing or incident-response tooling"],
        "limitations": ["Filename/path alone can be spoofed and may miss renamed copies", "Requires process creation telemetry with Image field"],
        "blind_spots": ["Renamed executables", "Hosts without Sysmon/4688 process command-line auditing"],
        "tuning_recommendations": ["Add parent process, signer or command-line conditions after environment validation", "Allow-list known legitimate software with matching path suffix"],
        "severity": "high", "tags": ["process_creation", "dfir", "case-scoped"], "confidence": "low",
        "fixtures": {"positive_events": [positive_event], "negative_events": [negative_event],
                     "product": "windows", "category": "process_creation"},
        "validation_method": "Chainsaw Sigma lint plus Sigma CLI positive/negative JSONL fixture matching",
        "provenance": [{"source": "deterministic_auto_detection_generator", "integration_source_id": sid}],
    }
    return spec, None


def _auto_hunting_spec(ws, attack_ids):
    feats = ws.data.get("attribution_features") or {}
    if not attack_ids:
        return None, "no_validated_attack_technique_evidence_for_hunting"
    chosen = None
    for f in feats.values():
        if f.get("category") == "ttp_operational" and f.get("subtype") != "attack_technique" and f.get("activity_basis") in (
                "observed_execution", "forensic_artifact", "observed_behavior_claim", "malware_capability", "source_reported_behavior"):
            chosen = f; break
    if not chosen:
        chosen = next((f for f in feats.values() if f.get("category") in ("ttp_operational", "malware_code")), None)
    if not chosen:
        return None, "no_behavioral_or_technical_evidence_for_hunting_hypothesis"
    refs = _evidence_refs_for_feature(ws, chosen)
    logic_obj = {
        "hypothesis": f"Evidence described by '{_short(chosen.get('statement') or chosen.get('value'), 200)}' may recur in host or network telemetry and should be hunted.",
        "data_sources": ["EDR process creation telemetry", "Sysmon/Windows event logs where available", "Network/DNS telemetry for related infrastructure"],
        "queries": ["Identify parent-child process chains and command lines consistent with the documented behavior; compare against baseline and correlate temporal sequence."],
        "validation_criteria": ["Confirmed when behavior and supporting artifacts co-occur on the same host and align with case timeline; rejected when only generic administrative behavior is found."],
        "next_steps": ["Map findings back to ATT&CK technique evidence references and update detection rule tuning."],
    }
    spec = {
        "format": "hunting_hypothesis", "name": f"Case-Scoped Hunting Hypothesis - {_slug(chosen.get('subtype'), 24)}",
        "description": "ATT&CK-aligned behavioral/forensic hunting hypothesis derived from validated workspace feature evidence.",
        "detection_objective": "Test whether the observed behavior recurs or is present in available telemetry",
        "targeted_behavior": _short(chosen.get("statement") or chosen.get("value"), 300),
        "context": "Behavioral hunting context from workspace evidence; findings are hypotheses until verified in authorized telemetry",
        "evidence_refs": refs, "telemetry": ["EDR/Sysmon process and command telemetry", "Relevant host/network logs"],
        "attack_mappings": attack_ids, "logic": json.dumps(logic_obj, indent=2, ensure_ascii=False),
        "field_assumptions": ["Analyst will map hypothesis fields to available telemetry schema", "Queries require local field/schema mapping before execution"],
        "expected_positive": "Telemetry exhibits the documented behavior in temporal/spatial correlation with case evidence",
        "potential_false_positives": ["Legitimate administrative scripts or software deployment", "Shared process names or generic command interpreter use"],
        "benign_explanations": ["Authorized administration", "Software installers or management agents"],
        "limitations": ["Hypothesis-only; no automated query execution or environment validation", "Telemetry coverage and retention may vary"],
        "blind_spots": ["Hosts without required telemetry", "Behavior outside retention window"],
        "tuning_recommendations": ["Convert validated hunt outcome into targeted platform-specific query or Sigma rule", "Add baseline exclusions after environment review"],
        "severity": "medium", "tags": ["hunting", "behavioral", "case-scoped"], "confidence": "low",
        "validation_method": "Manual analyst review and authorized hunting in target environment",
        "provenance": [{"source": "deterministic_auto_detection_generator", "feature_id": chosen.get("feature_id")}],
    }
    return spec, None


def _auto_hash_spec(ws, attack_ids):
    feats = ws.data.get("attribution_features") or {}
    hashes, refs = [], []
    for f in feats.values():
        if f.get("category") == "malware_code" and f.get("subtype") == "file_hash" and re.fullmatch(r"[0-9a-fA-F]{64}", _s(f.get("value"))):
            if f["value"].lower() not in hashes:
                hashes.append(f["value"].lower()); refs.extend(_evidence_refs_for_feature(ws, f))
    if not hashes or not attack_ids:
        return None, "no_hash_evidence_or_validated_attack_mapping"
    logic_obj = {"sha256": hashes[:8], "artifact_names": []}
    spec = {
        "format": "hash_artifact_match", "name": f"Case Artifact Hash Match {_slug(ws.data.get('case_id') or 'case', 20)}",
        "description": "Exact SHA-256 artifact match list for observed malware file hashes from validated workspace evidence.",
        "detection_objective": "Match files against exact validated SHA-256 hashes from case evidence",
        "targeted_behavior": "Exact file hash equality for observed malware artifacts",
        "context": "Case-scoped hash artifact matching; hash identifies an artifact, not an operator or actor",
        "evidence_refs": sorted(set(refs))[:10], "telemetry": ["Endpoint/SIEM hash and file metadata telemetry"],
        "attack_mappings": attack_ids, "logic": json.dumps(logic_obj, indent=2),
        "field_assumptions": ["Platform computes full-file SHA-256", "Hash column matches lowercase hex encoding"],
        "expected_positive": "File with one of the listed SHA-256 values matches",
        "potential_false_positives": ["Hash collisions computationally implausible; shared artifact appearing in benign context requires analyst review"],
        "benign_explanations": ["Compromised or bundled legitimate file context must be assessed separately"],
        "limitations": ["Detects only exact byte-identical files", "No variant coverage"],
        "blind_spots": ["Modified or repacked samples", "In-memory-only artifacts"],
        "tuning_recommendations": ["Combine with YARA/behavioral detection", "Tag context and confidence in alert triage"],
        "severity": "high", "tags": ["hash", "artifact", "case-scoped"], "confidence": "low",
        "validation_method": "Deterministic hash fixture matching with synthetic positive/negative text fixtures",
        "provenance": [{"source": "deterministic_auto_detection_generator"}],
    }
    # Precompute positive/negative fixture hashes matching first hash cannot be preimaged.
    spec["fixtures"] = {"positive_text": "synthetic fixture positive placeholder", "negative_text": "synthetic fixture negative placeholder",
                        "positive_hash": hashes[0], "negative_hash": "0" * 64}
    # The deterministic matcher uses hashes of fixture text; unless the observed hash is a preimage of fixture, positive fails.
    # For reproducible fixture-tested output provide separate precomputed hash metadata: use fixture hash values matching text hashes only when available.
    # Therefore use fixture texts whose sha256 is in rule only if struct input supplies one; auto rule stays syntax_validated without preimage.
    spec["fixtures"] = {}
    spec["validation_method"] = "deterministic hash spec parsing; exact hash preimage unavailable for fixture matching"
    return spec, None


def _auto_string_spec(ws, attack_ids):
    feats = ws.data.get("attribution_features") or {}
    strings, refs = [], []
    for f in feats.values():
        if f.get("subtype") in ("embedded_string", "string_signature") and 8 <= len(_s(f.get("value"))) <= 120:
            val = _s(f.get("value")).strip()
            if val.lower() in GENERIC_DETECTION_TOKENS or val in strings:
                continue
            strings.append(val); refs.extend(_evidence_refs_for_feature(ws, f))
    if not strings or not attack_ids:
        return None, "no_distinctive_string_or_validated_attack_mapping"
    spec = {
        "format": "string_signature", "name": f"Case Distinctive String Signature {_slug(ws.data.get('case_id') or 'case', 20)}",
        "description": "Distinctive technical string signature derived from validated case evidence.",
        "detection_objective": "Find files/content containing observed distinctive strings from case evidence",
        "targeted_behavior": "Presence of validated distinctive technical string signature",
        "context": "Case-scoped string signature; strings can be shared or spoofed, review context",
        "evidence_refs": sorted(set(refs))[:10], "telemetry": ["File content or extracted strings telemetry"],
        "attack_mappings": attack_ids, "logic": json.dumps({"strings": strings[:4]}, indent=2),
        "field_assumptions": ["Scanner inspects raw file bytes or normalized strings with case-sensitive matching"],
        "expected_positive": "File/content contains one of the listed distinctive strings",
        "potential_false_positives": ["Shared library/component string or legitimate textual reference"],
        "benign_explanations": ["Legitimate software embedding the same component or string"],
        "limitations": ["Obfuscation/encoding evades match", "String reuse across unrelated software"],
        "blind_spots": ["Packed or encrypted content", "Memory-only artifacts"],
        "tuning_recommendations": ["Combine with hash/behavioral logic", "Validate string uniqueness against benign corpus"],
        "severity": "medium", "tags": ["string", "signature", "case-scoped"], "confidence": "low",
        "fixtures": {"positive_text": "prefix " + strings[0] + " suffix", "negative_text": "benign unrelated content"},
        "validation_method": "Deterministic string spec parser and positive/negative fixture matching",
        "provenance": [{"source": "deterministic_auto_detection_generator"}],
    }
    return spec, None


def _auto_detection_specs(ws, objective, formats):
    attack_ids = _top_attack_ids(ws)
    if formats in (None, "", "auto", ["auto"]):
        selected = []
        if (ws.data.get("attribution_features") or {}) and any(
                f.get("subtype") in ("file_hash", "embedded_string", "string_signature", "configuration_structure", "mutex")
                for f in (ws.data.get("attribution_features") or {}).values()):
            selected.append("yara")
        if any(e.get("suspicious_processes_commands_scripts") for e in (ws.data.get("integration_enrichment") or {}).values()):
            selected.append("sigma")
        if not selected:
            selected.append("hunting_hypothesis")
        selected = list(dict.fromkeys(selected))
        if objective and re.search(r"(?i)\b(yara|sigma|kql|spl|eql|suricata|snort|zeek|hunting|detection)\b", objective):
            pass
    elif isinstance(formats, str):
        selected = [x.strip().lower().replace("-", "_") for x in re.split(r"[,\s]+", formats) if x.strip()]
        if "all" in selected:
            selected = sorted(DETECTION_FORMATS)
    else:
        selected = [str(x).lower().replace("-", "_") for x in formats]
    unknown = [x for x in selected if x not in DETECTION_FORMATS]
    if unknown:
        raise DetectionInputError(f"unsupported detection format(s): {', '.join(unknown)}")
    specs, gaps = [], []
    for fmt in dict.fromkeys(selected):
        if fmt in ("yara", "yara_x"):
            sp, gap = _auto_yara_spec(ws, fmt, attack_ids)
        elif fmt == "sigma":
            sp, gap = _auto_sigma_spec(ws, attack_ids)
        elif fmt == "hunting_hypothesis":
            sp, gap = _auto_hunting_spec(ws, attack_ids)
        elif fmt == "hash_artifact_match":
            sp, gap = _auto_hash_spec(ws, attack_ids)
        elif fmt == "string_signature":
            sp, gap = _auto_string_spec(ws, attack_ids)
        else:
            sp, gap = None, f"deterministic_generator_requires_structured_detection_spec_for_format:{fmt}"
        if sp:
            specs.append(sp)
        else:
            gaps.append({"type": "detection_generation_skipped", "format": fmt, "reason": gap,
                         "impact": "No detection generated for this format; no broad or fabricated rule was invented."})
    return specs, gaps


def generate_detections(ws, objective="", *, formats=None, detections_input=None,
                        use_external_validators=True, online_attack=False, disabled_validators=None) -> dict:
    _ensure_ws_containers(ws)
    specs = []
    auto_gaps = []
    if detections_input is not None:
        if isinstance(detections_input, dict):
            unk = set(detections_input) - {"schema_version", "detections", "notes", "objective"}
            if unk:
                raise DetectionInputError(f"detections input unknown top-level field(s): {','.join(sorted(unk)[:6])}")
            raw_list = detections_input.get("detections")
            if not isinstance(raw_list, list):
                raise DetectionInputError("detections input must contain a detections list")
            if len(raw_list) > 60:
                raise DetectionInputError("detections list exceeds 60 entries")
            specs = raw_list
        elif isinstance(detections_input, list):
            specs = detections_input
        else:
            raise DetectionInputError("detections_input must be an object or list")
    else:
        specs, auto_gaps = _auto_detection_specs(ws, objective, formats)
    accepted, rejected = [], []
    for raw in specs:
        try:
            rec, errors, warnings = validate_detection_spec(
                ws, raw, online_attack=online_attack,
                use_external_validators=use_external_validators, disabled_validators=disabled_validators)
        except DetectionInputError as exc:
            rejected.append({"attempted_index": len(accepted) + len(rejected), "errors": [{"code": "detection_input_error", "message": str(exc)}],
                             "at": utc_now()})
            ws.data["detection_rejections"].append(rejected[-1])
            continue
        if errors:
            rejected.append({"attempted_detection_id": rec["detection_id"], "format": rec["format"],
                             "name": rec["name"], "errors": errors, "warnings": warnings,
                             "validation_status": rec["validation_status"], "at": utc_now()})
            ws.data["detection_rejections"].append(rejected[-1])
            ws.add_gap({"type": "detection_rejected", "reason_category": "validation_failed", "provider": None,
                        "reason": f"Detection proposal rejected: {rec['name']}: {errors[0].get('code')}",
                        "impact": "Rejected detection not added to active detections"}, source="phase8a_detection")
            continue
        did = rec["detection_id"]
        prev = ws.data["detections"].get(did)
        if prev:
            if prev.get("input_digest") == rec["input_digest"]:
                rec["version"] = prev.get("version", 1)
                rec["created_at"] = prev.get("created_at", rec["created_at"])
                accepted.append(rec)
                continue
            rec["version"] = prev.get("version", 1) + 1
            rec["created_at"] = prev.get("created_at", rec["created_at"])
            ws.data["detection_history"].setdefault(did, []).append({k: prev.get(k) for k in (
                "version", "rule_sha256", "input_digest", "validation_status", "name", "format", "updated_at")})
        ws.data["detections"][did] = rec
        accepted.append(rec)
    ws.data["detection_rejections"] = ws.data["detection_rejections"][-80:]
    summary = inspect_detections(ws, "summary")
    run = {"schema_version": DETECTION_VALIDATION_SCHEMA, "at": utc_now(), "objective": _short(_redact(objective), 400),
           "accepted": [r["detection_id"] for r in accepted], "rejected_count": len(rejected),
           "auto_gaps": auto_gaps, "validation_states": _state_counts(accepted),
           "validators": _validator_versions(disabled_validators)}
    ws.data["detection_runs"].append(run)
    ws.data["detection_runs"] = ws.data["detection_runs"][-30:]
    for g in auto_gaps:
        ws.add_gap({"type": g["type"], "reason_category": "insufficient_evidence_or_spec",
                    "provider": None, "reason": f"{g.get('format')}: {g.get('reason')}", "impact": g.get("impact", "")},
                   source="phase8a_detection")
    ws.rebuild_indexes()
    return {"ok": True, "generated": len(accepted), "rejected": len(rejected),
            "accepted": accepted, "rejection_records": rejected,
            "auto_gaps": auto_gaps, "summary": summary}


def _state_counts(records):
    counts = {}
    for r in records:
        st = r.get("validation_status") or "generated_unvalidated"
        counts[st] = counts.get(st, 0) + 1
    return counts


def inspect_detections(ws, what="summary", id=None):
    _ensure_ws_containers(ws)
    what = (what or "summary").lower()
    dets = ws.data.get("detections") or {}
    if what == "summary":
        latest_run = (ws.data.get("detection_runs") or [])[-1] if ws.data.get("detection_runs") else None
        return {
            "schema_version": DETECTION_VALIDATION_SCHEMA, "workspace_id": ws.data.get("workspace_id"),
            "case_id": ws.data.get("case_id"), "count": len(dets),
            "by_format": {fmt: sum(1 for d in dets.values() if d.get("format") == fmt) for fmt in sorted({d.get("format") for d in dets.values()})},
            "by_validation_state": _state_counts(list(dets.values())),
            "validation_state_labels": VALIDATION_STATE_LABELS,
            "rejections": len(ws.data.get("detection_rejections") or []),
            "recent_runs": (ws.data.get("detection_runs") or [])[-5:],
            "latest_run": latest_run,
            "attack_lookups": len(ws.data.get("attack_lookups") or {}),
            "environment_tested_claimed": any(d.get("validation_status") == "environment_tested" for d in dets.values()),
            "production_ready_claimed": False,
        }
    if what == "detections":
        return {"detections": [{k: d.get(k) for k in (
            "detection_id", "version", "format", "format_label", "name", "detection_objective",
            "validation_status", "validation_state_label", "severity", "confidence", "rule_sha256",
            "attack_mappings", "evidence_refs", "updated_at")} for d in dets.values()]}
    if what == "detection":
        d = dets.get(id)
        if not d:
            raise KeyError(f"unknown detection id: {id}")
        return {"detection": d, "history": (ws.data.get("detection_history") or {}).get(id) or []}
    if what == "validation":
        rows = []
        for d in dets.values():
            vd = d.get("validation_details") or {}
            rows.append({"detection_id": d["detection_id"], "format": d["format"], "name": d["name"],
                         "validation_status": d["validation_status"],
                         "validation_state_label": d.get("validation_state_label"),
                         "validator": vd.get("validator"), "syntax_valid": vd.get("syntax_valid"),
                         "fixture_tested": vd.get("fixture_tested"), "errors": d.get("validation_errors") or [],
                         "warnings": d.get("validation_warnings") or [], "validators": vd.get("validator_versions")})
        return {"validation": rows, "rejections": ws.data.get("detection_rejections") or [],
                "states": VALIDATION_STATE_LABELS, "operational_effectiveness_claimed": False}
    if what == "rejections":
        return {"rejections": ws.data.get("detection_rejections") or []}
    if what == "gaps":
        return {"gaps": [g for g in (ws.data.get("gaps") or []) if g.get("source") == "phase8a_detection"]}
    raise KeyError(f"unknown detection inspect target: {what}")


def revalidate_detection(ws, detection_id, *, use_external_validators=True, disabled_validators=None):
    _ensure_ws_containers(ws)
    d = (ws.data.get("detections") or {}).get(detection_id)
    if not d:
        raise DetectionInputError(f"unknown detection id: {detection_id}")
    raw = {k: d.get(k) for k in (
        "format", "name", "description", "detection_objective", "targeted_behavior", "evidence_refs",
        "context", "telemetry", "attack_mappings", "logic", "field_assumptions", "platform",
        "schema_version_requirements", "expected_positive", "potential_false_positives",
        "benign_explanations", "limitations", "blind_spots", "tuning_recommendations", "severity",
        "tags", "confidence", "validation_method", "source_reported", "provenance", "notes",
        "detection_id") if d.get(k) is not None}
    raw["fixtures"] = copy.deepcopy((d.get("fixtures") or {}).get("inputs") or {})
    rec, errors, warnings = validate_detection_spec(
        ws, raw, use_external_validators=use_external_validators,
        disabled_validators=disabled_validators)
    if errors:
        ws.data["detection_rejections"].append({"attempted_detection_id": detection_id, "errors": errors,
                                                "warnings": warnings, "at": utc_now(), "revalidation": True})
        ws.data["detection_rejections"] = ws.data["detection_rejections"][-80:]
        return {"ok": False, "detection_id": detection_id, "errors": errors, "warnings": warnings,
                "validation_status": rec.get("validation_status")}
    rec["version"] = d.get("version", 1)
    rec["created_at"] = d.get("created_at", rec.get("created_at"))
    ws.data["detections"][detection_id] = rec
    return {"ok": True, "detection_id": detection_id, "errors": [], "warnings": warnings,
            "validation_status": rec["validation_status"], "validation_details": rec["validation_details"],
            "detection": rec}
