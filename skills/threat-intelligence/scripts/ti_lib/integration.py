"""Phase 6 integration layer: shared evidence links between MARE, Windows DFIR and Hermes TI.

No artifact or raw evidence storage is duplicated: workspaces store validated cross-skill
references, normalized findings, extracted indicators, timeline references, enrichment and
handoffs that point back to original case IDs/artifact hashes/source paths/provenance.
All original malware/DFIR skills and execution engines remain authoritative for their own
analysis; integration only reads completed workspaces and writes Hermes TI case records.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .config import Redactor, Settings, load_env
from .planner import route_providers_for_capabilities
from .evidence import (_clean_url, contains_embedded_instructions, extract_claims_from_workspace,
                       normalize_tlp, validate_claims)
from .extraction import extract_iocs as _extract_iocs
from .schemas import SCHEMA_VERSION, make_observation, normalize_entity, utc_now
from .workspace import Workspace
from .reasoning import recommend_methodologies

INTEGRATION_SCHEMA = "hermes-ti.integration-source/1.0"
CROSS_EVIDENCE_SCHEMA = "hermes-ti.cross-evidence/1.0"
FINDING_SCHEMA = "hermes-ti.integrated-finding/1.0"
IOC_SCHEMA = "hermes-ti.integration-ioc/1.0"
TIMELINE_SCHEMA = "hermes-ti.integration-timeline/1.0"
ENRICHMENT_SCHEMA = "hermes-ti.integration-enrichment/1.0"
CORRELATION_SCHEMA = "hermes-ti.integration-correlation/1.0"
HANDOFF_SCHEMA = "hermes-ti.integration-handoff/1.0"
ROUTE_SCHEMA = "hermes-ti.integration-route/1.0"
VALIDATION_SCHEMA = "hermes-ti.integration-validation/1.0"
AUDIT_SCHEMA = "hermes-ti.integration-audit/1.0"

FINDING_LABELS = ("observed", "derived", "inferred", "hypothetical")
SKILLS = ("ti", "mare", "dfir")
TLP_RANK = {"TLP:CLEAR": 0, "TLP:GREEN": 1, "TLP:AMBER": 2, "TLP:AMBER+STRICT": 3, "TLP:RED": 4}
EXTERNAL_SAFE_IOC_TYPES = {"domain", "ipv4", "ipv6", "url", "sha256", "sha1", "md5", "email", "cve"}
SENSITIVE_KEY_HINTS = ("password", "passwd", "secret", "token", "cookie", "authorization", "api_key",
                       "apikey", "private_key", "credential", "session", "ntlm", "credit_card")
GENERIC_KEYWORDS = {
    "write file", "terminate process", "write file on linux", "contain loop", "unknown", "benign",
    "file", "main", "data", "string", "text", "binary", "script", "sample", "malware", "windows",
    "linux", "analysis", "artifact", "process", "module", "function", "kernel32", "ntdll",
    "hermes_triage_benign_indicators", "hermes_triage_upx_packer", "upx", "elf", "pe", "zip",
}
_SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".py", ".sh", ".pl", ".php"}
_EXEC_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".msi", ".elf", ".so", ".dylib", ".bin", ".jar", ".apk"}
_SAFE_CATALOGS = {
    "iocs.json", "capabilities.json", "signatures.json", "strings.json", "floss_strings.json",
    "configuration.json", "config.json", "malware_config.json", "metadata.json", "analysis_gaps.json",
    "unresolved_stages.json", "tool_runs.json", "artifacts.json", "hermes_export.json", "summary.json",
}
_REDACTOR = Redactor({})


class IntegrationError(ValueError):
    """Invalid integration input/path/schema operation."""


def _hash_obj(obj, n=16):
    raw = obj if isinstance(obj, str) else json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:n]


def _short(s, n=1000):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def _redact(s):
    if not isinstance(s, str):
        return s
    return str(_REDACTOR.redact(s))


def _clean_scalar(v, *, maxlen=800):
    if v is None or isinstance(v, (int, float, bool)):
        return v
    if isinstance(v, str):
        v = _REDACTOR.redact(v)
        return v if len(v) <= maxlen else v[: maxlen - 1] + "…"
    return _short(v, maxlen)


def _safe_json_load(path: Path, *, max_bytes=8_000_000):
    try:
        if not path.exists() or not path.is_file():
            return None, f"missing:{path.name}"
        if path.stat().st_size > max_bytes:
            return None, f"too_large:{path.name}:{path.stat().st_size}"
        return json.loads(path.read_text(encoding="utf-8", errors="replace")), None
    except Exception as exc:
        return None, f"invalid_json:{path.name}:{type(exc).__name__}"


def _safe_under(base: Path, rel_path) -> Path | None:
    if not rel_path:
        return None
    try:
        s = str(rel_path).replace("\\", "/")
        base_r = base.resolve()
        p = Path(s)
        if not p.is_absolute():
            p = base_r / p
        pr = p.resolve()
        if os.path.commonpath([str(base_r), str(pr)]) != str(base_r):
            return None
        return pr
    except Exception:
        return None


def _sha256_file(path: Path, *, max_bytes=512_000_000):
    try:
        if not path.exists() or not path.is_file():
            return None, "missing"
        if path.stat().st_size > max_bytes:
            return None, "skipped_large_file"
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest(), None
    except Exception as exc:
        return None, f"hash_error:{type(exc).__name__}"


def _normalize_tlp_input(value, default="TLP:AMBER"):
    if value is None:
        return default, "default_case_sensitive_handling"
    t = normalize_tlp(value)
    if t.startswith("INVALID:"):
        return default, f"invalid_tlp:{str(value)[:32]}:default_{default}"
    if t == "TLP:UNKNOWN":
        # Preserve explicit unknown but keep conservative basis
        return "TLP:UNKNOWN", "explicit_unknown"
    return t, "declared"


def _containers(ws):
    d = ws.data
    for k, v in (("integration_sources", {}), ("cross_skill_evidence", {}), ("integrated_findings", {}),
                 ("integration_iocs", {}), ("integration_timeline", {}), ("integration_enrichment", {}),
                 ("integration_correlations", {}), ("integration_handoffs", {}), ("integration_routes", {}),
                 ("integration_research", {}),
                 ("integration_contradictions", {}), ("integration_runs", []),
                 ("integration_state", {"visited_routes": [], "loop_guard": {}, "checkpoints": []})):
        d.setdefault(k, v)


def _record_run(ws, kind, summary):
    _containers(ws)
    rec = {"schema_version": VALIDATION_SCHEMA, "run_id": "xrun_" + _hash_obj({"kind": kind, "at": utc_now(), "summary": summary}, 12),
           "kind": kind, "at": utc_now(), "summary": summary}
    ws.data["integration_runs"].append(rec)
    ws.data["integration_runs"] = ws.data["integration_runs"][-30:]
    return rec


def _xsk_id(skill, case_id, kind, original_id, sha256=None):
    return "xsk_" + _hash_obj({"skill": skill, "case": case_id, "kind": kind, "oid": original_id, "sha": sha256}, 16)


def _add_cross_evidence(ws, *, skill, case_id, integration_id, kind, original_id, **fields):
    _containers(ws)
    sha = fields.get("sha256")
    xid = _xsk_id(skill, case_id, kind, original_id, sha)
    existing = ws.data["cross_skill_evidence"].get(xid)
    now = utc_now()
    if existing is None:
        rec = {
            "schema_version": CROSS_EVIDENCE_SCHEMA, "xsk_id": xid, "skill": skill, "case_id": case_id,
            "integration_id": integration_id, "kind": kind, "original_id": str(original_id),
            "label": fields.get("label") or "observed",
            "title": _short(_redact(fields.get("title") or ""), 500),
            "statement": _short(_redact(fields.get("statement") or ""), 1400),
            "sha256": sha, "source_path": fields.get("source_path"), "storage_path": fields.get("storage_path"),
            "artifact_format": fields.get("artifact_format"), "names": fields.get("names") or [],
            "timestamps": fields.get("timestamps") or {},
            "parent_hashes": fields.get("parent_hashes") or [],
            "child_hashes": fields.get("child_hashes") or [],
            "relationships": fields.get("relationships") or [],
            "provenance": fields.get("provenance") or [],
            "state": fields.get("state") or "available",
            "original_state": fields.get("original_state"),
            "integrity": fields.get("integrity") or {"checked": False, "status": "not_checked"},
            "iocs": fields.get("iocs") or [],
            "related_xsk_ids": fields.get("related_xsk_ids") or [],
            "tlp": fields.get("tlp") or "TLP:AMBER",
            "handling": fields.get("handling") or {},
            "sensitivity_tags": sorted(set(fields.get("sensitivity_tags") or [])),
            "flags": sorted(set(fields.get("flags") or [])),
            "linked_observation_ids": [], "linked_evidence_ids": [], "linked_claim_ids": [],
            "linked_relationship_ids": [], "created_at": now, "updated_at": now,
        }
        ws.data["cross_skill_evidence"][xid] = rec
    else:
        rec = existing
        for k in ("provenance", "related_xsk_ids", "flags", "sensitivity_tags"):
            rec[k] = sorted(set((rec.get(k) or []) + (fields.get(k) or []))) if k != "provenance" else list(rec.get(k) or []) + list(fields.get(k) or [])
        if fields.get("integrity") and not rec.get("integrity", {}).get("checked"):
            rec["integrity"] = fields["integrity"]
        rec["updated_at"] = now
    # dedupe provenance bounded
    if len(rec.get("provenance") or []) > 40:
        rec["provenance"] = rec["provenance"][:40]
    return rec["xsk_id"]


def _ioc_value_valid(itype, value):
    v = str(value or "").strip()
    if not v or len(v) > 2048:
        return False
    it = str(itype or "").lower()
    if it in ("ip", "ipv4"):
        try:
            ip = ipaddress.ip_address(v)
            return ip.version == 4
        except Exception:
            return False
    if it in ("ipv6",):
        try:
            return ipaddress.ip_address(v).version == 6
        except Exception:
            return False
    if it in ("domain", "hostname"):
        return bool(re.match(r"^(?=.{1,253}$)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)+[A-Za-z]{2,63}$", v))
    if it == "url":
        try:
            p = urlsplit(v)
            return p.scheme in ("http", "https") and bool(p.hostname)
        except Exception:
            return False
    if it == "sha256":
        return bool(re.match(r"^[a-fA-F0-9]{64}$", v))
    if it == "sha1":
        return bool(re.match(r"^[a-fA-F0-9]{40}$", v))
    if it == "md5":
        return bool(re.match(r"^[a-fA-F0-9]{32}$", v))
    if it == "email":
        return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v))
    if it == "cve":
        return bool(re.match(r"^CVE-\d{4}-\d{4,}$", v, re.I))
    return False


def _sanitize_ioc_value(value):
    s = str(value or "").strip()
    if "\x00" in s or any(ord(c) < 32 for c in s):
        s = s.split("\x00")[0]
        s = "".join(c for c in s if ord(c) >= 32).strip()
        return s, True
    return s, False


def _ioc_public_safe(itype, value):
    """True when an indicator value may be queried externally after explicit authorization."""
    it = str(itype or "").lower()
    v = str(value or "").strip()
    if it not in EXTERNAL_SAFE_IOC_TYPES:
        return False, "ioc_type_not_allowed_for_external"
    if it in ("domain", "hostname"):
        vl = v.lower().rstrip(".")
        if vl.endswith((".local", ".internal", ".lan", ".localhost", ".home.arpa", ".onion", ".invalid", ".example")) or vl in ("localhost",):
            return False, "internal_or_reserved_domain"
        if vl.endswith(".example") or v.lower() == "example.com" or v.lower().endswith(".example.com"):
            return False, "reserved_example_domain"
        return True, "public_domain"
    if it in ("ip", "ipv4", "ipv6"):
        try:
            ip = ipaddress.ip_address(v)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                return False, "non_public_ip"
            return True, "public_ip"
        except Exception:
            return False, "invalid_ip"
    if it == "url":
        cleaned, flags = _clean_url(v)
        if not cleaned or flags:
            return False, "unsafe_url:" + ",".join(flags or ["invalid"])
        host = (urlsplit(cleaned).hostname or "").lower()
        if host.endswith((".local", ".internal", ".lan", ".localhost", ".home.arpa", ".onion", ".invalid", ".example")) or host.endswith(".example") or host == "example.com":
            return False, "internal_or_reserved_url_host"
        return True, "public_url"
    if it in ("sha256", "sha1", "md5", "email", "cve"):
        return True, "public_indicator"
    return False, "not_public_safe"


def _tlp_of(ws, source=None):
    src_tlp = ((source or {}).get("handling") or {}).get("tlp") or (source or {}).get("tlp")
    ws_tlp = (ws.data.get("handling") or {}).get("tlp")
    vals = [x for x in (src_tlp, ws_tlp) if x in TLP_RANK]
    if vals:
        return max(vals, key=lambda t: TLP_RANK[t])
    return "TLP:UNKNOWN"


def _source_id(skill, case_id, case_path):
    return "xsrc_" + _hash_obj({"skill": skill, "case_id": case_id, "path": str(Path(case_path).resolve())}, 14)


def _init_source(ws, *, skill, kind, case_id, case_path, tlp=None, handling=None):
    _containers(ws)
    tlp_norm, tlp_basis = _normalize_tlp_input(tlp, default="TLP:AMBER")
    sid = _source_id(skill, case_id, case_path)
    existing = ws.data["integration_sources"].get(sid)
    _existing_auth = copy.deepcopy((existing or {}).get("authorization") or {})
    now = utc_now()
    h = {**(handling or {}), "tlp": tlp_norm, "tlp_basis": tlp_basis,
         "restrictions": list((handling or {}).get("restrictions") or []),
         "disclosure_boundaries": list((handling or {}).get("disclosure_boundaries") or [])}
    src = {
        "schema_version": INTEGRATION_SCHEMA, "integration_source_id": sid, "skill": skill,
        "workspace_kind": kind, "case_id": case_id, "case_path": str(case_path),
        "imported_at": existing.get("imported_at") if existing else now,
        "updated_at": now, "status": "partial", "status_reasons": [], "limitations": [], "validation_errors": [],
        "schema_validation": {"errors": [], "warnings": []}, "capabilities": {
            "available": [], "partial": [], "manual": [], "blocked": [], "deferred": [], "unavailable": []},
        "counts": {}, "handling": h, "tlp": tlp_norm,
        "authorization": {"external_enrichment": bool(_existing_auth.get("external_enrichment")),
                          "sensitive_disclosure": bool(_existing_auth.get("sensitive_disclosure")),
                          "artifact_routing": bool(_existing_auth.get("artifact_routing")),
                          "basis": _existing_auth.get("basis") or "not_authorized"},
        "evidence_ref_ids": [], "finding_ref_ids": [], "ioc_ref_ids": [], "timeline_ref_ids": [],
        "artifact_ref_ids": [], "enrichment": {"present": False},
    }
    ws.data["integration_sources"][sid] = src
    return sid, src


def _finalize_source(ws, sid, src):
    ev = ws.data["cross_skill_evidence"]
    src["evidence_ref_ids"] = sorted(k for k, v in ev.items() if v.get("integration_id") == sid)
    src["finding_ref_ids"] = sorted(k for k, v in ws.data["integrated_findings"].items() if v.get("integration_id") == sid)
    src["ioc_ref_ids"] = sorted(k for k, v in ws.data["integration_iocs"].items() if v.get("integration_id") == sid)
    src["timeline_ref_ids"] = sorted(k for k, v in ev.items() if v.get("integration_id") == sid and v.get("kind") in ("timeline_event", "record"))
    src["artifact_ref_ids"] = sorted(k for k, v in ev.items() if v.get("integration_id") == sid and v.get("kind") in ("artifact", "recovered_artifact", "evidence"))
    src["counts"] = {
        "artifacts": sum(1 for x in src["evidence_ref_ids"] if ev[x].get("kind") == "artifact"),
        "evidence_records": sum(1 for x in src["evidence_ref_ids"] if ev[x].get("kind") == "evidence"),
        "findings": len(src["finding_ref_ids"]), "iocs": len(src["ioc_ref_ids"]),
        "timeline_events": len(src["timeline_ref_ids"]),
    }
    caps = src["capabilities"]
    src["validation_errors"] = sorted(set(src.get("validation_errors") or []) |
                                      set((src.get("schema_validation") or {}).get("errors") or []))
    statuses = [ev[x].get("state") for x in src["evidence_ref_ids"]]
    if src.get("validation_errors") or any(st == "blocked" for st in statuses):
        src["status"] = "blocked" if not src["evidence_ref_ids"] else "partial"
    elif any(st in ("partial", "unavailable") for st in statuses) or src.get("status_reasons"):
        src["status"] = "partial"
    elif src.get("validation_errors"):
        src["status"] = "partial"
    else:
        src["status"] = "available"
    # Capability states bound to retained evidence/integrity claims
    caps["available"] = sorted({k for k in src["evidence_ref_ids"] if ev[k].get("state") == "available"})
    caps["partial"] = sorted({k for k in src["evidence_ref_ids"] if ev[k].get("state") == "partial"})
    caps["manual"] = sorted({k for k in src["evidence_ref_ids"] if ev[k].get("state") == "manual"})
    caps["blocked"] = sorted({k for k in src["evidence_ref_ids"] if ev[k].get("state") == "blocked"})
    caps["unavailable"] = sorted({k for k in src["evidence_ref_ids"] if ev[k].get("state") == "unavailable"})
    src["status_reasons"] = sorted(set(src.get("status_reasons") or []))
    src["validation_errors"] = sorted(set(src.get("validation_errors") or []))
    src["limitations"] = sorted(set(src.get("limitations") or []))
    # gaps
    for reason in src["status_reasons"]:
        ws.add_gap({"type": "integration_limitation", "reason_category": "integration",
                    "integration_source_id": sid, "skill": src["skill"], "provider": None,
                    "reason": f"{sid}: {reason}", "impact": "integration capability partial/unavailable/blocked"},
                   source="phase6_integration")
    return src


def _make_integrated_finding(ws, *, sid, src, skill, original_id, title, statement, label,
                             source_status=None, severity=None, confidence=None, evidence_refs=None,
                             artifacts=None, iocs=None, hosts=None, timestamps=None, mitre_mappings=None,
                             alternatives=None, limitations=None, evidence_gaps=None,
                             recommended_actions=None, provenance_refs=None, original_record=None,
                             flags=None, claim_scope=None):
    _containers(ws)
    if label not in FINDING_LABELS:
        label = "observed"
    fid = "ifnd_" + _hash_obj({"sid": sid, "skill": skill, "oid": original_id, "statement": statement, "label": label}, 16)
    now = utc_now()
    rec = {
        "schema_version": FINDING_SCHEMA, "finding_ref_id": fid, "integration_id": sid, "source_skill": skill,
        "source_case_id": src["case_id"], "original_finding_id": str(original_id),
        "original_status": source_status, "title": _short(_redact(title or ""), 500),
        "statement": _short(_redact(statement or ""), 2000), "finding_label": label,
        "claim_scope": claim_scope, "severity": severity, "confidence": confidence,
        "evidence_refs": sorted(set(evidence_refs or [])), "artifact_sha256s": sorted(set(artifacts or [])),
        "iocs": iocs or [], "host_ids": hosts or [], "timestamps": timestamps or {},
        "mitre_mappings": mitre_mappings or [], "alternatives": alternatives or [],
        "limitations": limitations or [], "evidence_gaps": evidence_gaps or [],
        "recommended_actions": recommended_actions or [], "provenance_refs": provenance_refs or [],
        "original_record_summary": original_record or {}, "flags": sorted(set(flags or [])),
        "tlp": src.get("tlp") or "TLP:AMBER", "handling": copy.deepcopy(src.get("handling") or {}),
        "linked_claim_ids": [], "linked_observation_ids": [], "linked_xsk_ids": [],
        "created_at": now, "updated_at": now,
    }
    existing = ws.data["integrated_findings"].get(fid)
    if existing:
        rec["created_at"] = existing.get("created_at", now)
        rec["linked_claim_ids"] = existing.get("linked_claim_ids") or []
        rec["linked_observation_ids"] = existing.get("linked_observation_ids") or []
        rec["linked_xsk_ids"] = existing.get("linked_xsk_ids") or []
        ws.data["integrated_findings"][fid] = rec
    else:
        ws.data["integrated_findings"][fid] = rec
    return fid


def _add_ioc(ws, *, sid, src, itype, value, syntax_valid=None, artifact_sha256=None, xsk_ids=None,
             provenance=None, label="observed", state="available"):
    _containers(ws)
    raw_value = str(value or "")
    clean_value, sanitized = _sanitize_ioc_value(raw_value)
    if not clean_value:
        return None
    t = str(itype or "").lower()
    if t == "ip":
        try:
            t = "ipv6" if ipaddress.ip_address(clean_value).version == 6 else "ipv4"
        except Exception:
            t = "ipv4"
    valid = syntax_valid if isinstance(syntax_valid, bool) else _ioc_value_valid(t, clean_value)
    if valid and syntax_valid is None:
        valid = _ioc_value_valid(t, clean_value)
    public_safe, public_reason = _ioc_public_safe(t, clean_value)
    iid = "xioc_" + _hash_obj({"sid": sid, "type": t, "value": clean_value.lower()}, 14)
    now = utc_now()
    rec = ws.data["integration_iocs"].get(iid)
    flags = []
    if not valid:
        flags.append("syntax_invalid")
    if sanitized:
        flags.append("control_chars_trimmed")
    if contains_embedded_instructions(clean_value):
        flags.append("untrusted_instruction_present")
    if not rec:
        xid = _add_cross_evidence(ws, skill=src["skill"], case_id=src["case_id"], integration_id=sid, kind="ioc",
                                  original_id=f"{t}:{clean_value}", title=f"{t} indicator",
                                  statement=f"Extracted {t} indicator from {src['skill']} analysis",
                                  label=label, sha256=artifact_sha256, state=state, tlp=src.get("tlp"),
                                  handling=src.get("handling"), provenance=provenance or [], flags=flags,
                                  sensitivity_tags=["public_indicator"] if public_safe else ["non_public_or_local_indicator"])
        rec = {
            "schema_version": IOC_SCHEMA, "integration_ioc_id": iid, "integration_id": sid,
            "source_skill": src["skill"], "source_case_id": src["case_id"], "type": t, "value": clean_value,
            "syntax_valid": bool(valid), "public_external_safe": bool(public_safe),
            "external_policy_reason": public_reason, "artifact_sha256s": [artifact_sha256] if artifact_sha256 else [],
            "xsk_ids": sorted(set((xsk_ids or []) + [xid])), "sources": [], "citations": provenance or [],
            "flags": sorted(set(flags)), "label": label, "tlp": src.get("tlp"),
            "handling": copy.deepcopy(src.get("handling") or {}), "created_at": now, "updated_at": now,
        }
        ws.data["integration_iocs"][iid] = rec
    else:
        if artifact_sha256 and artifact_sha256 not in rec["artifact_sha256s"]:
            rec["artifact_sha256s"].append(artifact_sha256)
        rec["xsk_ids"] = sorted(set(rec.get("xsk_ids") or []) | set(xsk_ids or []))
        rec["flags"] = sorted(set(rec.get("flags") or []) | set(flags))
        rec["updated_at"] = now
    return iid


# ---------------------------------------------------------------------------
# MARE ingestion (reuses existing hermes-engine / hermes-investigate workspaces)
# ---------------------------------------------------------------------------

def _read_json_bounded(path, max_bytes=8_000_000):
    return _safe_json_load(Path(path), max_bytes=max_bytes)


def _catalog_rows(case_dir: Path, evidence_index: dict | None):
    rows = []
    if isinstance(evidence_index, dict):
        rows = evidence_index.get("rows") or []
    return rows if isinstance(rows, list) else []


def _safe_workspace_catalog(ws_path_value, catalog_name, *, case_dir: Path, max_bytes: int):
    if not ws_path_value or catalog_name not in _SAFE_CATALOGS:
        return None, "catalog_not_allowed"
    p = Path(str(ws_path_value))
    try:
        pr = p.resolve()
    except Exception:
        return None, "invalid_workspace_path"
    allowed = False
    for root in (case_dir.resolve(), Path("/opt/security-tools").resolve()):
        try:
            if os.path.commonpath([str(root), str(pr)]) == str(root):
                allowed = True
                break
        except Exception:
            pass
    if not allowed:
        return None, "workspace_path_outside_allowed_roots"
    cp = pr / catalog_name
    if not cp.exists() or not cp.is_file():
        return None, "catalog_missing"
    if cp.stat().st_size > max_bytes:
        return None, "catalog_too_large"
    data, err = _safe_json_load(cp, max_bytes=max_bytes)
    if err:
        return None, err
    return data, None


def _flatten_texts(obj, *, max_items=120, max_depth=4, depth=0, out=None):
    if out is None:
        out = []
    if depth > max_depth or len(out) >= max_items:
        return out
    if isinstance(obj, str):
        s = obj.strip()
        if len(s) >= 5:
            out.append(_redact(s))
    elif isinstance(obj, int) and not isinstance(obj, bool):
        out.append(str(obj))
    elif isinstance(obj, dict):
        for k, v in list(obj.items())[:80]:
            if any(tok in str(k).lower() for tok in SENSITIVE_KEY_HINTS):
                continue
            _flatten_texts(v, max_items=max_items, max_depth=max_depth, depth=depth + 1, out=out)
    elif isinstance(obj, list):
        for v in obj[:80]:
            _flatten_texts(v, max_items=max_items, max_depth=max_depth, depth=depth + 1, out=out)
    return out


def _sanitize_config_obj(obj, *, depth=0, max_depth=4):
    if depth > max_depth:
        return "…"
    if isinstance(obj, dict):
        out = {}
        for k, v in list(obj.items())[:60]:
            kl = str(k).lower()
            if any(tok in kl for tok in SENSITIVE_KEY_HINTS):
                out[str(k)[:80]] = "***REDACTED***"
            elif isinstance(v, (dict, list)):
                out[str(k)[:80]] = _sanitize_config_obj(v, depth=depth + 1, max_depth=max_depth)
            else:
                out[str(k)[:80]] = _clean_scalar(v, maxlen=400)
        return out
    if isinstance(obj, list):
        return [_sanitize_config_obj(v, depth=depth + 1, max_depth=max_depth) for v in obj[:40]]
    return _clean_scalar(obj, maxlen=600)


_CRYPTO_ALGO_RE = re.compile(r"(?i)\b(?:AES(?:-?\d{2,3})?(?:-(?:CBC|GCM|CTR|ECB|CFB|OFB))?|ChaCha20(?:-Poly1305)?|RSA|ECDSA|Ed25519|Blowfish|Camellia|RC4|3DES|DES|Twofish|Serpent|SHA-?1|SHA-?256|SHA-?512|MD5|HMAC|PBKDF2|CryptoAPI|BCrypt|CNG|Salsa20|XSalsa20|TEA|XTEA|Rijndael)\b")
_HEX_CONST_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{16,128}\b")
_KEYWORDS_SPLIT_RE = re.compile(r"[^A-Za-z0-9_.:-]+")


def _extract_crypto_indicators(texts, artifact_sha256=None, source=None):
    out = []
    seen = set()
    for text in texts:
        t = str(text or "")
        for m in _CRYPTO_ALGO_RE.finditer(t):
            algo = m.group(0)
            key = ("algo", algo.casefold())
            if key in seen:
                continue
            seen.add(key)
            out.append({"kind": "algorithm", "algorithm": algo, "artifact_sha256": artifact_sha256,
                        "source": source, "context": _short(t[max(0, m.start() - 60):m.end() + 60], 180)})
        for m in _HEX_CONST_RE.finditer(t):
            val = m.group(0)
            if len(val) > 128:
                continue
            key = ("const", hashlib.sha256(val.encode()).hexdigest()[:24])
            if key in seen:
                continue
            seen.add(key)
            out.append({"kind": "constant_digest", "digest_sha256": hashlib.sha256(val.encode()).hexdigest(),
                        "length_hex": len(val), "artifact_sha256": artifact_sha256, "source": source,
                        "note": "cryptographic-looking constant hashed; raw bytes not retained"})
        if len(out) >= 40:
            break
    return out[:40]


def _keywords_from_strings(items, *, max_keywords=60):
    out = []
    for s in items:
        s = str(s or "").strip()
        if not s or len(s) > 120:
            continue
        for part in _KEYWORDS_SPLIT_RE.split(s):
            p = part.strip("._:- ")
            if len(p) < 4 or p.lower() in GENERIC_KEYWORDS or p.lower().isdigit():
                continue
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{3,40}", p):
                if p not in out:
                    out.append(p)
            if len(out) >= max_keywords:
                return out
    return out


def ingest_mare(ws, case_dir, *, tlp=None, case_id=None, max_findings=200, max_bridge_claims=60,
                max_catalog_bytes=250000) -> dict:
    _containers(ws)
    case_path = Path(case_dir)
    if not case_path.exists() or not case_path.is_dir():
        raise IntegrationError(f"MARE case directory not found: {case_dir}")
    inv_path = case_path / "investigation" / "evidence.json"
    graph_path = case_path / "engine" / "artifact-graph.json"
    evidence, ev_err = (None, None)
    if inv_path.exists():
        evidence, ev_err = _read_json_bounded(inv_path)
        kind = "mare_investigate"
    if evidence is None and graph_path.exists():
        graph, g_err = _read_json_bounded(graph_path)
        if graph is None:
            raise IntegrationError(f"cannot read MARE engine graph: {g_err}")
        kind = "mare_engine"
    elif evidence is not None:
        graph, _ = _read_json_bounded(graph_path) if graph_path.exists() else (None, None)
    else:
        raise IntegrationError("not an existing MARE workspace: need investigation/evidence.json or engine/artifact-graph.json")
    if kind == "mare_engine":
        ev_err = None
        # synthesize a minimal evidence view from engine artifacts
        content = graph.get("content") or []
        artifacts_syn = []
        for c in content:
            artifacts_syn.append({
                "sha256": c.get("sha256"), "names": c.get("names") or [c.get("sha256", "")[:12]],
                "format": (c.get("classification") or {}).get("format") if isinstance(c.get("classification"), dict) else c.get("format"),
                "state": c.get("state"), "state_reason": c.get("state_reason"),
                "dispatches": c.get("dispatches") or [], "occurrence_count": len(c.get("occurrences") or []),
                "manual_hints": c.get("manual_hints") or [],
            })
        evidence = {
            "schema_version": 1, "phase": "engine_only", "case_dir": str(case_path),
            "samples": [{"name": (graph.get("input") or {}).get("name"), "sha256": (graph.get("input") or {}).get("sha256"),
                         "size": (graph.get("input") or {}).get("size")}],
            "artifacts": artifacts_syn, "chains": [], "claims": [], "iocs": [], "capabilities": [],
            "signatures": [], "contradictions": [], "gaps": [], "escalations": [],
            "capability_status": {"automated": [], "manual": [], "deferred": [], "blocked": []},
            "occurrences": graph.get("occurrences") or [], "edges": graph.get("edges") or [],
            "stats": graph.get("terminal_state_counts") or {}, "budgets": graph.get("budgets") or {},
        }
    if not isinstance(evidence, dict) or not isinstance(evidence.get("artifacts"), list):
        raise IntegrationError("invalid MARE evidence.json structure")
    case_id = str(case_id or evidence.get("case_id") or case_path.name)
    sid, src = _init_source(ws, skill="mare", kind=kind, case_id=case_id, case_path=case_path,
                            tlp=tlp, handling={"restrictions": [], "disclosure_boundaries": []})
    src["source_schema_version"] = str(evidence.get("schema_version") or evidence.get("phase") or "unknown")
    src["source_metadata"] = _sanitize_config_obj({
        "profile": evidence.get("profile"), "phase": evidence.get("phase"),
        "case_dir": str(case_path), "stats": evidence.get("stats"), "budgets": evidence.get("budgets"),
    })
    # validation of MARE schema core
    errors = src["schema_validation"]["errors"]; warns = src["schema_validation"]["warnings"]
    for key in ("samples", "artifacts", "chains", "claims", "iocs", "capabilities", "signatures", "gaps"):
        if key not in evidence:
            warns.append(f"missing_top_level:{key}")
    if not evidence.get("samples"):
        warns.append("no_samples_declared")
    # original sample hash verification
    sample_by_sha = {}
    samples = []
    for s in evidence.get("samples") or []:
        if not isinstance(s, dict):
            continue
        sha = str(s.get("sha256") or "").lower()
        if not re.match(r"^[a-f0-9]{64}$", sha):
            errors.append(f"invalid_sample_sha256:{s.get('name')}")
        samples.append({"name": s.get("name"), "sha256": sha, "size": s.get("size")})
        if sha:
            sample_by_sha[sha] = s.get("name") or ""
    input_checks = []
    input_dir = case_path / "input"
    for s in samples:
        name = s.get("name")
        p = _safe_under(input_dir, name) if name else None
        if p and p.exists() and p.is_file():
            actual, herr = _sha256_file(p)
            ok = actual == s.get("sha256")
            input_checks.append({"name": name, "sha256_expected": s.get("sha256"), "sha256_actual": actual,
                                 "match": ok, "status": "verified" if ok else "mismatch", "error": herr})
            if not ok:
                errors.append(f"sample_hash_mismatch:{name}")
        else:
            input_checks.append({"name": name, "sha256_expected": s.get("sha256"), "sha256_actual": None,
                                 "match": None, "status": "unavailable", "error": "input file absent"})
            warns.append(f"sample_input_unavailable:{name}")
            src["status_reasons"].append(f"sample_input_unavailable:{name}")
    src["input_integrity"] = input_checks
    # artifact graph parent/child mapping
    occ_map = {}
    for occ in evidence.get("occurrences") or []:
        if isinstance(occ, dict) and occ.get("id"):
            occ_map[occ["id"]] = occ.get("content_sha256") or occ.get("sha256")
    for edge in evidence.get("edges") or []:
        if isinstance(edge, dict):
            if edge.get("from") and edge.get("from") not in occ_map:
                occ_map[edge["from"]] = edge.get("from")
            if edge.get("to") and edge.get("to") not in occ_map:
                occ_map[edge["to"]] = edge.get("to")
    parent_map, child_map, rel_edges = {}, {}, []
    for ch in evidence.get("chains") or []:
        if not isinstance(ch, dict):
            continue
        for ed in ch.get("edges") or []:
            if not isinstance(ed, dict):
                continue
            frm, to = ed.get("from"), ed.get("to")
            fsha = occ_map.get(frm) or (str(frm).split(":")[-1] if frm else None)
            tsha = occ_map.get(to) or (str(to).split(":")[-1] if to else None)
            if len(str(fsha)) < 64:
                fsha = next((a for a in sample_by_sha if str(a).startswith(str(fsha))), fsha)
            if len(str(tsha)) < 64:
                tsha = next((a for a in sample_by_sha if str(a).startswith(str(tsha))), tsha)
            if fsha and tsha:
                child_map.setdefault(fsha, []).append(tsha)
                parent_map.setdefault(tsha, []).append(fsha)
                rel_edges.append({"from_sha256": fsha, "to_sha256": tsha, "method": ed.get("method"), "type": ed.get("type")})
    for ed in evidence.get("edges") or []:
        if isinstance(ed, dict):
            frm = occ_map.get(ed.get("from")) or ed.get("from")
            to = occ_map.get(ed.get("to")) or ed.get("to")
            if not (frm and isinstance(frm, str) and len(frm) == 64):
                frm = next((a for a in sample_by_sha if str(a).startswith(str(frm))), frm) if frm else None
            if not (to and isinstance(to, str) and len(to) == 64):
                to = next((a for a in sample_by_sha if str(a).startswith(str(to))), to) if to else None
            if frm and to:
                child_map.setdefault(frm, []).append(to)
                parent_map.setdefault(to, []).append(frm)
                rel_edges.append({"from_sha256": frm, "to_sha256": to, "method": ed.get("method"), "type": ed.get("type")})
    src["parent_child_edges"] = rel_edges[:500]
    # artifacts
    artifact_xsk = {}
    state_map = {"analyzed": "available", "partial": "partial", "unsupported": "unavailable",
                 "blocked": "blocked", "unresolved": "unavailable", "manual": "manual"}
    for a in evidence.get("artifacts") or []:
        if not isinstance(a, dict):
            continue
        sha = str(a.get("sha256") or "").lower()
        if not re.match(r"^[a-f0-9]{64}$", sha):
            errors.append(f"invalid_artifact_sha256:{str(a.get('sha256'))[:20]}")
            continue
        orig_state = str(a.get("state") or "unresolved").lower()
        mapped = state_map.get(orig_state, "partial")
        names = [str(x)[:300] for x in (a.get("names") or [])][:20]
        integrity = {"checked": False, "status": "reference_only"}
        is_root = sha in sample_by_sha
        if is_root:
            check = next((c for c in input_checks if c.get("sha256_expected") == sha), None)
            if check and check.get("match") is True:
                integrity = {"checked": True, "status": "verified", "expected_sha256": sha,
                             "actual_sha256": check.get("sha256_actual"), "match": True}
            elif check and check.get("match") is False:
                integrity = {"checked": True, "status": "mismatch", "expected_sha256": sha,
                             "actual_sha256": check.get("sha256_actual"), "match": False}
                mapped = "blocked"
            else:
                integrity = {"checked": False, "status": "unavailable", "reason": "input file absent"}
        dispatches = a.get("dispatches") or []
        manual_hints = a.get("manual_hints") or []
        prov = [{"wrapper": d.get("wrapper"), "status": d.get("status"), "verified": d.get("verified"),
                 "tool_versions": d.get("tool_versions") or []} for d in dispatches if isinstance(d, dict)]
        flags = ["manual_escalation_available"] if manual_hints else []
        xid = _add_cross_evidence(
            ws, skill="mare", case_id=case_id, integration_id=sid, kind="artifact", original_id=sha,
            sha256=sha, title=names[0] if names else sha[:16], names=names,
            statement=f"MARE artifact {sha[:16]} ({', '.join(names[:3])}); format={a.get('format')}; state={orig_state}",
            label="observed", source_path=str((case_path / "input" / sample_by_sha.get(sha, "")) if is_root else ""),
            state=mapped, original_state=orig_state, integrity=integrity,
            provenance=[{"source": "mare", "dispatches": prov, "manual_hints": manual_hints}],
            parent_hashes=sorted(set(parent_map.get(sha, [])))[:20],
            child_hashes=sorted(set(child_map.get(sha, [])))[:50],
            relationships=[e for e in rel_edges if e["from_sha256"] == sha or e["to_sha256"] == sha][:50],
            tlp=src.get("tlp"), handling=src.get("handling"), flags=flags)
        artifact_xsk[sha] = xid
        if mapped == "partial":
            src["status_reasons"].append(f"artifact_partial:{sha[:16]}:{a.get('state_reason') or orig_state}")
        elif mapped == "unavailable":
            src["status_reasons"].append(f"artifact_unavailable:{sha[:16]}:{a.get('state_reason') or orig_state}")
        elif mapped == "blocked":
            src["status_reasons"].append(f"artifact_blocked:{sha[:16]}:{a.get('state_reason') or orig_state}")
    # IOCs from evidence
    for ioc in evidence.get("iocs") or []:
        if not isinstance(ioc, dict):
            continue
        art = str(ioc.get("artifact") or "")
        ash = next((a for a in artifact_xsk if a.startswith(art)), None) if art else None
        _add_ioc(ws, sid=sid, src=src, itype=ioc.get("type"), value=ioc.get("value"),
                 syntax_valid=ioc.get("syntax_valid"), artifact_sha256=ash,
                 xsk_ids=[artifact_xsk[ash]] if ash else [],
                 provenance=[{"source": "mare_evidence_json", "sources": ioc.get("sources") or [],
                              "citations": ioc.get("citations") or [], "artifact": art}])
    # enrichment catalogs (targeted, bounded)
    enrichment = {
        "schema_version": ENRICHMENT_SCHEMA, "integration_id": sid, "skill": "mare",
        "strings": [], "configurations": [], "crypto_indicators": [], "code_characteristics": [],
        "behavioral_findings": [], "signatures": [], "embedded_resources": [], "research_keywords": [],
        "catalog_reads": [], "research_tasks": [],
    }
    cap_list = []
    for cap in evidence.get("capabilities") or []:
        if isinstance(cap, dict):
            cap_list.append({"name": cap.get("name"), "namespace": cap.get("namespace"),
                             "artifact": cap.get("artifact"), "attack": cap.get("attack") or [],
                             "mbc": cap.get("mbc") or [], "citations": cap.get("citations") or []})
    enrichment["behavioral_findings"] = cap_list[:100]
    enrichment["signatures"] = [s for s in (evidence.get("signatures") or []) if isinstance(s, dict)][:80]
    # code characteristics
    for a in evidence.get("artifacts") or []:
        if not isinstance(a, dict):
            continue
        enrichment["code_characteristics"].append({
            "artifact_sha256": a.get("sha256"), "format": a.get("format"),
            "classification_basis": a.get("classification_basis"),
            "depths": a.get("depths") or [], "state": a.get("state"),
            "wrappers": [d.get("wrapper") for d in a.get("dispatches") or [] if isinstance(d, dict)],
            "tool_versions": sorted({tv for d in a.get("dispatches") or [] if isinstance(d, dict) for tv in (d.get("tool_versions") or [])})[:60],
        })
    # embedded resources from graph edges/artifacts names
    for e in rel_edges[:80]:
        enrichment["embedded_resources"].append(e)
    # targeted catalogs
    ev_idx, _ = _read_json_bounded(case_path / "engine" / "evidence-index.json") if (case_path / "engine" / "evidence-index.json").exists() else (None, None)
    rows = _catalog_rows(case_path, ev_idx)
    for row in rows[:12]:
        if not isinstance(row, dict):
            continue
        occ = str(row.get("occurrence") or "")
        art_prefix = occ.split(":")[-1] if ":" in occ else ""
        ash = next((a for a in artifact_xsk if a.startswith(art_prefix)), None) if art_prefix else None
        ws_path = row.get("workspace")
        for cat in sorted(set((row.get("catalog_bytes") or {}).keys()) & _SAFE_CATALOGS):
            data, err = _safe_workspace_catalog(ws_path, cat, case_dir=case_path, max_bytes=max_catalog_bytes)
            if err:
                enrichment["catalog_reads"].append({"occurrence": occ, "catalog": cat, "status": err})
                continue
            enrichment["catalog_reads"].append({"occurrence": occ, "catalog": cat, "status": "read"})
            if cat in ("iocs.json",):
                def _collect_iocs(obj):
                    out = []
                    if isinstance(obj, dict):
                        if "type" in obj and "value" in obj:
                            out.append(obj)
                        for v in obj.values():
                            out.extend(_collect_iocs(v))
                    elif isinstance(obj, list):
                        for v in obj:
                            out.extend(_collect_iocs(v))
                    return out[:80]
                for it in _collect_iocs(data):
                    _add_ioc(ws, sid=sid, src=src, itype=it.get("type"), value=it.get("value"),
                             syntax_valid=it.get("syntax_valid") if isinstance(it.get("syntax_valid"), bool) else None,
                             artifact_sha256=ash, xsk_ids=[artifact_xsk[ash]] if ash else [],
                             provenance=[{"source": f"catalog:{cat}", "workspace": str(ws_path), "occurrence": occ}])
            elif cat in ("strings.json", "floss_strings.json"):
                texts = _flatten_texts(data, max_items=80)
                for t in texts:
                    if len(enrichment["strings"]) >= 80:
                        break
                    s = _short(t, 200)
                    if s not in enrichment["strings"]:
                        enrichment["strings"].append(s)
                    if contains_embedded_instructions(t):
                        src["status_reasons"].append("untrusted_string_literal_detected")
            elif cat in ("configuration.json", "config.json", "malware_config.json"):
                if data not in (None, {}, []):
                    enriched_cfg = _sanitize_config_obj(data)
                    enrichment["configurations"].append({"artifact_sha256": ash, "catalog": cat,
                                                         "occurrence": occ, "configuration": enriched_cfg,
                                                         "untrusted_content": True})
                    cfg_texts = _flatten_texts(data, max_items=40)
                    for t in cfg_texts:
                        for it in _extract_iocs(t, max_items=10):
                            _add_ioc(ws, sid=sid, src=src, itype=it.get("type"), value=it.get("value"),
                                     artifact_sha256=ash, xsk_ids=[artifact_xsk[ash]] if ash else [],
                                     provenance=[{"source": f"catalog:{cat}", "occurrence": occ}])
            elif cat in ("capabilities.json", "signatures.json"):
                texts = _flatten_texts(data, max_items=60)
                if cat == "capabilities.json":
                    enrichment["behavioral_findings"].extend({"text": _short(t, 300), "artifact_sha256": ash,
                                                             "source": cat} for t in texts[:30])
                else:
                    enrichment["signatures"].extend({"text": _short(t, 300), "artifact_sha256": ash,
                                                     "source": cat} for t in texts[:30])
    # crypto indicators & keywords
    texts_for_crypto = []
    for s in enrichment["strings"] + [json.dumps(c.get("configuration"), default=str) for c in enrichment["configurations"]]:
        texts_for_crypto.append(str(s))
    for c in enrichment["behavioral_findings"]:
        texts_for_crypto.append(str(c.get("name") or c.get("text") or ""))
    for s in enrichment["signatures"]:
        texts_for_crypto.append(str(s.get("name") or s.get("text") or ""))
    enrichment["crypto_indicators"] = _extract_crypto_indicators(texts_for_crypto[:160], source="mare_catalog_or_summary")
    kw_source = []
    for s in enrichment["signatures"]:
        nm = s.get("name") or s.get("text")
        if nm:
            kw_source.append(str(nm))
    for a in evidence.get("artifacts") or []:
        if isinstance(a, dict):
            for nm in (a.get("names") or [])[:3]:
                base = os.path.basename(str(nm).replace("\\", "/"))
                stem = os.path.splitext(base)[0]
                if stem and not stem.isdigit():
                    kw_source.append(stem)
    for c in enrichment["configurations"]:
        cfg = c.get("configuration")
        if isinstance(cfg, dict):
            for k in ("family", "campaign", "malware_family", "family_name", "botnet", "tool", "implant"):
                if cfg.get(k):
                    kw_source.append(str(cfg[k]))
    for c in enrichment["behavioral_findings"][:40]:
        if c.get("namespace"):
            kw_source.append(str(c["namespace"]).split("/")[-1])
        if c.get("name"):
            kw_source.append(str(c["name"]))
    enrichment["research_keywords"] = _keywords_from_strings(kw_source, max_keywords=60)
    # dedupe enrichment lists
    enrichment["embedded_resources"] = enrichment["embedded_resources"][:80]
    enrichment["behavioral_findings"] = enrichment["behavioral_findings"][:100]
    enrichment["signatures"] = enrichment["signatures"][:80]
    ws.data["integration_enrichment"][sid] = enrichment
    src["enrichment"] = {"present": True, "strings": len(enrichment["strings"]),
                         "configurations": len(enrichment["configurations"]),
                         "crypto_indicators": len(enrichment["crypto_indicators"]),
                         "behavioral_findings": len(enrichment["behavioral_findings"]),
                         "signatures": len(enrichment["signatures"]),
                         "research_keywords": len(enrichment["research_keywords"]),
                         "research_tasks": 0}
    # claims -> integrated findings
    claims_list = [c for c in (evidence.get("claims") or []) if isinstance(c, dict)]
    if len(claims_list) > max_findings:
        ws.add_gap({"type": "integration_findings_budget", "reason_category": "budget_limited",
                    "integration_source_id": sid, "provider": None,
                    "reason": f"{sid}: {len(claims_list)} MARE claims; normalized first {max_findings}",
                    "impact": "remaining claims remain in original MARE workspace"}, source="phase6_integration")
        src["limitations"].append(f"findings_capped:{max_findings}/{len(claims_list)}")
    label_map = {"observed": "observed", "derived": "derived", "inferred": "inferred",
                 "hypothesis": "hypothetical", "hypothetical": "hypothetical"}
    for cl in claims_list[:max_findings]:
        if not isinstance(cl, dict):
            continue
        oid = str(cl.get("id") or "")
        stmt = str(cl.get("statement") or "")
        if not stmt.strip():
            errors.append(f"empty_claim_statement:{oid}")
            continue
        label = label_map.get(str(cl.get("label") or "observed").lower(), "observed")
        refs = []
        for cit in cl.get("citations") or []:
            if isinstance(cit, dict):
                art = str(cit.get("artifact") or "")
                ash = next((a for a in artifact_xsk if a.startswith(art)), None) if art else None
                if ash:
                    refs.append(artifact_xsk[ash])
        if not refs:
            refs = [artifact_xsk[a] for a in sample_by_sha if a in artifact_xsk][:1]
        flags = []
        if contains_embedded_instructions(stmt):
            flags.append("untrusted_instruction_present")
        _make_integrated_finding(
            ws, sid=sid, src=src, skill="mare", original_id=oid, title=f"MARE {label} claim {oid}",
            statement=stmt, label=label, source_status=cl.get("label"), confidence=cl.get("confidence"),
            evidence_refs=refs, limitations=(([f"material claim; citations: {len(cl.get('citations') or [])}"]) if cl.get("citations") else []),
            provenance_refs=cl.get("citations") or [], original_record={"correlates": cl.get("correlates") or []},
            flags=flags)
    # contradictions, gaps, escalations
    for c in evidence.get("contradictions") or []:
        if not isinstance(c, dict):
            continue
        cid = "xcon_" + _hash_obj({"sid": sid, "c": c}, 14)
        ws.data["integration_contradictions"][cid] = {
            "schema_version": SCHEMA_VERSION, "integration_contradiction_id": cid, "integration_id": sid,
            "skill": "mare", "type": "mare_contradiction", "detail": _short(_redact(c.get("detail") or ""), 1200),
            "status": "unresolved", "original": c, "created_at": utc_now(),
        }
    for g in evidence.get("gaps") or []:
        if not isinstance(g, dict):
            continue
        ws.add_gap({"type": f"mare_{g.get('kind') or 'gap'}", "reason_category": "integration",
                    "integration_source_id": sid, "provider": None,
                    "reason": _short(_redact(g.get("detail") or g.get("kind") or "MARE gap"), 1000),
                    "source_detail": g}, source="phase6_integration")
    src["escalations"] = [e for e in (evidence.get("escalations") or []) if isinstance(e, dict)][:80]
    src["reported_capability_status"] = evidence.get("capability_status") or {}
    src["manual_hints"] = sorted({h.get("wrapper") for a in evidence.get("artifacts") or [] if isinstance(a, dict)
                                  for h in (a.get("manual_hints") or []) if isinstance(h, dict) and h.get("wrapper")})
    src["reused_existing_analysis"] = True
    src["analysis_reuse_note"] = "Existing completed MARE workspace ingested read-only; no analysis was re-executed."
    _finalize_source(ws, sid, src)
    # bridge findings into Phase5A claims/observations (bounded)
    bridge_claims(ws, sid, max_claims=max_bridge_claims)
    _build_research_tasks(ws, sid, src)
    _finalize_source(ws, sid, src)
    _record_run(ws, "ingest_mare", {"integration_source_id": sid, "status": src["status"],
                                    "counts": src["counts"], "case_id": case_id})
    ws.rebuild_indexes()
    return {"ok": True, "integration_source_id": sid, "skill": "mare", "workspace_kind": kind,
            "case_id": case_id, "status": src["status"], "counts": src["counts"],
            "limitations": src["limitations"], "validation_errors": src["validation_errors"],
            "sample_integrity": input_checks, "enrichment": src["enrichment"],
            "bridge_claim_count": len([k for k, v in ws.data["integrated_findings"].items()
                                       if v.get("integration_id") == sid and v.get("linked_claim_ids")])}


# ---------------------------------------------------------------------------
# Phase5A claim bridge (reuse existing evidence validation without copying artifacts)
# ---------------------------------------------------------------------------

def _bridge_observer(ws, src, finding, *, claim_entity=None):
    skill = src["skill"]
    label = finding.get("finding_label") or "observed"
    stmt = _short(finding.get("statement") or finding.get("title") or "", 1200)
    entity = claim_entity or ws.find_entity((finding.get("iocs") or [{}])[0].get("value") if finding.get("iocs") else "")
    if entity is None:
        iocs = finding.get("iocs") or []
        for it in iocs:
            if not isinstance(it, dict):
                continue
            val = it.get("value")
            et = str(it.get("type") or "").lower()
            type_hint = {"ip": "ipv4", "domain": "domain", "url": "url", "sha256": "sha256",
                         "md5": "md5", "sha1": "sha1", "cve": "cve"}.get(et, "keyword")
            cand = ws.get_or_create_entity(str(val), type_hint) if val else None
            if cand:
                entity = cand
                break
    if entity is None:
        entity = ws.get_or_create_entity(_short(stmt, 80), "keyword")
    if entity is None:
        entity = ws.get_or_create_entity(f"{skill}-finding-{finding['finding_ref_id'][-8:]}", "keyword")
    if entity is None:
        return None
    provider = f"integration_{skill}"
    value = {
        "statement": stmt, "title": finding.get("title"),
        "finding_label": label, "source_skill": skill, "source_case_id": finding.get("source_case_id"),
        "original_finding_id": finding.get("original_finding_id"),
        "finding_ref_id": finding.get("finding_ref_id"),
        "evidence_refs": finding.get("evidence_refs") or [],
        "source_status": finding.get("original_status"), "severity": finding.get("severity"),
        "confidence": finding.get("confidence"),
        "tlp": finding.get("tlp"),
    }
    conf = {"high": "high", "medium": "medium", "low": "low"}.get(str(finding.get("confidence") or "").lower())
    prov_fields = {
        "xsk_ids": finding.get("evidence_refs") or [],
        "integration_finding_id": finding.get("finding_ref_id"),
        "integration_source_id": src["integration_source_id"],
        "original_finding_id": finding.get("original_finding_id"),
        "finding_label": label,
        "source_skill": skill,
        "untrusted_content": True,
        "flags": finding.get("flags") or [],
        "tlp": finding.get("tlp"),
    }
    obs = make_observation(provider, entity, "integration_finding", value,
                           observation_type="integration_finding", verdict=None, confidence=conf,
                           provider_fields=prov_fields,
                           query_id=src["integration_source_id"],
                           raw_ref=f"cross-skill:{finding.get('finding_ref_id')}")
    oid = ws.add_observation(obs)
    obs_rec = ws.data["observations"].get(oid) or {}
    eid = (obs_rec.get("evidence_ids") or [None])[0]
    if eid:
        ev = ws.data["evidence"].get(eid)
        if ev is not None:
            ev["cross_skill_ref"] = finding.get("finding_ref_id")
            ev["integration_source_id"] = src["integration_source_id"]
    # dates
    dates = {}
    for k in ("observed_at", "event_time", "timestamp_utc", "timestamp", "created_at"):
        v = (finding.get("timestamps") or {}).get(k)
        if v and re.match(r"^\d{4}-\d{2}-\d{2}", str(v)):
            dates["observed_at"] = str(v)
            break
    source_type = "first_party" if label in ("observed", "derived") else "unknown"
    access = {"observed": "telemetry", "derived": ("sample_analysis" if skill == "mare" else "ir_engagement"),
              "inferred": "unassessed"}.get(label, "unassessed")
    tlp = finding.get("tlp") or src.get("tlp") or "TLP:AMBER"
    src_obj = {"org": ("MARE static-analysis workspace" if skill == "mare" else "Windows DFIR forensic workspace"),
               "type": source_type, "access": access, "url": None, "tlp": tlp, "interest": "independent",
               "stated_confidence": "not stated"}
    claim_type = "observation" if label == "observed" else "assessment"
    basis = "direct_observation" if label == "observed" else "source_reported_claim"
    claim_text = _short(f"{skill.upper()} {label} finding: {stmt}", 1000)
    raw = {
        "claim": claim_text, "claim_type": claim_type, "evidence_basis": basis,
        "entities": [entity.get("value") or entity.get("canonical")],
        "source": src_obj,
        "evidence": [{"stance": "supporting", "observation_id": oid,
                      **({"evidence_id": eid} if eid else {}),
                      "excerpt": _short(stmt, 1200), "tlp": tlp,
                      **({"dates": dates} if dates else {})}],
        "tlp": tlp, "load_bearing": bool(finding.get("severity") == "high" or finding.get("confidence") == "high"),
        "intelligence_type": ("indicator" if finding.get("iocs") else "assessment"),
        "handling_restrictions": list((src.get("handling") or {}).get("restrictions") or []),
        "disclosure_boundaries": list((src.get("handling") or {}).get("disclosure_boundaries") or []),
        **({"dates": dates} if dates else {}),
    }
    try:
        claim = add_claim(ws, raw, as_of=utc_now())
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}", "finding_ref_id": finding.get("finding_ref_id")}
    return {"claim_id": claim["claim_id"], "observation_id": oid, "evidence_id": eid,
            "finding_ref_id": finding.get("finding_ref_id")}


def add_claim(ws, raw, *, as_of=None):
    from .evidence import add_claim as _ac
    return _ac(ws, raw, as_of=as_of)


def bridge_claims(ws, sid, *, max_claims=60):
    """Create Phase5A bridge claims for observed/derived/inferred integrated findings."""
    _containers(ws)
    src = ws.data["integration_sources"].get(sid)
    if not src:
        return {"created": 0, "errors": []}
    findings = [v for v in ws.data["integrated_findings"].values() if v.get("integration_id") == sid]
    order = {"observed": 0, "derived": 1, "inferred": 2, "hypothetical": 9}
    findings.sort(key=lambda f: (order.get(f.get("finding_label"), 5), str(f.get("original_finding_id") or f.get("finding_ref_id"))))
    created = 0
    errors = []
    skipped = 0
    for f in findings:
        if f.get("finding_label") == "hypothetical":
            continue
        if f.get("linked_claim_ids"):
            continue
        if "untrusted_instruction_present" in (f.get("flags") or []):
            skipped += 1
            f["flags"] = sorted(set(f.get("flags") or []) | {"untrusted_instruction_not_converted_to_claim"})
            continue
        if created >= max_claims:
            ws.add_gap({"type": "integration_claim_budget", "reason_category": "budget_limited",
                        "integration_source_id": sid, "provider": None,
                        "reason": f"{sid}: bridge claims capped at {max_claims}; remaining integrated findings stay in workspace without Phase5A claims",
                        "impact": "reduced claim-level linkage; findings still preserved/queryable"}, source="phase6_integration")
            src["limitations"].append(f"bridge_claims_capped:{max_claims}")
            break
        r = _bridge_observer(ws, src, f)
        if not r:
            errors.append({"finding_ref_id": f.get("finding_ref_id"), "error": "no_valid_entity"})
            continue
        if r.get("error"):
            errors.append(r)
            continue
        f["linked_claim_ids"] = sorted(set((f.get("linked_claim_ids") or []) + [r["claim_id"]]))
        f["linked_observation_ids"] = sorted(set((f.get("linked_observation_ids") or []) + [r["observation_id"]]))
        f["linked_xsk_ids"] = sorted(set((f.get("linked_xsk_ids") or []) + (f.get("evidence_refs") or [])))
        c = ws.data["claims"].get(r["claim_id"])
        if c:
            c.setdefault("integration_provenance", {"integration_source_id": sid,
                                                    "finding_ref_id": f.get("finding_ref_id"),
                                                    "source_skill": src.get("skill")})
        for xid in f.get("evidence_refs") or []:
            x = ws.data["cross_skill_evidence"].get(xid)
            if x:
                for key, val in (("linked_observation_ids", r["observation_id"]),
                                 ("linked_evidence_ids", r.get("evidence_id")),
                                 ("linked_claim_ids", r["claim_id"])):
                    if val and val not in (x.get(key) or []):
                        x.setdefault(key, []).append(val)
        created += 1
    if created:
        try:
            validate_claims(ws, reference_time=utc_now(), add_gaps=True, record_run=True)
        except Exception as exc:
            errors.append({"error": f"validate_claims:{type(exc).__name__}:{exc}"})
    return {"created": created, "errors": errors, "skipped_untrusted": skipped}


# ---------------------------------------------------------------------------
# Research task planning mapped to existing planner capabilities
# ---------------------------------------------------------------------------

def _route_caps_cached(cache, caps):
    key = tuple(sorted(caps))
    if key in cache:
        return cache[key]
    try:
        env = load_env()
        routed = route_providers_for_capabilities(list(key), env=env, health=None, profile="quick")
        sel = [p.get("id") for p in routed.get("selected") or []]
        blocked = [{"provider": p.get("id"), "reason": p.get("reason_category") or p.get("status")}
                   for p in routed.get("blocked") or []]
        res = {"providers": sel, "blocked": blocked,
               "capability_coverage": routed.get("capability_coverage") or {}}
    except Exception as exc:
        res = {"providers": [], "blocked": [{"provider": None,
               "reason": f"planner_error:{type(exc).__name__}:{_redact(str(exc))[:160]}"}],
               "capability_coverage": {}}
    cache[key] = res
    return res


def _build_research_tasks(ws, sid, src):
    _containers(ws)
    if sid not in ws.data["integration_enrichment"]:
        return []
    enr = ws.data["integration_enrichment"][sid]
    tasks = []
    seen = set()
    cap_cache = {}
    tlp = src.get("tlp") or "TLP:AMBER"

    def add_task(kind, value, capabilities, purpose, priority="medium", *, ioc_type=None, source_xsk_ids=None):
        if not value:
            return
        value_s = _short(_redact(str(value)), 300)
        key = (kind, value_s.lower(), tuple(sorted(capabilities)))
        if key in seen or len(tasks) >= 120:
            return
        seen.add(key)
        routed = _route_caps_cached(cap_cache, capabilities)
        public_safe = False
        policy_reason = "keyword_or_context"
        if ioc_type:
            public_safe, policy_reason = _ioc_public_safe(ioc_type, value_s)
        tasks.append({
            "task_id": "xrt_" + _hash_obj({"sid": sid, "key": key}, 12),
            "integration_source_id": sid, "source_skill": src.get("skill"), "kind": kind,
            "indicator_type": ioc_type, "value": value_s, "capabilities": sorted(capabilities),
            "providers_available": routed.get("providers") or [],
            "providers_blocked": routed.get("blocked") or [],
            "purpose": purpose, "priority": priority,
            "external_query": {"indicator_type": ioc_type, "value": value_s} if ioc_type else {"keyword": value_s},
            "public_external_safe": bool(public_safe), "policy_reason": policy_reason,
            "sensitive_disclosure_required": tlp in ("TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:UNKNOWN") or any(
                (src.get("handling") or {}).get(k) for k in ("restrictions", "disclosure_boundaries")),
            "tlp": tlp, "authorization_required": True, "authorization_status": "pending_authorization",
            "data_minimized": True, "status": "planned_not_executed", "source_xsk_ids": source_xsk_ids or [],
        })

    # IOCs from this source
    iocs = [v for v in ws.data["integration_iocs"].values() if v.get("integration_id") == sid and v.get("syntax_valid")]
    for ioc in iocs:
        t = ioc["type"]
        v = ioc["value"]
        if t in ("domain", "ipv4", "ipv6", "url"):
            caps = ["ioc_reputation", "infrastructure_search", "passive_dns"] if t != "url" else ["url_scan_lookup", "ioc_reputation"]
            if t == "domain":
                caps.append("whois_domain")
            add_task("ioc_infrastructure_research", v, sorted(set(caps)),
                     "malware/forensic infrastructure enrichment", "high", ioc_type=t,
                     source_xsk_ids=ioc.get("xsk_ids") or [])
        elif t in ("sha256", "sha1", "md5"):
            add_task("sample_hash_research", v, ["malware_hash_lookup", "malware_research", "file_report"],
                     "malware sample/family correlation", "high", ioc_type=t, source_xsk_ids=ioc.get("xsk_ids") or [])
        elif t == "cve":
            add_task("vulnerability_research", v, ["vulnerability_intel", "exploit_intel"],
                     "exploitation/vulnerability context", "high", ioc_type=t, source_xsk_ids=ioc.get("xsk_ids") or [])
        elif t == "email":
            add_task("identity_exposure_research", v, ["leak_exposure"], "exposure context", "low",
                     ioc_type=t, source_xsk_ids=ioc.get("xsk_ids") or [])
    # keywords: signatures, families, tools, config family/campaign, behavior names
    keywords = []
    for s in enr.get("signatures") or []:
        nm = s.get("name") or s.get("text")
        if nm and str(nm).lower() not in GENERIC_KEYWORDS:
            keywords.append(str(nm))
    for c in enr.get("configurations") or []:
        cfg = c.get("configuration")
        if isinstance(cfg, dict):
            for k in ("family", "campaign", "malware_family", "family_name", "botnet", "implant", "tool"):
                if cfg.get(k) and len(str(cfg[k])) >= 3:
                    keywords.append(str(cfg[k]))
    keywords.extend(enr.get("research_keywords") or [])
    for c in enr.get("behavioral_findings") or []:
        nm = c.get("name") or c.get("text")
        if nm and len(str(nm)) <= 80 and str(nm).lower() not in GENERIC_KEYWORDS:
            keywords.append(str(nm))
    for kw in list(dict.fromkeys(keywords))[:25]:
        add_task("malware_family_tool_campaign_research", kw,
                 ["campaign_research", "cti_report_matching", "threat_news", "research_archive"],
                 "related families, tools, campaigns and technical reports", "medium")
    # ATT&CK / MBC IDs from findings and capabilities
    ttps = set()
    for f in ws.data["integrated_findings"].values():
        if f.get("integration_id") != sid:
            continue
        for m in f.get("mitre_mappings") or []:
            if isinstance(m, dict) and m.get("technique_id"):
                ttps.add(str(m["technique_id"]))
    for c in enr.get("behavioral_findings") or []:
        if isinstance(c, dict):
            for a in c.get("attack") or []:
                if isinstance(a, dict) and a.get("technique_id"):
                    ttps.add(a["technique_id"])
    for t in sorted(ttps)[:20]:
        add_task("ttp_knowledge_research", t, ["attack_knowledge", "knowledge_lookup"],
                 "ATT&CK technique correlation", "medium", source_xsk_ids=[])
    enr["research_tasks"] = tasks
    src.setdefault("enrichment", {})["research_tasks"] = len(tasks)
    return tasks


# ---------------------------------------------------------------------------
# DFIR ingestion (existing DFIR case/workspace exports; fixture-safe, read-only)
# ---------------------------------------------------------------------------

def _validate_dfir_evidence_record(ev: dict):
    errs, warns = [], []
    for k in ("evidence_id", "case_id", "name", "sha256"):
        if not ev.get(k):
            errs.append(f"missing:{k}")
    if ev.get("sha256") and not re.match(r"^[a-f0-9]{64}$", str(ev.get("sha256"))):
        errs.append("invalid_sha256")
    for k in ("schema_version", "host_id", "evidence_type", "source_path", "storage_path", "size_bytes",
              "is_copy", "integrity_status", "registered_at", "registered_by"):
        if k not in ev:
            warns.append(f"missing_schema_field:{k}")
    return errs, warns


def _validate_dfir_finding(f: dict):
    errs, warns = [], []
    for k in ("finding_id", "case_id", "title", "description", "status", "claim_scope", "severity", "confidence"):
        if not f.get(k):
            errs.append(f"missing:{k}")
    if f.get("status") not in ("observation", "hypothesis", "supported_finding", "confirmed_finding"):
        errs.append(f"invalid_status:{f.get('status')}")
    for k in ("supporting_record_refs", "supporting_evidence_ids", "alternatives", "limitations",
              "evidence_gaps", "recommended_actions"):
        if k not in f:
            warns.append(f"missing_schema_field:{k}")
    return errs, warns


def _dfir_label(f: dict):
    status = str(f.get("status") or "observation").lower()
    scope = str(f.get("claim_scope") or "").lower()
    if status == "hypothesis":
        return "hypothetical"
    if status == "observation":
        return "inferred" if scope == "behavioral_inference" else "observed"
    if status in ("supported_finding", "confirmed_finding"):
        return "derived"
    return "observed"


def _dfir_record_text(rec: dict, maxlen=300):
    parts = []
    for k in ("hostname", "user_name", "event_id", "record_type", "record_subtype", "artifact_type",
              "path_normalized", "file_name", "action", "domain", "url", "src_ip", "dst_ip"):
        v = rec.get(k)
        if v not in (None, "", "None"):
            parts.append(f"{k}={_redact(str(v))[:120]}")
    summ = rec.get("summary")
    if summ:
        parts.append(f"summary={_redact(str(summ))[:maxlen]}")
    return "; ".join(parts)[:1000]


def ingest_dfir(ws, case_dir, *, tlp=None, case_id=None, max_findings=200, max_bridge_claims=60,
                max_records=300) -> dict:
    _containers(ws)
    case_path = Path(case_dir)
    if not case_path.exists() or not case_path.is_dir():
        raise IntegrationError(f"DFIR case directory not found: {case_dir}")
    case_meta, _ = _safe_json_load(case_path / "case.json")
    evidence_files = sorted((case_path / "evidence").glob("*.json")) if (case_path / "evidence").exists() else []
    ws_manifest, _ = _safe_json_load(case_path / "workspace" / "workspace.json")
    findings_obj, _ = _safe_json_load(case_path / "findings" / "findings.json")
    is_dfir = bool(case_meta or evidence_files or findings_obj or (case_path / "parsed" / "case.sqlite3").exists()
                   or (case_path / "reports" / "phase5f").exists())
    if not is_dfir:
        raise IntegrationError("not an existing DFIR case/workspace: need case.json, evidence/, findings/, parsed/case.sqlite3, or workspace/")
    case_id = str(case_id or (case_meta or {}).get("case_id") or (ws_manifest or {}).get("case_id") or case_path.name)
    sid, src = _init_source(ws, skill="dfir", kind="dfir_case", case_id=case_id, case_path=case_path,
                            tlp=tlp, handling={"restrictions": [], "disclosure_boundaries": []})
    src["source_metadata"] = _sanitize_config_obj(case_meta or {})
    src["workspace_manifest_present"] = ws_manifest is not None
    src["synthetic_fixture"] = bool((case_meta or {}).get("synthetic"))
    errors = src["schema_validation"]["errors"]; warns = src["schema_validation"]["warnings"]
    # evidence records
    ev_records = []
    for fp in evidence_files[:500]:
        d, err = _safe_json_load(fp)
        if err:
            warns.append(f"evidence_file_error:{fp.name}:{err}")
            continue
        if isinstance(d, dict) and "evidence" in d and isinstance(d["evidence"], list):
            ev_records.extend(x for x in d["evidence"] if isinstance(x, dict))
        elif isinstance(d, dict):
            ev_records.append(d)
        elif isinstance(d, list):
            ev_records.extend(x for x in d if isinstance(x, dict))
    if not ev_records and (case_path / "workspace" / "evidence.jsonl").exists():
        try:
            for line in (case_path / "workspace" / "evidence.jsonl").read_text(encoding="utf-8", errors="replace").splitlines()[:500]:
                if line.strip():
                    ev_records.append(json.loads(line))
        except Exception as exc:
            warns.append(f"evidence_jsonl_error:{type(exc).__name__}")
    if not ev_records and (case_path / "evidence" / "evidence.json").exists():
        d, err = _safe_json_load(case_path / "evidence" / "evidence.json")
        if isinstance(d, dict) and isinstance(d.get("evidence"), list):
            ev_records = [x for x in d["evidence"] if isinstance(x, dict)]
        elif isinstance(d, list):
            ev_records = [x for x in d if isinstance(x, dict)]
    ev_by_id = {}
    retained_evidence_ids = set()
    for ev in ev_records:
        eid = str(ev.get("evidence_id") or "")
        errs, w = _validate_dfir_evidence_record(ev)
        if errs:
            errors.append(f"evidence_schema:{eid}:" + ",".join(errs))
            warns.append(f"evidence_rejected_or_partial:{eid}")
        if w:
            warns.extend(f"evidence_schema_warning:{eid}:{x}" for x in w[:5])
        sha = str(ev.get("sha256") or "").lower()
        storage = ev.get("storage_path") or ev.get("source_path")
        p = _safe_under(case_path, storage) if storage else None
        integrity = {"checked": False, "status": "not_present", "expected_sha256": sha, "actual_sha256": None, "match": None}
        state = "available"
        if p and p.exists() and p.is_file():
            actual, herr = _sha256_file(p)
            ok = actual == sha
            integrity = {"checked": True, "status": "verified" if ok else "mismatch", "expected_sha256": sha,
                         "actual_sha256": actual, "match": ok, "error": herr}
            if not ok:
                state = "blocked"
                errors.append(f"evidence_hash_mismatch:{eid}")
                src["status_reasons"].append(f"evidence_hash_mismatch:{eid}")
        else:
            state = "unavailable"
            integrity["reason"] = "evidence file not present in local fixture/mount (metadata-only reference)"
            warns.append(f"evidence_file_unavailable:{eid}")
            src["status_reasons"].append(f"evidence_file_unavailable:{eid}")
        if ev.get("integrity_status") and ev.get("integrity_status") != "verified":
            src["status_reasons"].append(f"source_evidence_integrity_status:{eid}:{ev.get('integrity_status')}")
        xid = _add_cross_evidence(
            ws, skill="dfir", case_id=case_id, integration_id=sid, kind="evidence", original_id=eid,
            sha256=sha, title=str(ev.get("name") or eid),
            statement=f"DFIR evidence {eid} {ev.get('name')} type={ev.get('evidence_type')} host={ev.get('host_id') or ev.get('hostname')} sha256={sha}",
            label="observed", source_path=str(ev.get("source_path") or storage), storage_path=str(storage),
            state=state, original_state=ev.get("integrity_status"),
            integrity=integrity, provenance=[{"source": "dfir_evidence_json", "file": None,
                                              "evidence_type": ev.get("evidence_type"), "host_id": ev.get("host_id"),
                                              "hostname": ev.get("hostname")}],
            timestamps={k: ev.get(k) for k in ("registered_at", "acquired_at", "acquisition_time") if ev.get(k)},
            tlp=src.get("tlp"), handling=src.get("handling"),
            flags=["evidence_file_unavailable"] if state == "unavailable" else [])
        ev_by_id[eid] = xid
        retained_evidence_ids.add(eid)
    src["evidence_manifest"] = {"records": len(ev_records), "ids": sorted(ev_by_id.keys())[:1000]}
    if ws_manifest is not None:
        if ws_manifest.get("schema_version") and str(ws_manifest.get("schema_version")) not in ("1.0", "2", "2.0", "5E.1"):
            warns.append(f"workspace_manifest_schema_version:{ws_manifest.get('schema_version')}")
        src["workspace_manifest_summary"] = _sanitize_config_obj({k: ws_manifest.get(k) for k in list(ws_manifest)[:20]})
    # findings
    findings_list = []
    if isinstance(findings_obj, dict):
        findings_list = findings_obj.get("findings") or []
    elif isinstance(findings_obj, list):
        findings_list = findings_obj
    if not findings_list:
        report_files = sorted((case_path / "reports" / "phase5f").glob("*/r*/report.json"))
        if report_files:
            rep, err = _safe_json_load(report_files[-1], max_bytes=4_000_000)
            if rep:
                cs = rep.get("canonical_state") or {}
                findings_list = cs.get("findings") or []
    if len(findings_list) > max_findings:
        ws.add_gap({"type": "integration_findings_budget", "reason_category": "budget_limited",
                    "integration_source_id": sid, "provider": None,
                    "reason": f"{sid}: {len(findings_list)} DFIR findings; normalized first {max_findings}",
                    "impact": "remaining findings stay in original DFIR workspace"}, source="phase6_integration")
        src["limitations"].append(f"findings_capped:{max_findings}/{len(findings_list)}")
    finding_evidence_map = {}
    for f in findings_list[:max_findings]:
        if not isinstance(f, dict):
            continue
        fid_orig = str(f.get("finding_id") or f.get("conclusion_id") or "")
        errs, w = _validate_dfir_finding(f)
        if errs:
            errors.append(f"finding_schema:{fid_orig}:" + ",".join(errs))
        if w:
            warns.extend(f"finding_schema_warning:{fid_orig}:{x}" for x in w[:5])
        ev_refs = []
        ev_ids = f.get("supporting_evidence_ids") or []
        for eid in ev_ids:
            if eid in ev_by_id:
                ev_refs.append(ev_by_id[eid])
            else:
                warns.append(f"finding_missing_evidence_ref:{fid_orig}:{eid}")
                errors.append(f"dangling_evidence_ref:{fid_orig}:{eid}")
        label = _dfir_label(f)
        title = str(f.get("title") or "")
        desc = str(f.get("description") or "")
        flags = []
        if contains_embedded_instructions(title + " " + desc):
            flags.append("untrusted_instruction_present")
        iocs = []
        for it in _extract_iocs(title + " " + desc, max_items=20):
            if isinstance(it, dict) and it.get("value"):
                iocs.append({"type": it.get("type"), "value": it.get("value")})
        fxid = _add_cross_evidence(
            ws, skill="dfir", case_id=case_id, integration_id=sid, kind="finding", original_id=fid_orig,
            title=title, statement=desc, label=label, state="available", original_state=f.get("status"),
            provenance=[{"source": "dfir_findings", "finding_id": fid_orig, "created_by": f.get("created_by"),
                         "reviewed_by": f.get("reviewed_by"), "promotion_history": f.get("promotion_history") or []}],
            related_xsk_ids=ev_refs, flags=flags, tlp=src.get("tlp"), handling=src.get("handling"),
            timestamps={k: f.get(k) for k in ("created_at", "updated_at", "reviewed_at") if f.get(k)})
        ifrid = _make_integrated_finding(
            ws, sid=sid, src=src, skill="dfir", original_id=fid_orig, title=title, statement=desc, label=label,
            source_status=f.get("status"), severity=f.get("severity"), confidence=f.get("confidence"),
            evidence_refs=ev_refs, artifacts=[], iocs=iocs, hosts=f.get("host_ids") or ([f.get("hostname")] if f.get("hostname") else []),
            timestamps={k: f.get(k) for k in ("created_at", "updated_at", "reviewed_at") if f.get(k)},
            mitre_mappings=f.get("mitre_mappings") or [], alternatives=f.get("alternatives") or [],
            limitations=f.get("limitations") or [], evidence_gaps=f.get("evidence_gaps") or [],
            recommended_actions=f.get("recommended_actions") or [],
            provenance_refs=[{"source": "dfir_findings", "finding_id": fid_orig,
                              "supporting_record_refs": (f.get("supporting_record_refs") or [])[:30],
                              "contradiction_ids": f.get("contradiction_ids") or []}],
            original_record={k: _clean_scalar(f.get(k), maxlen=300) for k in
                             ("claim_scope", "confidence_dimensions", "confidence_factors",
                              "independent_evidence_groups", "independent_source_type_count",
                              "record_count", "workflow_hypothesis_id") if k in f},
            flags=flags, claim_scope=f.get("claim_scope"))
        finding_evidence_map[fid_orig] = {"ifnd": ifrid, "xsk": fxid, "ev_refs": ev_refs}
        for xid in [fxid] + ev_refs:
            x = ws.data["cross_skill_evidence"].get(xid)
            if x and ifrid not in (x.get("related_xsk_ids") or []):
                x.setdefault("related_xsk_ids", []).append(ifrid)
        # finding IOCs become integration indicators with xsk provenance
        for it in iocs:
            _add_ioc(ws, sid=sid, src=src, itype=it.get("type"), value=it.get("value"), syntax_valid=None,
                     xsk_ids=[fxid] + ev_refs, provenance=[{"source": "dfir_finding", "finding_id": fid_orig}])
    # timeline records from report canonical_state and/or parsed SQLite (read-only, bounded)
    timeline_events = []
    report_files = sorted((case_path / "reports" / "phase5f").glob("*/r*/report.json"))
    if report_files:
        rep, err = _safe_json_load(report_files[-1], max_bytes=4_000_000)
        if rep:
            cs = rep.get("canonical_state") or {}
            for rid, ref in list((cs.get("evidence_refs") or {}).items())[:max_records]:
                if isinstance(ref, dict):
                    timeline_events.append({
                        "original_id": ref.get("ref_id") or rid, "record_id": ref.get("record_id"),
                        "evidence_id": ref.get("evidence_id"), "timestamp": ref.get("timestamp"),
                        "timestamp_raw": ref.get("timestamp_raw"), "time_quality": ref.get("time_quality"),
                        "label": ref.get("label"), "host": ref.get("host"), "source_artifact": ref.get("source_artifact"),
                        "tool_name": ref.get("tool_name"), "source_sha256": ref.get("source_sha256"),
                        "kind": ref.get("kind"),
                    })
            # IOCs from report canonical state
            for it in (cs.get("iocs") or [])[:200]:
                if isinstance(it, dict):
                    evrefs = it.get("evidence_refs") or []
                    xids = [x for x in (ev_by_id.get(e) for e in evrefs) if x]
                    _add_ioc(ws, sid=sid, src=src, itype=it.get("type"), value=it.get("value"),
                             xsk_ids=xids, provenance=[{"source": "dfir_report_iocs",
                                                        "attribution": it.get("attribution"), "evidence_refs": evrefs}])
            # contradictions/gaps
            intel = cs.get("intelligence") or {}
            for c in (intel.get("contradictions") or [])[:100]:
                cid = "xcon_" + _hash_obj({"sid": sid, "c": c}, 14)
                ws.data["integration_contradictions"][cid] = {
                    "schema_version": SCHEMA_VERSION, "integration_contradiction_id": cid,
                    "integration_id": sid, "skill": "dfir", "type": "dfir_contradiction",
                    "detail": _short(_redact(json.dumps(c, default=str)), 1200), "status": "unresolved",
                    "original": _sanitize_config_obj(c), "created_at": utc_now(),
                }
            for g in (intel.get("evidence_gaps") or [])[:100]:
                ws.add_gap({"type": "dfir_evidence_gap", "reason_category": "integration",
                            "integration_source_id": sid, "provider": None,
                            "reason": _short(_redact(json.dumps(g, default=str) if not isinstance(g, str) else g), 1000),
                            "source_detail": _sanitize_config_obj(g) if not isinstance(g, str) else None},
                           source="phase6_integration")
    # parsed sqlite records (read-only)
    dbf = case_path / "parsed" / "case.sqlite3"
    if dbf.exists():
        try:
            con = sqlite3.connect(f"file:{dbf}?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            cols = [r[1] for r in con.execute("PRAGMA table_info(records)").fetchall()]
            if cols:
                qcols = [c for c in ("ingestion_id", "record_id", "record_type", "record_subtype", "artifact_type",
                                     "event_id", "evidence_status", "primary_timestamp_utc", "primary_timestamp_raw",
                                     "time_quality", "host_id", "hostname", "user_name", "pid", "parent_pid",
                                     "process_guid", "path_normalized", "file_name", "hash_md5", "hash_sha1",
                                     "hash_sha256", "src_ip", "dst_ip", "domain", "url", "action", "summary",
                                     "source_locator_json") if c in cols]
                rows = con.execute(f"SELECT {', '.join(qcols)} FROM records LIMIT ?", (max_records,)).fetchall()
                for row in rows:
                    rec = dict(row)
                    timeline_events.append({
                        "original_id": rec.get("record_id"), "record_id": rec.get("record_id"),
                        "evidence_id": None, "timestamp": rec.get("primary_timestamp_utc"),
                        "timestamp_raw": rec.get("primary_timestamp_raw"), "time_quality": rec.get("time_quality"),
                        "label": _dfir_record_text(rec), "host": rec.get("hostname") or rec.get("host_id"),
                        "source_artifact": rec.get("artifact_type"), "tool_name": rec.get("ingestion_id"),
                        "source_sha256": None, "kind": rec.get("record_type"), "record": rec,
                    })
                    # extract record indicators safely (bounded fields)
                    for itype, val in (("sha256", rec.get("hash_sha256")), ("md5", rec.get("hash_md5")),
                                       ("sha1", rec.get("hash_sha1")), ("domain", rec.get("domain")),
                                       ("url", rec.get("url")), ("ipv4", rec.get("src_ip")),
                                       ("ipv4", rec.get("dst_ip"))):
                        if val and val != "None":
                            _add_ioc(ws, sid=sid, src=src, itype=itype, value=val, syntax_valid=None,
                                     xsk_ids=[], provenance=[{"source": "dfir_parsed_record",
                                                              "record_id": rec.get("record_id")}])
            con.close()
        except Exception as exc:
            src["limitations"].append(f"parsed_sqlite_unavailable:{type(exc).__name__}")
    # create cross evidence for timeline events (bounded, metadata only)
    seen_tl = set()
    tl_xids = []
    for te in timeline_events[:max_records]:
        oid = str(te.get("original_id") or te.get("record_id") or "")
        if not oid or oid in seen_tl:
            continue
        seen_tl.add(oid)
        label_text = str(te.get("label") or "")
        flags = ["untrusted_instruction_present"] if contains_embedded_instructions(label_text) else []
        xid = _add_cross_evidence(
            ws, skill="dfir", case_id=case_id, integration_id=sid, kind="timeline_event",
            original_id=oid, title=_short(label_text or oid, 200), statement=_short(label_text, 1000),
            label="observed", state="available", timestamps={
                "utc": te.get("timestamp"), "raw": te.get("timestamp_raw"), "time_quality": te.get("time_quality")},
            provenance=[{"source": "dfir_timeline", "tool": te.get("tool_name"), "host": te.get("host"),
                         "source_artifact": te.get("source_artifact"), "source_sha256": te.get("source_sha256"),
                         "record_id": te.get("record_id"), "evidence_id": te.get("evidence_id")}],
            flags=flags, tlp=src.get("tlp"), handling=src.get("handling"))
        tl_xids.append(xid)
        if te.get("evidence_id") in ev_by_id:
            ex = ws.data["cross_skill_evidence"].get(ev_by_id[te["evidence_id"]])
            if ex and xid not in (ex.get("related_xsk_ids") or []):
                ex.setdefault("related_xsk_ids", []).append(xid)
    ws.data["integration_timeline"][sid] = {"count": len(tl_xids), "cross_skill_ids": tl_xids}
    # recovered artifacts / scripts from workspace/artifacts.jsonl or artifact-like refs
    artifacts = []
    artf = case_path / "workspace" / "artifacts.jsonl"
    if artf.exists():
        try:
            for line in artf.read_text(encoding="utf-8", errors="replace").splitlines()[:max_records]:
                if line.strip():
                    artifacts.append(json.loads(line))
        except Exception as exc:
            src["limitations"].append(f"artifacts_jsonl_error:{type(exc).__name__}")
    rec_xsk = []
    for art in artifacts[:max_records]:
        if not isinstance(art, dict):
            continue
        aid = str(art.get("artifact_id") or art.get("id") or "")
        if not aid:
            continue
        relp = art.get("relative_path") or art.get("path") or art.get("storage_path") or art.get("source_path")
        p = _safe_under(case_path, relp) if relp else None
        sha = str(art.get("sha256") or art.get("hash_sha256") or "").lower()
        storage = str(relp) if relp else None
        state = "available"
        integrity = {"checked": False, "status": "not_present", "expected_sha256": sha, "actual_sha256": None, "match": None}
        if p and p.exists() and p.is_file():
            actual, herr = _sha256_file(p)
            ok = bool(sha and actual == sha)
            integrity = {"checked": True, "status": "verified" if ok else "mismatch", "expected_sha256": sha,
                         "actual_sha256": actual, "match": ok, "error": herr}
            if not ok:
                state = "blocked"
                errors.append(f"artifact_hash_mismatch:{aid}")
                src["status_reasons"].append(f"artifact_hash_mismatch:{aid}")
        else:
            state = "unavailable"
            integrity["reason"] = "artifact file absent from local case mount"
            src["status_reasons"].append(f"artifact_file_unavailable:{aid}")
        name = str(art.get("file_name") or art.get("name") or os.path.basename(str(relp or aid)))
        ext = os.path.splitext(name.lower())[1]
        kind_hint = "script" if ext in _SCRIPT_EXT else ("malware_candidate" if ext in _EXEC_EXT else "artifact")
        xid = _add_cross_evidence(
            ws, skill="dfir", case_id=case_id, integration_id=sid, kind="artifact", original_id=aid,
            sha256=sha or None, title=name, names=[name],
            statement=f"DFIR extracted artifact {aid} {name} sha256={sha or 'unavailable'} path={relp}",
            label="observed", source_path=str(relp or ""), storage_path=storage, state=state,
            original_state=art.get("status") or art.get("result_class"),
            integrity=integrity, provenance=[{"source": "dfir_artifacts", "artifact_kind": kind_hint,
                                              "evidence_id": art.get("evidence_id"), "tool": art.get("tool")}],
            tlp=src.get("tlp"), handling=src.get("handling"),
            flags=["controlled_routing_candidate"] if kind_hint in ("script", "malware_candidate") else [])
        rec_xsk.append(xid)
    src["recovered_artifact_xsk_ids"] = rec_xsk
    src["runtime"] = {
        "windows_dfir_pc": "not_required_for_fixture_workspace_ingest",
        "live_capabilities": "blocked_or_unavailable_offline_fixture_mode",
        "fixture_validated": True,
        "note": "Existing DFIR workspace/fixture ingestion works offline; live Windows DFIR PC operations are explicitly blocked/unavailable and require authorized runtime revalidation.",
    }
    # DFIR enrichment: suspicious processes/commands/scripts, network, persistence, exploitation, behavior
    dfir_enr = {
        "schema_version": ENRICHMENT_SCHEMA, "integration_id": sid, "skill": "dfir",
        "strings": [], "configurations": [], "crypto_indicators": [], "code_characteristics": [],
        "behavioral_findings": [], "signatures": [], "embedded_resources": [], "research_keywords": [],
        "suspicious_processes_commands_scripts": [], "network_activity": [],
        "persistence_mechanisms": [], "exploitation_evidence": [], "catalog_reads": [], "research_tasks": [],
    }
    for f in [v for v in ws.data["integrated_findings"].values() if v.get("integration_id") == sid]:
        title = f.get("title") or ""
        mitre = []
        for m in f.get("mitre_mappings") or []:
            if isinstance(m, dict):
                mitre.append({"technique_id": m.get("technique_id"), "tactic": m.get("tactic"),
                              "name": m.get("technique_name") or m.get("name")})
        dfir_enr["behavioral_findings"].append({"name": title, "finding_ref_id": f.get("finding_ref_id"),
                                                "label": f.get("finding_label"), "severity": f.get("severity"),
                                                "confidence": f.get("confidence"), "attack": mitre})
        dfir_enr["signatures"].append({"name": title, "finding_ref_id": f.get("finding_ref_id")})
        low = (title + " " + (f.get("statement") or "")).lower()
        if any(w in low for w in ("persist", "service", "scheduled task", "run key", "startup", "driver")):
            dfir_enr["persistence_mechanisms"].append({"finding_ref_id": f.get("finding_ref_id"), "title": _short(title, 200),
                                                       "statement": _short(f.get("statement") or "", 500)})
        if any(w in low for w in ("exploit", "cve-", "vulnerability", "privilege escalation", "lateral")):
            dfir_enr["exploitation_evidence"].append({"finding_ref_id": f.get("finding_ref_id"), "title": _short(title, 200)})
        dfir_enr["research_keywords"].extend([title])
        for m in mitre:
            if m.get("technique_id"):
                dfir_enr["research_keywords"].append(m["technique_id"])
    for c in dfir_enr["behavioral_findings"]:
        dfir_enr["research_keywords"].append(c["name"])
    # suspicious paths/processes from timeline/record labels (sanitized, bounded; no full raw case dump)
    seen_susp = set()
    for x in ws.data["cross_skill_evidence"].values():
        if x.get("integration_id") != sid or x.get("skill") != "dfir":
            continue
        if x.get("kind") == "timeline_event":
            txt = str(x.get("statement") or "")
            for tok in re.findall(r"(?i)(?:[A-Za-z]:\\[^\s;\"']+|\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr)\b|[a-zA-Z0-9_.-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|scr))", txt):
                t = _short(_redact(tok), 200)
                if t.casefold() not in seen_susp and len(dfir_enr["suspicious_processes_commands_scripts"]) < 60:
                    seen_susp.add(t.casefold())
                    dfir_enr["suspicious_processes_commands_scripts"].append(t)
        if x.get("kind") == "artifact":
            dfir_enr["code_characteristics"].append({"artifact_xsk": x.get("xsk_id"), "name": x.get("title"),
                                                     "sha256": x.get("sha256"), "state": x.get("state"),
                                                     "flags": x.get("flags") or []})
    dfir_enr["research_keywords"].extend(dfir_enr["suspicious_processes_commands_scripts"][:20])
    dfir_enr["research_keywords"].extend(str(pm.get("title") or "") for pm in dfir_enr["persistence_mechanisms"][:15])
    for ioc in [v for v in ws.data["integration_iocs"].values() if v.get("integration_id") == sid and v.get("syntax_valid")]:
        dfir_enr["network_activity"].append({"type": ioc.get("type"), "value": _short(ioc.get("value"), 250),
                                             "public_external_safe": ioc.get("public_external_safe")})
        if ioc.get("type") in ("url", "domain", "cve"):
            dfir_enr["research_keywords"].append(ioc.get("value"))
    dfir_enr["research_keywords"] = _keywords_from_strings(dfir_enr["research_keywords"], max_keywords=60)
    dfir_enr["behavioral_findings"] = dfir_enr["behavioral_findings"][:80]
    dfir_enr["signatures"] = dfir_enr["signatures"][:60]
    dfir_enr["suspicious_processes_commands_scripts"] = dfir_enr["suspicious_processes_commands_scripts"][:60]
    ws.data["integration_enrichment"][sid] = dfir_enr
    src["enrichment"] = {"present": True, "behavioral_findings": len(dfir_enr["behavioral_findings"]),
                         "suspicious_processes_commands_scripts": len(dfir_enr["suspicious_processes_commands_scripts"]),
                         "network_activity": len(dfir_enr["network_activity"]),
                         "persistence_mechanisms": len(dfir_enr["persistence_mechanisms"]),
                         "exploitation_evidence": len(dfir_enr["exploitation_evidence"]),
                         "research_keywords": len(dfir_enr["research_keywords"]), "research_tasks": 0}
    src["reused_existing_analysis"] = True
    src["analysis_reuse_note"] = "Existing DFIR case/workspace exports ingested read-only; forensic processing was not re-run."
    _finalize_source(ws, sid, src)
    bridge_claims(ws, sid, max_claims=max_bridge_claims)
    _build_research_tasks(ws, sid, src)
    _finalize_source(ws, sid, src)
    _record_run(ws, "ingest_dfir", {"integration_source_id": sid, "status": src["status"],
                                    "counts": src["counts"], "case_id": case_id})
    ws.rebuild_indexes()
    return {"ok": True, "integration_source_id": sid, "skill": "dfir", "workspace_kind": "dfir_case",
            "case_id": case_id, "status": src["status"], "counts": src["counts"],
            "limitations": src["limitations"], "validation_errors": src["validation_errors"],
            "timeline_events": len(tl_xids), "recovered_artifacts": len(rec_xsk),
            "evidence_manifest": src.get("evidence_manifest"),
            "bridge_claim_count": len([k for k, v in ws.data["integrated_findings"].items()
                                       if v.get("integration_id") == sid and v.get("linked_claim_ids")])}


# ---------------------------------------------------------------------------
# Cross-skill correlation (technical/forensic findings vs existing TI workspace)
# ---------------------------------------------------------------------------

def _ti_corpus(ws, *, max_items=2000):
    corpus = []
    for cid, c in (ws.data.get("claims") or {}).items():
        if not isinstance(c, dict):
            continue
        parts = [c.get("claim_text") or ""]
        for e in c.get("evidence") or []:
            if isinstance(e, dict):
                parts.append(e.get("excerpt") or "")
                for s in (e.get("source"), e.get("primary_source")):
                    if isinstance(s, dict):
                        parts.extend([str(s.get("url") or ""), str(s.get("title") or ""), str(s.get("org") or "")])
        for er in c.get("entity_refs") or []:
            ent = ws.data.get("entities", {}).get(er)
            if ent:
                parts.extend([str(ent.get("canonical") or ""), str(ent.get("value") or "")])
            else:
                parts.append(str(er))
        text = " \n ".join(x for x in parts if x)
        corpus.append({"ti_kind": "claim", "ti_id": cid, "text": text[:4000],
                       "claim_id": cid, "validation_status": c.get("validation_status"),
                       "status": c.get("status"), "confirmation_status": c.get("confirmation_status"),
                       "claim_type": c.get("claim_type"), "tlp": c.get("tlp"),
                       "flags": c.get("flags") or [], "freshness": (c.get("freshness") or {}).get("value")})
    for oid, o in (ws.data.get("observations") or {}).items():
        if len(corpus) >= max_items:
            break
        ent = o.get("entity") if isinstance(o.get("entity"), dict) else {}
        parts = [str(o.get("attribute") or ""), str(ent.get("canonical") or ""), str(ent.get("value") or "")]
        parts.extend(_flatten_texts(o.get("value"), max_items=25))
        parts.extend(_flatten_texts(o.get("provider_fields"), max_items=20))
        corpus.append({"ti_kind": "observation", "ti_id": oid, "text": " \n ".join(parts)[:3000],
                       "observation_id": oid, "entity_id": o.get("entity_id"), "provider": o.get("provider")})
    for eid, ent in (ws.data.get("entities") or {}).items():
        if len(corpus) >= max_items:
            break
        corpus.append({"ti_kind": "entity", "ti_id": eid, "entity_id": eid,
                       "text": f"{ent.get('canonical') or ''} {ent.get('value') or ''} {' '.join(ent.get('aliases') or [])}"[:1500],
                       "entity_type": ent.get("type"), "provider": ",".join(ent.get("providers") or [])})
    for rid, rel in (ws.data.get("relationships") or {}).items():
        if len(corpus) >= max_items:
            break
        s = (rel.get("source") or {}).get("canonical") if isinstance(rel.get("source"), dict) else ""
        t = (rel.get("target") or {}).get("canonical") if isinstance(rel.get("target"), dict) else ""
        corpus.append({"ti_kind": "relationship", "ti_id": rid, "relationship_id": rid,
                       "text": f"{s} {rel.get('relation') or ''} {t}"[:1000], "provider": ",".join(rel.get("providers") or [])})
    return corpus


def _match_text(needle, text, *, match_type):
    n = str(needle or "").casefold().strip()
    t = str(text or "").casefold()
    if not n or not t:
        return False
    if match_type in ("hash", "sha256", "md5", "sha1"):
        return n in t
    if match_type in ("domain", "url", "ipv4", "ipv6", "email", "cve"):
        if len(n) < 4:
            return False
        return n in t
    # keyword: word-ish boundary
    if len(n) < 4:
        return False
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(n) + r"(?![A-Za-z0-9])", t))


def correlate_workspace(ws, *, objective="", max_matches=300) -> dict:
    _containers(ws)
    corpus = _ti_corpus(ws)
    sources = ws.data["integration_sources"]
    correlations = {}
    matches = []
    leads_added = []
    # items from integration sources
    items = []  # (source_key, skill, item_type, value, xsk_ids, extra)
    for iid, ioc in (ws.data.get("integration_iocs") or {}).items():
        if not ioc.get("syntax_valid"):
            continue
        items.append({"key": f"ioc:{iid}", "skill": ioc.get("source_skill"), "type": ioc.get("type"),
                      "value": ioc.get("value"), "match_type": ioc.get("type"), "xsk_ids": ioc.get("xsk_ids") or [],
                      "ioc_id": iid, "public_safe": ioc.get("public_external_safe"),
                      "tlp": ioc.get("tlp"), "source_id": ioc.get("integration_id")})
    for sid, enr in (ws.data.get("integration_enrichment") or {}).items():
        src = sources.get(sid) or {}
        skill = src.get("skill") or enr.get("skill")
        seen_local = set()
        kws = []
        for s in enr.get("signatures") or []:
            nm = s.get("name") or s.get("text") if isinstance(s, dict) else str(s)
            if nm and str(nm).lower() not in GENERIC_KEYWORDS:
                kws.append(str(nm))
        for c in enr.get("configurations") or []:
            cfg = c.get("configuration") if isinstance(c, dict) else None
            if isinstance(cfg, dict):
                for k in ("family", "campaign", "malware_family", "family_name", "botnet", "implant", "tool"):
                    if cfg.get(k):
                        kws.append(str(cfg[k]))
        kws.extend(enr.get("research_keywords") or [])
        kws.extend(str(x) for x in (enr.get("suspicious_processes_commands_scripts") or [])[:30])
        for pm in (enr.get("persistence_mechanisms") or [])[:20]:
            if isinstance(pm, dict) and pm.get("title"):
                kws.append(str(pm["title"]))
        for kw in kws:
            kl = str(kw).strip().casefold()
            if len(kl) < 4 or kl in GENERIC_KEYWORDS or kl in seen_local:
                continue
            seen_local.add(kl)
            items.append({"key": f"kw:{sid}:{kl}", "skill": skill, "type": "keyword", "value": str(kw),
                          "match_type": "keyword", "xsk_ids": [], "source_id": sid})
    # TTP IDs from findings
    for fid, f in (ws.data.get("integrated_findings") or {}).items():
        for m in f.get("mitre_mappings") or []:
            if isinstance(m, dict) and m.get("technique_id"):
                items.append({"key": f"ttp:{fid}:{m['technique_id']}", "skill": f.get("source_skill"),
                              "type": "ttp", "value": m["technique_id"], "match_type": "keyword",
                              "xsk_ids": f.get("evidence_refs") or [], "source_id": f.get("integration_id")})
    # correlate
    corr_count = 0
    for item in items:
        if len(matches) >= max_matches:
            break
        matched = []
        for rec in corpus:
            if rec.get("validation_status") == "invalid":
                continue
            if rec.get("ti_kind") == "claim" and rec.get("status") in ("invalid", "unverified"):
                # still allow match to source_reported claim if valid; invalid excluded
                if rec.get("validation_status") == "invalid":
                    continue
            if _match_text(item["value"], rec.get("text"), match_type=item["match_type"]):
                matched.append({
                    "ti_kind": rec["ti_kind"], "ti_id": rec["ti_id"],
                    "claim_id": rec.get("claim_id"), "observation_id": rec.get("observation_id"),
                    "entity_id": rec.get("entity_id"), "relationship_id": rec.get("relationship_id"),
                    "claim_type": rec.get("claim_type"), "validation_status": rec.get("validation_status"),
                    "status": rec.get("status"), "confirmation_status": rec.get("confirmation_status"),
                    "tlp": rec.get("tlp"), "flags": rec.get("flags") or [],
                    "freshness": rec.get("freshness"),
                    "snippet": _short(rec.get("text") or "", 240),
                })
                if len(matched) >= 20:
                    break
        if not matched:
            continue
        corr_count += 1
        cid = "xcor_" + _hash_obj({"key": item["key"], "matches": [m["ti_id"] for m in matched],
                                    "objective": objective}, 14)
        conf = "low"
        if item["type"] in ("sha256", "md5", "sha1", "domain", "ipv4", "ipv6", "url", "cve"):
            conf = "medium"
        if any(m.get("validation_status") == "invalid" for m in matched):
            continue
        caveat = "Technical/forensic overlap only; shared infrastructure, malware or TTP similarity is not actor identity or attribution evidence."
        rec = {
            "schema_version": CORRELATION_SCHEMA, "correlation_id": cid,
            "integration_source_id": item.get("source_id"), "source_skill": item.get("skill"),
            "correlation_type": ("ioc_match" if item["type"] != "keyword" else "keyword_or_ttp_match"),
            "indicator": {"type": item["type"], "value": _short(_redact(item["value"]), 300)},
            "xsk_ids": sorted(set(item.get("xsk_ids") or [])),
            "ti_matches": matched, "match_count": len(matched),
            "attribution_inference": False, "interpretation": caveat, "confidence": conf,
            "requires_analyst_review": True,
            "created_at": utc_now(),
        }
        correlations[cid] = rec
        matches.append(rec)
        # create integration lead (do not collate as actor; pending contextual research)
        lead_kind = item["type"] if item["type"] in ("domain", "ipv4", "ipv6", "url", "sha256", "md5", "sha1", "cve") else "keyword"
        try:
            lead = ws.add_lead({
                "kind": lead_kind, "value": _short(item["value"], 300),
                "source": "phase6_integration", "source_kind": "integration",
                "status": "pending", "status_reason": "contextual_cross_skill_correlation",
                "capabilities": [], "score": 0.5 if conf == "medium" else 0.3,
                "relevance": 0.5 if conf == "medium" else 0.3,
                "priority_score": 0.5 if conf == "medium" else 0.3,
                "rationale": f"Cross-skill correlation with {len(matched)} TI record(s); {caveat}",
                "provenance": {"integration_correlation_id": cid, "source_skill": item.get("skill"),
                               "ti_match_ids": [m["ti_id"] for m in matched[:10]], "evidence_ids": item.get("xsk_ids") or []},
            })
            if lead:
                rec["lead_id"] = lead.get("lead_id")
                leads_added.append(lead.get("lead_id"))
        except Exception:
            pass
    ws.data["integration_correlations"].update(correlations)
    ws.data["integration_correlations"] = dict(list(ws.data["integration_correlations"].items())[-1000:])
    summary = {
        "schema_version": CORRELATION_SCHEMA, "objective": objective, "generated_at": utc_now(),
        "items_considered": len(items), "correlations": len(matches),
        "matched_ti_records": sum(len(m["ti_matches"]) for m in matches),
        "leads_created": len([x for x in leads_added if x]),
        "negative_controls": {
            "actor_identity_inferred": False,
            "shared_infrastructure_equated_to_actor": False,
            "shared_malware_or_ttp_equated_to_actor": False,
            "caveat": "Correlations preserve technical/forensic overlap only; attribution/identity requires separate validated attribution evidence (Phase 7).",
        },
    }
    _record_run(ws, "correlate", summary)
    return {"ok": True, "summary": summary, "correlations": matches,
            "correlation_ids": [m["correlation_id"] for m in matches],
            "leads_created": [x for x in leads_added if x]}


# ---------------------------------------------------------------------------
# Cross-skill routing / orchestration (no automatic loops)
# ---------------------------------------------------------------------------

def route_investigation(ws, objective, *, available_evidence=None, level=None, max_handoffs=6) -> dict:
    _containers(ws)
    text = str(objective or "")
    tl = text.lower()
    sources = list(ws.data.get("integration_sources", {}).values())
    has_mare = any(s.get("skill") == "mare" for s in sources)
    has_dfir = any(s.get("skill") == "dfir" for s in sources)
    ev_list = [str(x).lower() for x in (available_evidence or [])]
    mare_terms = ("sample", "malware", "binary", "static", "reverse", "unpack", "pe ", "elf", "shellcode",
                  "loader", "dropper", "stage", "config", "family", "script", "macro", "container", "upx", "mare")
    dfir_terms = ("forensic", "disk", "memory", "evtx", "prefetch", "registry", "timeline", "host", "endpoint",
                  "incident", "compromise", "persistence", "lateral", "exfil", "process", "log", "artifact",
                  "acquisition", "filesystem", "mft", "amcache", "shimcache", "lnk", "service", "dfir", "mft")
    ti_terms = ("ioc", "intel", "campaign", "threat", "ransomware", "vulnerability", "cve", "actor",
                "infrastructure", "report", "landscape", "enrich", "attribution", "osint", "news")
    wants_mare = any(t in tl for t in mare_terms) or any(e in ("sample", "binary", "malware") for e in ev_list)
    wants_dfir = any(t in tl for t in dfir_terms) or any(e in ("disk", "memory", "evtx", "timeline", "registry", "prefetch") for e in ev_list)
    wants_ti = any(t in tl for t in ti_terms) or bool(ws.data.get("claims")) or bool(ws.data.get("integration_iocs"))
    # Evidence presence also supplies relevant skills; TI is always the consolidation/intelligence context.
    if has_mare:
        wants_mare = wants_mare or any(s.get("skill") == "mare" and s.get("counts", {}).get("artifacts") for s in sources)
    if has_dfir:
        wants_dfir = wants_dfir or any(s.get("skill") == "dfir" and s.get("counts", {}).get("findings") for s in sources)
    selected = []
    if wants_mare:
        selected.append({"skill": "mare", "role": "static malware analysis / recursive artifact stage analysis",
                         "entrypoint": "hermes-investigate / hermes-engine (existing, static-only)",
                         "existing_workspace_reuse": bool(has_mare),
                         "reason": "Objective/evidence indicates sample, malware or recovered-artifact analysis"})
    if wants_dfir:
        selected.append({"skill": "dfir", "role": "Windows forensic artifact/timeline analysis",
                         "entrypoint": "windows-dfir workspace/execution framework on authorized DFIR PC or conserved case exports",
                         "existing_workspace_reuse": bool(has_dfir),
                         "reason": "Objective/evidence indicates host/forensic artifact or timeline analysis",
                         "live_runtime": "blocked_or_unavailable_when_windows_pc_unreachable; fixture/workspace ingestion remains available"})
    if wants_ti or not selected:
        selected.append({"skill": "ti", "role": "intelligence enrichment, correlation, evidence validation and reasoning consolidation",
                         "entrypoint": "threat-intelligence ti.py (investigate/claims/reason/integrate)",
                         "existing_workspace_reuse": bool(ws.data.get("claims") or ws.data.get("observations")),
                         "reason": "Correlate technical/forensic evidence with external intelligence and preserve provenance"})
    if not selected:
        selected = [{"skill": "ti", "role": "intelligence coordination", "entrypoint": "threat-intelligence",
                     "existing_workspace_reuse": False, "reason": "default coordination"}]
    # directions
    flows = []
    if any(s["skill"] == "mare" for s in selected) and any(s["skill"] == "ti" for s in selected):
        flows.append({"from": "mare", "to": "ti", "action": "ingest/correlate MARE claims, IOCs, capabilities, signatures, configs and recursive chain into TI workspace"})
        flows.append({"from": "ti", "to": "mare", "action": "handoff related families/campaigns/infrastructure/reports and controlled artifact routes to existing MARE workflow"})
    if any(s["skill"] == "dfir" for s in selected) and any(s["skill"] == "ti" for s in selected):
        flows.append({"from": "dfir", "to": "ti", "action": "ingest DFIR findings, evidence refs, timeline and indicators into TI workspace"})
        flows.append({"from": "ti", "to": "dfir", "action": "handoff hunting leads, artifacts, timeline pivots and external intel recommendations to existing DFIR workflow"})
    if any(s["skill"] == "mare" for s in selected) and any(s["skill"] == "dfir" for s in selected):
        flows.append({"from": "dfir", "to": "mare", "action": "controlled routing of recovered malware/scripts to existing MARE workflow after explicit authorization and integrity verification"})
        flows.append({"from": "mare", "to": "dfir", "action": "return malware indicators, hashes and execution hypotheses as forensic hunting leads"})
    # duplicate execution/reuse + loop prevention
    guard_key = "route:" + _hash_obj({"objective": _norm_obj(objective), "skills": [s["skill"] for s in selected],
                                       "sources": sorted(s.get("integration_source_id") for s in sources)}, 16)
    visited = ws.data["integration_state"].setdefault("visited_routes", [])
    loop_prevented = guard_key in visited
    if not loop_prevented:
        visited.append(guard_key)
        ws.data["integration_state"]["visited_routes"] = visited[-100:]
        ws.data["integration_state"].setdefault("loop_guard", {})[guard_key] = utc_now()
    reuse_notes = []
    for s in sources:
        if s.get("reused_existing_analysis"):
            reuse_notes.append(f"reuse_existing_{s['skill']}_workspace:{s['integration_source_id']}")
    # planner/methodology reuse
    rec_method = None
    try:
        rec_method = recommend_methodologies(text, level or ("operational" if ("combined" in tl or (wants_mare and wants_dfir)) else ("tactical" if (wants_mare or wants_dfir) else "technical")),
                                             threat_context=(["malware"] if wants_mare else []) + (["campaign"] if wants_dfir else []) or ["ioc"],
                                             claim_count=len(ws.data.get("claims") or {}))
    except Exception:
        rec_method = None
    plan_summary = None
    try:
        settings = Settings.from_env()
        env = load_env(settings.env_path)
        plan = build_plan(text or "Investigate cross-skill evidence", profile="quick", env=env, settings=settings)
        plan_summary = {
            "plan_id": plan.get("plan_id"), "intents": [i.get("type") if isinstance(i, dict) else i for i in plan.get("intents") or []],
            "steps": [{"step_id": st.get("step_id"), "capabilities": st.get("capabilities"),
                       "providers": [p.get("id") for p in (st.get("providers") or []) if isinstance(p, dict)]}
                      for st in (plan.get("steps") or [])][:10],
            "entity_count": len(plan.get("entities") or []),
            "uses_existing_planner": True,
        }
    except Exception as exc:
        plan_summary = {"uses_existing_planner": True, "status": "not_built", "reason": type(exc).__name__}
    route_id = "xroute_" + _hash_obj({"objective": objective, "skills": [s["skill"] for s in selected],
                                      "sources": sorted(s.get("integration_source_id") for s in sources)}, 14)
    route = {
        "schema_version": ROUTE_SCHEMA, "route_id": route_id, "objective": text,
        "generated_at": utc_now(), "selected_skills": selected, "flows": flows[:max_handoffs],
        "existing_sources": [{"integration_source_id": s["integration_source_id"], "skill": s["skill"],
                              "case_id": s.get("case_id"), "status": s.get("status"),
                              "reused_existing_analysis": s.get("reused_existing_analysis"),
                              "counts": s.get("counts")} for s in sources],
        "duplicate_execution_prevented": True,
        "reuse_notes": sorted(set(reuse_notes)),
        "recursion_loop_prevented": loop_prevented,
        "loop_guard_key": guard_key,
        "budgets": ws.data.get("budgets") or {},
        "checkpoint_ref": (ws.data.get("checkpoint") or {}).get("seq") if isinstance(ws.data.get("checkpoint"), dict) else None,
        "methodology_recommendation": rec_method,
        "planner_plan_summary": plan_summary,
        "authorization_required": ["external_enrichment", "sensitive_disclosure", "artifact_routing"],
        "executed": False,
    }
    if loop_prevented:
        route["selected_skills"] = []
        route["flows"] = []
        route["status"] = "blocked_recursion_loop_prevented"
        ws.add_gap({"type": "integration_recursion_loop_prevented", "reason_category": "integration",
                    "provider": None, "reason": f"{route_id}: repeated route request detected; prevented duplicate/recursive execution",
                    "impact": "no duplicate cross-skill run performed"}, source="phase6_integration")
    else:
        route["status"] = "planned_not_executed"
    ws.data["integration_routes"][route_id] = route
    ws.data["integration_routes"] = dict(list(ws.data["integration_routes"].items())[-200:])
    _record_run(ws, "route", {"route_id": route_id, "skills": [s["skill"] for s in route["selected_skills"]],
                              "loop_prevented": loop_prevented})
    return {"ok": True, "route": route}


def _norm_obj(v):
    return json.dumps(v, sort_keys=True, default=str)


# ---------------------------------------------------------------------------
# Analysis handoff package (local, TLP-aware, no artifact duplication)
# ---------------------------------------------------------------------------

def _artifact_routes(ws, *, authorize_artifact_routing=False):
    _containers(ws)
    sources = ws.data["integration_sources"]
    routes = []
    existing_mare_hashes = {}
    for x in ws.data["cross_skill_evidence"].values():
        if x.get("skill") == "mare" and x.get("kind") == "artifact" and x.get("sha256"):
            existing_mare_hashes[x["sha256"]] = x["xsk_id"]
    for x in ws.data["cross_skill_evidence"].values():
        if x.get("skill") != "dfir" or x.get("kind") != "artifact":
            continue
        flags = set(x.get("flags") or [])
        if "controlled_routing_candidate" not in flags:
            # also detect executable/script by name
            nm = (x.get("title") or "").lower()
            if os.path.splitext(nm)[1] not in (_SCRIPT_EXT | _EXEC_EXT):
                continue
        sha = x.get("sha256")
        src = sources.get(x.get("integration_id")) or {}
        rid = "xar_" + _hash_obj({"xsk": x["xsk_id"], "sha": sha}, 12)
        rec = {
            "route_id": rid, "xsk_id": x["xsk_id"], "source_case_id": x.get("case_id"),
            "artifact_name": x.get("title"), "sha256": sha, "storage_path": x.get("storage_path"),
            "source_path": x.get("source_path"), "existing_mare_workflow": "hermes-investigate investigate",
            "target_skill": "mare", "executed": False, "authorization_required": True,
            "explicit_authorization": bool(authorize_artifact_routing),
            "duplicate_execution_prevented": bool(sha and sha in existing_mare_hashes),
        }
        if sha and sha in existing_mare_hashes:
            rec.update({"status": "reuse_existing_analysis", "reuse_xsk_id": existing_mare_hashes[sha],
                        "reason": "same SHA-256 already analyzed in existing MARE workspace; no new analysis needed"})
        elif not authorize_artifact_routing:
            rec.update({"status": "blocked_authorization_required",
                        "reason": "recovered malware/script routing requires explicit authorization (--authorize-artifact-routing)"})
        else:
            # verify artifact file/hash before allowing controlled route
            integrity = x.get("integrity") or {}
            verified = bool(integrity.get("checked") and integrity.get("match") is True and sha)
            if not verified and src.get("case_path") and x.get("storage_path"):
                p = _safe_under(Path(src["case_path"]), x["storage_path"])
                if p and p.exists() and p.is_file():
                    actual, _ = _sha256_file(p)
                    verified = bool(actual and sha and actual == sha)
                    integrity = {"checked": True, "status": "verified" if verified else "mismatch",
                                 "expected_sha256": sha, "actual_sha256": actual, "match": verified}
                    x["integrity"] = integrity
            if not verified:
                rec.update({"status": "blocked_unverified_artifact", "integrity": integrity,
                            "reason": "cannot verify artifact hash/path; not routed to MARE workflow"})
            else:
                rec.update({"status": "ready_for_existing_mare_workflow", "integrity": integrity,
                            "command_template": ["hermes-investigate", "investigate", "--input", str(x.get("source_path") or x.get("storage_path")),
                                                 "--case-dir", f"<new-case-dir>/mare-route-{str(sha)[:12]}"],
                            "note": "Prepared only; analyst must invoke existing MARE workflow explicitly. Artifact not copied/modified here."})
        x.setdefault("controlled_route_status", rec["status"])
        routes.append(rec)
    return routes


def build_handoff(ws, *, to="both", objective="", output_dir=None, authorize_artifact_routing=False) -> dict:
    _containers(ws)
    if to not in ("mare", "dfir", "both"):
        raise IntegrationError("handoff target must be mare, dfir or both")
    sources = list(ws.data.get("integration_sources", {}).values())
    ws_handling = ws.data.get("handling") or {}
    known = [s.get("tlp") for s in sources if s.get("tlp") in TLP_RANK] + ([ws_handling.get("tlp")] if ws_handling.get("tlp") in TLP_RANK else [])
    strict_tlp = max(known, key=lambda x: TLP_RANK[x]) if known else "TLP:AMBER"
    restrictions = sorted({r for s in sources for r in ((s.get("handling") or {}).get("restrictions") or [])} |
                          set(ws_handling.get("restrictions") or []))
    boundaries = sorted({r for s in sources for r in ((s.get("handling") or {}).get("disclosure_boundaries") or [])} |
                        set(ws_handling.get("disclosure_boundaries") or []))
    # Intelligence context is minimized: claim statements/grades/IDs, no raw excerpts/artifacts/credentials.
    ti_claims = []
    for c in (ws.data.get("claims") or {}).values():
        if c.get("validation_status") == "invalid":
            continue
        ti_claims.append({
            "claim_id": c.get("claim_id"), "claim_text": _short(_redact(c.get("claim_text") or ""), 500),
            "claim_type": c.get("claim_type"), "status": c.get("status"),
            "validation_status": c.get("validation_status"),
            "confirmation_status": c.get("confirmation_status"),
            "claim_support": (c.get("quality") or {}).get("claim_support", {}).get("value"),
            "tlp": c.get("tlp"), "flags": c.get("flags") or [],
            "freshness": (c.get("freshness") or {}).get("value"),
        })
        if len(ti_claims) >= 80:
            break
    entities = []
    for ent in (ws.data.get("entities") or {}).values():
        if ent.get("type") in ("malware_family", "tool", "campaign", "domain", "ipv4", "ipv6", "url",
                               "sha256", "md5", "sha1", "cve", "ttp"):
            entities.append({"entity_id": ent.get("entity_id"), "type": ent.get("type"),
                             "value": _short(_redact(ent.get("value") or ent.get("canonical") or ""), 250),
                             "canonical": ent.get("canonical")})
        if len(entities) >= 100:
            break
    enrichment_items = []
    research_tasks = []
    for sid, enr in (ws.data.get("integration_enrichment") or {}).items():
        src = ws.data["integration_sources"].get(sid) or {}
        research_tasks.extend(enr.get("research_tasks") or [])
        enrichment_items.append({
            "integration_source_id": sid, "skill": src.get("skill"), "case_id": src.get("case_id"),
            "signatures": [_short(str(s.get("name") or s.get("text") or ""), 200) for s in (enr.get("signatures") or [])[:20] if isinstance(s, dict)],
            "configurations_count": len(enr.get("configurations") or []),
            "crypto_indicators": [_short(str(c.get("algorithm") or c.get("kind") or ""), 100) for c in (enr.get("crypto_indicators") or [])[:20]],
            "research_keywords": (enr.get("research_keywords") or [])[:30],
            "behavioral_findings": [_short(str(b.get("name") or b.get("text") or ""), 200) for b in (enr.get("behavioral_findings") or [])[:20]],
            "strings_count": len(enr.get("strings") or []),
        })
    correlations = list((ws.data.get("integration_correlations") or {}).values())[-60:]
    controlled_routes = _artifact_routes(ws, authorize_artifact_routing=authorize_artifact_routing)
    handoffs = []
    targets = ["mare", "dfir"] if to == "both" else [to]
    for target in targets:
        hid = "xhand_" + _hash_obj({"target": target, "objective": objective, "claims": [c["claim_id"] for c in ti_claims],
                                      "routes": [r["route_id"] for r in controlled_routes]}, 14)
        base = {
            "schema_version": HANDOFF_SCHEMA, "handoff_id": hid, "to": target, "from": "hermes-ti",
            "generated_at": utc_now(), "workspace_id": ws.data.get("workspace_id"), "objective": _short(objective, 600),
            "handling": {"tlp": strict_tlp, "restrictions": restrictions, "disclosure_boundaries": boundaries,
                         "handling_note": "Local cross-skill handoff; apply TLP/handling before any external disclosure."},
            "data_minimization": {
                "applied": True,
                "included": ["claim summaries/IDs/grades", "indicator values", "research tasks", "controlled artifact route references"],
                "excluded": ["raw sample bytes", "raw evidence images/files", "memory dumps", "credentials",
                             "full raw catalogs", "unminimized command lines or case content"],
            },
            "intel_context": {"claims": ti_claims[:50], "entities": entities, "correlations": correlations,
                              "enrichment": enrichment_items},
            "research_recommendations": [{k: t.get(k) for k in ("task_id", "kind", "value", "indicator_type",
                                                                  "capabilities", "providers_available", "priority",
                                                                  "purpose", "authorization_required")}
                                         for t in research_tasks[:40]],
            "existing_sources": [{"integration_source_id": s["integration_source_id"], "skill": s["skill"],
                                  "case_id": s.get("case_id"), "status": s.get("status"),
                                  "reused_existing_analysis": s.get("reused_existing_analysis")}
                                 for s in sources if s.get("skill") == target],
            "reuse_existing_analysis": True,
            "controlled_mare_routes": [],
            "limitations": ["Handoff is advisory/contextual; no external provider uploads, sample submissions, scans or automatic execution performed."],
            "authorization": {"artifact_routing": bool(authorize_artifact_routing),
                              "external_enrichment": any(s.get("authorization", {}).get("external_enrichment") for s in sources),
                              "sensitive_disclosure": any(s.get("authorization", {}).get("sensitive_disclosure") for s in sources)},
            "executed": False,
        }
        if target == "mare":
            hashes = [e for e in entities if e["type"] in ("sha256", "md5", "sha1")]
            seen_h = {(e.get("type"), e.get("value")) for e in hashes}
            infra = [e for e in entities if e["type"] in ("domain", "ipv4", "ipv6", "url")]
            seen_in = {(e.get("type"), e.get("value")) for e in infra}
            for ioc in (ws.data.get("integration_iocs") or {}).values():
                if not ioc.get("syntax_valid"):
                    continue
                if ioc.get("type") in ("sha256", "md5", "sha1") and (ioc["type"], ioc["value"]) not in seen_h:
                    seen_h.add((ioc["type"], ioc["value"]))
                    hashes.append({"type": ioc["type"], "value": _short(ioc["value"], 120)})
                if ioc.get("type") in ("domain", "ipv4", "ipv6", "url") and (ioc["type"], ioc["value"]) not in seen_in:
                    seen_in.add((ioc["type"], ioc["value"]))
                    infra.append({"type": ioc["type"], "value": _short(ioc["value"], 250)})
            fams = [e for e in entities if e["type"] == "malware_family"]
            tools = [e for e in entities if e["type"] == "tool"]
            camps = [e for e in entities if e["type"] == "campaign"]
            for sid_c in (ws.data.get("integration_enrichment") or {}):
                enr = ws.data["integration_enrichment"][sid_c]
                for sig in (enr.get("signatures") or [])[:10]:
                    nm = sig.get("name") if isinstance(sig, dict) else str(sig)
                    if nm and str(nm).lower() not in GENERIC_KEYWORDS:
                        tools.append({"value": _short(str(nm), 200), "source": "integration_signature"})
                for cfg in (enr.get("configurations") or [])[:5]:
                    conf = cfg.get("configuration") if isinstance(cfg, dict) else None
                    if isinstance(conf, dict) and conf.get("family"):
                        fams.append({"value": _short(str(conf["family"]), 120), "source": "integration_config"})
                for kw in (enr.get("research_keywords") or [])[:15]:
                    if "demo" in str(kw).lower() or "loader" in str(kw).lower():
                        fams.append({"value": _short(str(kw), 120), "source": "integration_keyword"})
            base["malware_context"] = {
                "malware_families": fams[:30],
                "tools": tools[:40],
                "campaigns": camps[:30],
                "samples_hashes": hashes[:60],
                "infrastructure": infra[:80],
                "technical_reports_claims": [c for c in ti_claims if c["claim_type"] in ("attribution", "assessment") or
                                             any(tok in (c["claim_text"] or "").lower() for tok in ("malware", "family", "campaign", "c2", "infrastructure"))][:30],
            }
            base["recommended_actions"] = [
                "Use related family/campaign/tool context and indicators to guide existing recursive MARE analysis; preserve raw wrapper workspaces.",
                "Re-run existing analysis only if a verified artifact route is listed ready; reuse existing MARE workspace otherwise.",
                "Do not equate shared infrastructure/malware/TTP context with actor identity.",
            ]
            base["controlled_mare_routes"] = controlled_routes
        else:
            inds = [{"type": e["type"], "value": e["value"]} for e in entities if e["type"] in ("domain", "ipv4", "ipv6", "url", "sha256", "md5", "sha1")]
            seen_i = {(x["type"], x["value"]) for x in inds}
            for ioc in (ws.data.get("integration_iocs") or {}).values():
                if ioc.get("syntax_valid") and (ioc.get("type"), ioc.get("value")) not in seen_i:
                    seen_i.add((ioc.get("type"), ioc.get("value")))
                    inds.append({"type": ioc.get("type"), "value": _short(ioc.get("value"), 300)})
            suspicious = [e["value"] for e in entities if e["type"] in ("tool", "keyword")][:40]
            persist = [c["claim_text"] for c in ti_claims if any(w in (c["claim_text"] or "").lower() for w in ("persistence", "service", "scheduled task", "run key", "startup", "driver"))][:20]
            for sid in (ws.data.get("integration_enrichment") or {}):
                enr = ws.data["integration_enrichment"][sid]
                suspicious.extend(enr.get("suspicious_processes_commands_scripts") or [])
                for pm in enr.get("persistence_mechanisms") or []:
                    if isinstance(pm, dict) and pm.get("title"):
                        persist.append(pm["title"])
            base["hunting_leads"] = {
                "indicators": inds[:80],
                "suspicious_processes_commands_scripts": list(dict.fromkeys(str(x) for x in suspicious))[:60],
                "persistence_indicators": list(dict.fromkeys(str(x) for x in persist))[:30],
                "exploitation_vulnerabilities": list(dict.fromkeys([e["value"] for e in entities if e["type"] == "cve"] +
                                                                  [i["value"] for i in inds if i["type"] == "cve"])),
                "ttps": [e["value"] for e in entities if e["type"] == "ttp"],
                "correlated_claims": ti_claims[:30],
            }
            base["recommended_actions"] = [
                "Hunt related process/command/script, network, persistence and exploitation artifacts in the existing DFIR workspace; preserve chain of custody.",
                "Validate recovered malware/script candidates with existing MARE workflow only via authorized controlled routes.",
                "Treat correlated technical indicators as leads requiring forensic corroboration; not proof of actor identity.",
            ]
            base["controlled_mare_routes"] = controlled_routes
        handoffs.append(base)
        ws.data["integration_handoffs"][hid] = base
        ws.data["integration_handoffs"] = dict(list(ws.data["integration_handoffs"].items())[-100:])
    written = []
    if output_dir:
        od = Path(output_dir)
        od.mkdir(parents=True, exist_ok=True)
        for h in handoffs:
            p = od / f"{h['handoff_id']}-{h['to']}-handoff.json"
            p.write_text(json.dumps(h, ensure_ascii=False, indent=2), encoding="utf-8")
            written.append(str(p))
    _record_run(ws, "handoff", {"to": to, "handoff_ids": [h["handoff_id"] for h in handoffs],
                                "files": written, "artifact_routes": len(controlled_routes)})
    return {"ok": True, "handoffs": handoffs, "handoff_ids": [h["handoff_id"] for h in handoffs],
            "written_files": written, "controlled_mare_routes": controlled_routes}


# ---------------------------------------------------------------------------
# Authorized external research planning/execution (data-minimized; no automatic uploads)
# ---------------------------------------------------------------------------

def _execute_research_task(ws, task, *, acquire_fn=None, max_tasks=1):
    """Execute one sanitized indicator research task through existing TI acquisition/ingestion."""
    payload = dict(task.get("external_query") or {})
    safe_payload = {}
    if payload.get("indicator_type") and payload.get("value"):
        safe_payload = {"indicator_type": payload["indicator_type"], "value": _redact(str(payload["value"]))}
    elif payload.get("keyword"):
        safe_payload = {"keyword": _redact(str(payload["keyword"]))}
    if not safe_payload:
        return {"status": "failed", "error": "empty_sanitized_query"}
    sanitized_task = {"task_id": task.get("task_id"), "external_query": safe_payload,
                      "capabilities": task.get("capabilities") or [], "kind": task.get("kind")}
    try:
        if callable(acquire_fn):
            result = acquire_fn(sanitized_task)
            if not isinstance(result, dict):
                return {"status": "failed", "error": "acquire_fn returned non-dict"}
            return _ingest_research_result(ws, result, task, reused_engine="injected_acquire_fn")
        # Real existing engine path (explicitly authorized + --execute)
        from .config import Redactor, Settings, load_env
        from .health import HealthTracker
        from .planner import build_plan
        from .acquisition import AcquisitionEngine
        from .investigation import InvestigationEngine
        settings = Settings.from_env()
        env = load_env(settings.env_path)
        redactor = Redactor(env)
        health = HealthTracker(settings, redactor)
        query = safe_payload.get("value") or safe_payload.get("keyword") or ""
        if safe_payload.get("indicator_type") == "cve":
            request = f"Investigate {query} vulnerability exploitation"
        else:
            request = f"Investigate {query}"
        plan = build_plan(request, profile="quick", env=env, settings=settings, health=health)
        acq = AcquisitionEngine(settings, env, redactor, health, budgets={"max_tasks": max_tasks})
        result = acq.execute(plan, concurrency=1)
        return _ingest_research_result(ws, result, task, reused_engine="existing_acquisition_engine")
    except Exception as exc:
        return {"status": "failed", "error": f"{type(exc).__name__}: {_redact(str(exc))[:300]}"}


def _ingest_research_result(ws, result, task, *, reused_engine):
    try:
        from .config import Settings, load_env, Redactor
        from .health import HealthTracker
        from .investigation import InvestigationEngine
        settings = Settings.from_env()
        env = load_env(settings.env_path)
        redactor = Redactor(env)
        health = HealthTracker(settings, redactor)
        engine = InvestigationEngine(settings, env, redactor, health, profile="quick")
        ingest = engine._ingest_result(ws, result, iteration=0, depth=0, source="phase6_authorized_research")
        obs_count = ingest.get("observations_added") or (ingest.get("after", {}).get("observations", 0) - ingest.get("before", {}).get("observations", 0))
        return {"status": "completed", "reused_engine": reused_engine,
                "provider_results": len(result.get("provider_results") or []),
                "observations_ingested": ingest.get("observations_ingested", obs_count),
                "gaps": (result.get("gaps") or [])[:20],
                "plan_id": result.get("plan_id")}
    except Exception as exc:
        return {"status": "completed_partial_ingest",
                "reused_engine": reused_engine,
                "provider_results": len(result.get("provider_results") or []),
                "error": f"{type(exc).__name__}: {_redact(str(exc))[:300]}"}


def plan_research(ws, *, objective="", authorize_external_enrichment=False,
                  authorize_sensitive_disclosure=False, execute=False, acquire_fn=None, max_tasks=30) -> dict:
    _containers(ws)
    ws.data.setdefault("integration_research", {})
    sources = ws.data["integration_sources"]
    tasks = []
    for sid, enr in (ws.data.get("integration_enrichment") or {}).items():
        for t in enr.get("research_tasks") or []:
            tasks.append(dict(t))
    tasks = tasks[: max_tasks]
    plan_id = "xres_" + _hash_obj({"objective": objective, "tasks": [t.get("task_id") for t in tasks],
                                    "ext": bool(authorize_external_enrichment), "sens": bool(authorize_sensitive_disclosure)}, 14)
    results = []
    for t in tasks:
        src = sources.get(t.get("integration_source_id")) or {}
        tlp = _tlp_of(ws, src)
        restrictions = ((src.get("handling") or {}).get("restrictions") or []) + ((ws.data.get("handling") or {}).get("restrictions") or [])
        t["tlp"] = tlp
        t["sensitive_disclosure_required"] = tlp in ("TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED", "TLP:UNKNOWN") or bool(restrictions)
        status = "planned_not_executed"
        reason = None
        if tlp == "TLP:RED":
            status = "blocked_tlp_red_no_external"
            reason = "TLP:RED is not permitted for external provider enrichment"
        elif not authorize_external_enrichment:
            status = "pending_authorization"
            reason = "explicit --authorize-external-enrichment required before any external query"
        elif not t.get("public_external_safe"):
            policy = t.get("policy_reason")
            if policy == "keyword_or_context":
                if authorize_sensitive_disclosure:
                    status = "authorized_ready_sensitive_keyword"
                else:
                    status = "blocked_sensitive_disclosure_authorization_required"
                    reason = "case-derived keyword requires explicit --authorize-sensitive-disclosure"
            else:
                status = "blocked_policy_" + str(policy or "not_public_safe")
                reason = f"indicator rejected by data-minimization policy ({policy}); not sent externally"
        elif t.get("sensitive_disclosure_required") and not authorize_sensitive_disclosure:
            status = "blocked_sensitive_disclosure_authorization_required"
            reason = "TLP AMBER/AMBER+STRICT/UNKNOWN or handling restrictions require explicit --authorize-sensitive-disclosure"
        else:
            status = "authorized_ready"
        t["authorization_status"] = status
        t["authorization_reason"] = reason
        t["external_payload"] = dict(t.get("external_query") or {})
        t["executed"] = False
        if execute and status in ("authorized_ready", "authorized_ready_sensitive_keyword"):
            execr = _execute_research_task(ws, t, acquire_fn=acquire_fn, max_tasks=1)
            t["execution"] = execr
            t["status"] = execr.get("status") if execr.get("status") else "failed"
            t["executed"] = execr.get("status") in ("completed", "completed_partial_ingest")
            if t["executed"]:
                t["authorization_status"] = "executed_via_existing_ti_engine"
            else:
                t["authorization_status"] = "authorized_execution_failed"
        else:
            t["status"] = status
        results.append(t)
    # persist latest tasks per source and plan summary
    for t in results:
        sid = t.get("integration_source_id")
        if sid in ws.data.get("integration_enrichment"):
            enr = ws.data["integration_enrichment"][sid]
            for existing in enr.get("research_tasks") or []:
                if existing.get("task_id") == t.get("task_id"):
                    existing.update({k: t.get(k) for k in ("authorization_status", "authorization_reason",
                                                           "external_payload", "executed", "execution", "status")})
    blocked = [t for t in results if t["status"].startswith("blocked") or t["status"] == "pending_authorization"]
    authorized_ready = [t for t in results if t["authorization_status"] in ("authorized_ready", "authorized_ready_sensitive_keyword", "executed_via_existing_ti_engine")]
    plan = {
        "schema_version": VALIDATION_SCHEMA, "plan_id": plan_id, "generated_at": utc_now(),
        "objective": _short(objective, 600), "execute_requested": bool(execute),
        "authorization": {"external_enrichment": bool(authorize_external_enrichment),
                          "sensitive_disclosure": bool(authorize_sensitive_disclosure)},
        "data_minimization": {"applied": True, "only_indicator_or_keyword_payload": True,
                              "excluded": ["sample bytes", "artifacts", "memory dumps", "case IDs", "hostnames",
                                           "user names", "file paths", "raw commands", "raw evidence", "credentials"]},
        "tasks": results, "task_count": len(results),
        "states": {s: sum(1 for t in results if t["status"] == s) for s in sorted({t["status"] for t in results})},
        "pending_or_blocked": len(blocked), "authorized_ready_or_executed": len(authorized_ready),
        "external_calls_made": bool(execute and authorized_ready),
        "note": "No automatic uploads/sample submissions; only sanitized public indicators or explicitly authorized keywords may be queried through passive existing TI engines.",
    }
    ws.data["integration_research"][plan_id] = plan
    ws.data["integration_research"] = dict(list(ws.data["integration_research"].items())[-50:])
    _record_run(ws, "research", {"plan_id": plan_id, "task_count": len(results),
                                 "pending_or_blocked": len(blocked), "externally_ready": len(authorized_ready),
                                 "execute": bool(execute)})
    return {"ok": True, "plan_id": plan_id, "plan": plan, "tasks": results}


# ---------------------------------------------------------------------------
# Reasoning seed (reuse Phase5B structured reasoning + validation)
# ---------------------------------------------------------------------------

def seed_reasoning(ws, objective="", *, level=None, apply=True) -> dict:
    _containers(ws)
    from .reasoning import apply_reasoning, recommend_methodologies
    level = level or ("tactical" if ws.data.get("integration_sources") else "technical")
    if level not in ("technical", "tactical", "operational", "strategic"):
        raise IntegrationError("reasoning level must be technical|tactical|operational|strategic")
    claims = []
    for cid, c in sorted((ws.data.get("claims") or {}).items()):
        if c.get("validation_status") == "invalid":
            continue
        claims.append(c)
    # Prefer integration-bridged claims first, keep bounded
    claims.sort(key=lambda c: (0 if c.get("integration_provenance") else 1, str(c.get("claim_id"))))
    selected_claims = claims[:15]
    selected_ids = [c["claim_id"] for c in selected_claims]
    ctx = []
    sources = list((ws.data.get("integration_sources") or {}).values())
    if any(s.get("skill") == "mare" for s in sources):
        ctx.append("malware")
    if any(s.get("skill") == "dfir" for s in sources):
        ctx.append("campaign")
    if not ctx:
        ctx = ["ioc"]
    rec = recommend_methodologies(objective or "Cross-skill evidence review", level, ctx, len(selected_ids))
    methods = ["key_assumptions", "gap_analysis"]
    if level == "strategic":
        methods.append("horizon_scan")
    profile = "lightweight" if rec.get("method_profile") == "lightweight" and level == "technical" else "structured"
    # statements & judgments from integrated labels, preserving observed/derived/inferred/hypothetical distinction
    statements = []
    observed_claims = [c["claim_id"] for c in selected_claims if c.get("claim_type") == "observation" and c.get("evidence_basis") == "direct_observation"]
    all_valid_ids = [c["claim_id"] for c in selected_claims]
    label_to_claims = {"observed": [], "derived": [], "inferred": [], "hypothetical": []}
    for f in list((ws.data.get("integrated_findings") or {}).values()):
        lab = f.get("finding_label")
        if lab in label_to_claims:
            label_to_claims[lab].extend(f.get("linked_claim_ids") or [])
    def _s_claims(lab):
        ids = [x for x in label_to_claims.get(lab, []) if x in set(all_valid_ids)]
        if ids:
            return ids[:5]
        if lab == "observed":
            return observed_claims[:3]
        if lab == "derived":
            return all_valid_ids[:3]
        if lab == "inferred":
            return all_valid_ids[:2]
        return []
    assumptions = [{
        "assumption_id": "a1",
        "statement": "Local MARE/DFIR analysis outputs and imported cross-skill references correspond to the recorded artifact/evidence hashes and case scope.",
        "status": "plausible", "impact": "high", "testable": True, "claim_ids": selected_ids[:3],
        "rationale": "Integration verified available hashes/refs where present; unavailable artifacts remain marked in source limitations."
    }]
    for i, lab in enumerate(("observed", "derived", "inferred", "hypothetical"), 1):
        ids = _s_claims(lab)
        if lab == "observed" and not ids:
            continue
        if lab == "hypothetical":
            statements.append({"statement_id": f"s{i}", "text": "Unconfirmed alternative explanations or benign/authorized interpretations remain possible and require corroboration.",
                               "statement_type": "hypothetical", "claim_ids": [], "rationale": "Preserved hypothetical alternative; not a factual claim."})
            continue
        if not ids and lab in ("derived", "inferred"):
            continue
        statements.append({
            "statement_id": f"s{i}",
            "text": {"observed": "Imported technical/forensic observations are recorded in the workspace with provenance.",
                     "derived": "Derived findings summarize multiple observed technical/forensic records.",
                     "inferred": "Inferred findings require analytic assumptions and are not direct observations."}[lab],
            "statement_type": lab, "claim_ids": ids,
            **({"assumption_ids": ["a1"]} if lab == "inferred" else {}),
            "rationale": f"{lab} statement grounded in linked Phase5A claim(s); no actor identity inferred."
        })
    # key judgments (low confidence seed; no attribution)
    if selected_ids:
        kj_claims = selected_ids[:4]
        kj = {"judgment_id": "j1",
              "statement": "Observed technical/forensic findings are recorded and provisionally correlated, but they do not establish actor identity, intent, or independently confirmed attribution.",
              "statement_type": "inferred", "confidence_level": "low", "claim_ids": kj_claims,
              "assumption_ids": ["a1"], "rationale": "Integration evidence is primarily first-party/local analysis; independent corroboration remains pending.",
              "insufficient_evidence": False}
    else:
        kj = {"judgment_id": "j1",
              "statement": "Available integrated evidence is insufficient for a substantive assessment; no factual confirmation is made.",
              "statement_type": "hypothetical", "confidence_level": "low", "claim_ids": [],
              "rationale": "No valid linked claims were available at seed generation.", "insufficient_evidence": True}
    # indicators & capabilities
    caps = set()
    for enr in (ws.data.get("integration_enrichment") or {}).values():
        for t in enr.get("research_tasks") or []:
            caps.update(t.get("capabilities") or [])
    try:
        from .planner import CAPABILITY_DESCRIPTIONS as _CAPS
    except Exception:
        _CAPS = {}
    cap_choice = next((c for c in ("cti_report_matching", "passive_dns", "infrastructure_search", "malware_research")
                       if c in caps and c in _CAPS), next(iter(caps), "cti_report_matching"))
    indicators = [{
        "indicator_id": "ind1",
        "statement": "Independent corroborating or contradicting technical/forensic evidence that changes the assessment.",
        "direction": "change", "target_judgment_id": "j1", "observability": "medium", "timeframe": "0-30d",
        "rationale": "Could strengthen, weaken or change the provisional cross-skill judgment.",
        "collection_capability": cap_choice if cap_choice in _CAPS else "cti_report_matching",
    }]
    # gaps from workspace integration gaps
    wgaps = []
    for g in ws.data.get("gaps") or []:
        if not isinstance(g, dict):
            continue
        if g.get("source") == "phase6_integration" or str(g.get("type") or "").startswith(("integration_", "mare_", "dfir_")):
            wgaps.append(g)
        if len(wgaps) >= 5:
            break
    gaps = []
    for i, g in enumerate(wgaps, 1):
        gt = "source_independence" if g.get("type") in ("integration_limitation", "integration_recursion_loop_prevented") else (
            "collection" if "unavailable" in str(g.get("type")) or "budget" in str(g.get("type")) else "evidence")
        gaps.append({"gap_id": f"g{i}", "description": _short(str(g.get("reason") or "Integration gap"), 800),
                     "gap_type": gt, "impact": "high" if "auth" in str(g.get("type")) or "unavailable" in str(g.get("type")) else "medium",
                     "priority": "high" if gt == "collection" else "medium"})
    if not gaps:
        gaps.append({"gap_id": "g1", "description": "Independent external and forensic corroboration of integrated findings is pending.",
                     "gap_type": "evidence", "impact": "medium", "priority": "medium"})
    conf = {"level": "low", "rationale": "Seed generated from local technical/forensic evidence; independent primary corroboration and contextual review are not yet established."}
    like = {"level": "insufficient_evidence" if not selected_ids else "roughly even",
            "rationale": "No quantitative probability is asserted; qualitative outcome remains uncertain."}
    seed = {
        "schema_version": "hermes-ti.reasoning-assessment/1.0",
        "analytical_question": _short(objective or "Cross-skill technical/forensic and intelligence assessment", 500),
        "intelligence_level": level, "threat_context": ctx, "method_profile": profile,
        "methodologies_used": methods, "claims": selected_ids,
        "confidence": conf, "likelihood": like, "statements": statements,
        "assumptions": assumptions, "key_judgments": [kj], "indicators": indicators, "gaps": gaps,
        "insufficient_evidence": not bool(selected_ids),
        "limitations": ["Deterministic integration seed; contextual analyst/LLM reasoning required; no actor attribution inferred from shared infrastructure/malware/TTP.",
                        "Local technical/forensic findings may remain provisional/partial/unavailable as recorded in integration sources."],
    }
    if level == "strategic":
        seed["horizon_scan"] = {
            "time_horizon": "3-12m",
            "trends": [{"trend_id": "t1", "statement": "Cross-skill technical activity may evolve over the horizon; provisional trend only.",
                        "timeframe": "3-12m", "direction": "uncertain", "likelihood": "roughly even",
                        "confidence": "low", "drivers": ["Observed technical/forensic findings"],
                        "uncertainties": ["Limited independent evidence"], "indicators": ["New corroborating forensic or external intelligence"],
                        "claim_ids": selected_ids[:2], "assumption_ids": ["a1"],
                        "rationale": "Provisional horizon inference from integrated findings; not a prediction."}],
            "emerging_risks": [{"risk_id": "r1", "statement": "Uncorroborated interpretation risk: premature conclusions from partial technical evidence.",
                                 "timeframe": "0-30d", "likelihood": "unlikely", "confidence": "low",
                                 "rationale": "Risk noted from partial integration coverage.", "claim_ids": selected_ids[:1],
                                 "assumption_ids": ["a1"]}],
            "weak_signals": [{"signal_id": "ws1", "statement": "Unverified alternative explanation remains possible.",
                              "rationale": "Weak signal/hypothetical alternative only.", "claim_ids": [], "confidence": "low"}],
            "limitations": ["Provisional strategic seed; analyst review required."],
        }
    ws.data["integration_state"]["last_reasoning_seed"] = seed
    result = None
    if apply:
        result = apply_reasoning(ws, seed)
    _record_run(ws, "seed_reasoning", {"level": level, "claims": len(selected_ids),
                                       "applied": bool(apply), "accepted": bool(result and result.get("accepted"))})
    return {"ok": True, "seed": seed, "applied": bool(apply),
            "result": ({"accepted": result.get("accepted"), "assessment_id": result.get("assessment_id"),
                        "errors": [{"code": e.get("code"), "message": e.get("message")} for e in result.get("errors") or []],
                        "warnings": [{"code": w.get("code"), "message": w.get("message")} for w in result.get("warnings") or []],
                        "version": result.get("version")} if result else None)}


# ---------------------------------------------------------------------------
# Validation, inspect, orchestration
# ---------------------------------------------------------------------------

def validate_integration(ws, *, rehash=False) -> dict:
    _containers(ws)
    errors, warnings = [], []
    ev = ws.data["cross_skill_evidence"]
    for sid, s in ws.data["integration_sources"].items():
        if not s.get("skill") in ("mare", "dfir"):
            errors.append(f"invalid_source_skill:{sid}")
        for e in s.get("validation_errors") or []:
            errors.append(f"source:{sid}:{e}")
        for k in ("evidence_ref_ids", "finding_ref_ids", "ioc_ref_ids", "timeline_ref_ids", "artifact_ref_ids"):
            for ref in s.get(k) or []:
                if k == "finding_ref_ids":
                    if ref not in ws.data["integrated_findings"]:
                        errors.append(f"dangling_source_finding:{sid}:{ref}")
                elif k == "ioc_ref_ids":
                    if ref not in ws.data["integration_iocs"]:
                        errors.append(f"dangling_source_ioc:{sid}:{ref}")
                elif ref not in ev:
                    errors.append(f"dangling_source_evidence:{sid}:{ref}")
    for xid, x in ev.items():
        for k in ("skill", "case_id", "kind", "original_id"):
            if not x.get(k):
                errors.append(f"cross_evidence_missing_{k}:{xid}")
        for key, pool in (("linked_claim_ids", ws.data.get("claims", {})),
                          ("linked_observation_ids", ws.data.get("observations", {})),
                          ("linked_evidence_ids", ws.data.get("evidence", {})),
                          ("linked_relationship_ids", ws.data.get("relationships", {}))):
            for ref in x.get(key) or []:
                if ref not in pool:
                    errors.append(f"dangling_cross_link:{xid}:{key}:{ref}")
        for rx in x.get("related_xsk_ids") or []:
            if rx not in ev and rx not in ws.data["integrated_findings"]:
                errors.append(f"dangling_related_xsk:{xid}:{rx}")
        if x.get("integrity", {}).get("status") == "mismatch" or x.get("integrity", {}).get("match") is False:
            errors.append(f"integrity_mismatch:{xid}:{x.get('sha256')}")
        if rehash and x.get("sha256") and x.get("kind") in ("artifact", "evidence"):
            src = ws.data["integration_sources"].get(x.get("integration_id")) or {}
            rel = x.get("storage_path") or x.get("source_path")
            case_p = src.get("case_path")
            if rel and case_p:
                p = _safe_under(Path(case_p), rel)
                if p and p.exists() and p.is_file():
                    actual, herr = _sha256_file(p)
                    ok = actual == x.get("sha256")
                    x["integrity"] = {"checked": True, "status": "verified" if ok else "mismatch",
                                      "expected_sha256": x.get("sha256"), "actual_sha256": actual, "match": ok,
                                      "rechecked_at": utc_now(), "error": herr}
                    if not ok:
                        errors.append(f"rehash_mismatch:{xid}:{x.get('sha256')}")
                else:
                    warnings.append(f"rehash_file_unavailable:{xid}")
    for fid, f in ws.data["integrated_findings"].items():
        if f.get("source_skill") not in ("mare", "dfir"):
            errors.append(f"invalid_finding_skill:{fid}")
        for e in f.get("evidence_refs") or []:
            if e not in ev and e not in ws.data["integrated_findings"]:
                errors.append(f"dangling_finding_evidence_ref:{fid}:{e}")
        for cid in f.get("linked_claim_ids") or []:
            if cid not in ws.data["claims"]:
                errors.append(f"dangling_finding_claim:{fid}:{cid}")
        if f.get("finding_label") not in FINDING_LABELS:
            errors.append(f"invalid_finding_label:{fid}")
    for iid, i in ws.data["integration_iocs"].items():
        if i.get("source_skill") not in ("mare", "dfir"):
            errors.append(f"invalid_ioc_skill:{iid}")
        if i.get("syntax_valid") and not _ioc_value_valid(i.get("type"), i.get("value")):
            errors.append(f"ioc_syntax_invalid_but_marked_valid:{iid}")
    for cid, c in ws.data["integration_correlations"].items():
        if c.get("attribution_inference") is not False:
            errors.append(f"attribution_inference_must_be_false:{cid}")
        for m in c.get("ti_matches") or []:
            if m.get("ti_kind") == "claim" and m.get("claim_id") not in ws.data.get("claims", {}):
                errors.append(f"dangling_correlation_claim:{cid}:{m.get('claim_id')}")
            if m.get("ti_kind") == "observation" and m.get("observation_id") not in ws.data.get("observations", {}):
                errors.append(f"dangling_correlation_observation:{cid}:{m.get('observation_id')}")
    for hid, h in ws.data["integration_handoffs"].items():
        for r in h.get("controlled_mare_routes") or []:
            if r.get("status") == "ready_for_existing_mare_workflow" and not h.get("authorization", {}).get("artifact_routing"):
                errors.append(f"handoff_route_ready_without_authorization:{hid}:{r.get('route_id')}")
    # existing TI claim/evidence integrity remains validated by Phase5A
    if ws.data.get("claims"):
        try:
            from .evidence import validate_workspace_claims
            for e in validate_workspace_claims(ws):
                warnings.append(f"ti_claim_integrity:{e}")
        except Exception:
            pass
    report = {
        "schema_version": VALIDATION_SCHEMA, "validated_at": utc_now(), "rehash_requested": bool(rehash),
        "status": "invalid" if errors else ("valid_with_warnings" if warnings else "valid"),
        "errors": sorted(set(errors)), "warnings": sorted(set(warnings))[:300],
        "counts": {"integration_sources": len(ws.data["integration_sources"]),
                   "cross_skill_evidence": len(ev),
                   "integrated_findings": len(ws.data["integrated_findings"]),
                   "integration_iocs": len(ws.data["integration_iocs"]),
                   "timeline_events": sum(1 for x in ev.values() if x.get("kind") == "timeline_event"),
                   "correlations": len(ws.data["integration_correlations"]),
                   "handoffs": len(ws.data["integration_handoffs"])},
    }
    _record_run(ws, "validate", {k: report[k] for k in ("status", "errors", "counts")} | {"error_count": len(report["errors"])})
    return report


def inspect_integration(ws, what="summary", id=None):
    _containers(ws)
    if what == "summary":
        return {
            "schema_version": AUDIT_SCHEMA, "workspace_id": ws.data.get("workspace_id"),
            "sources": [{"integration_source_id": s["integration_source_id"], "skill": s["skill"],
                         "case_id": s.get("case_id"), "status": s.get("status"),
                         "counts": s.get("counts"), "reused_existing_analysis": s.get("reused_existing_analysis"),
                         "limitations": s.get("limitations"), "validation_errors": s.get("validation_errors")}
                        for s in ws.data["integration_sources"].values()],
            "counts": {"sources": len(ws.data["integration_sources"]),
                       "cross_skill_evidence": len(ws.data["cross_skill_evidence"]),
                       "findings": len(ws.data["integrated_findings"]),
                       "findings_by_label": {lab: sum(1 for f in ws.data["integrated_findings"].values() if f.get("finding_label") == lab) for lab in FINDING_LABELS},
                       "iocs": len(ws.data["integration_iocs"]),
                       "timeline_events": sum(1 for x in ws.data["cross_skill_evidence"].values() if x.get("kind") == "timeline_event"),
                       "enrichment_sources": len(ws.data["integration_enrichment"]),
                       "research_tasks": sum(len(e.get("research_tasks") or []) for e in ws.data["integration_enrichment"].values()),
                       "correlations": len(ws.data["integration_correlations"]),
                       "handoffs": len(ws.data["integration_handoffs"]),
                       "routes": len(ws.data["integration_routes"]),
                       "research_plans": len(ws.data.get("integration_research") or {}),
                       "contradictions": len(ws.data["integration_contradictions"])},
            "recent_runs": (ws.data.get("integration_runs") or [])[-5:],
        }
    if what == "sources":
        if id:
            s = ws.data["integration_sources"].get(id)
            if not s:
                raise KeyError(f"unknown integration_source_id: {id}")
            return {"source": s}
        return {"sources": list(ws.data["integration_sources"].values())}
    if what == "findings":
        if id:
            f = ws.data["integrated_findings"].get(id)
            if not f:
                raise KeyError(f"unknown finding_ref_id: {id}")
            return {"finding": f, "linked_claims": [ws.data["claims"].get(c) for c in f.get("linked_claim_ids") or []]}
        return {"findings": list(ws.data["integrated_findings"].values()), "count": len(ws.data["integrated_findings"])}
    if what == "iocs":
        return {"iocs": list(ws.data["integration_iocs"].values()), "count": len(ws.data["integration_iocs"])}
    if what == "timeline":
        tl = [x for x in ws.data["cross_skill_evidence"].values() if x.get("kind") == "timeline_event"]
        tl.sort(key=lambda x: str((x.get("timestamps") or {}).get("utc") or ""))
        return {"events": tl, "count": len(tl)}
    if what == "enrichment":
        if id:
            return {"integration_source_id": id, "enrichment": ws.data["integration_enrichment"].get(id)}
        return {"enrichment": ws.data["integration_enrichment"]}
    if what == "correlations":
        if id:
            c = ws.data["integration_correlations"].get(id)
            if not c:
                raise KeyError(f"unknown correlation_id: {id}")
            return {"correlation": c}
        return {"correlations": list(ws.data["integration_correlations"].values()), "count": len(ws.data["integration_correlations"])}
    if what == "handoffs":
        if id:
            h = ws.data["integration_handoffs"].get(id)
            if not h:
                raise KeyError(f"unknown handoff_id: {id}")
            return {"handoff": h}
        return {"handoffs": list(ws.data["integration_handoffs"].values()), "count": len(ws.data["integration_handoffs"])}
    if what == "routes":
        if id:
            r = ws.data["integration_routes"].get(id)
            if not r:
                raise KeyError(f"unknown route_id: {id}")
            return {"route": r}
        return {"routes": list(ws.data["integration_routes"].values()), "count": len(ws.data["integration_routes"])}
    if what == "research":
        if id:
            r = (ws.data.get("integration_research") or {}).get(id)
            if not r:
                raise KeyError(f"unknown research plan id: {id}")
            return {"research": r}
        return {"research_plans": list((ws.data.get("integration_research") or {}).values()),
                "count": len(ws.data.get("integration_research") or {})}
    if what == "contradictions":
        return {"contradictions": list(ws.data["integration_contradictions"].values()),
                "count": len(ws.data["integration_contradictions"])}
    if what == "audit":
        return {"workspace_id": ws.data.get("workspace_id"), "sources": list(ws.data["integration_sources"].values()),
                "controls": {"no_artifact_copy": True, "passive_read_only": True, "no_auto_external_upload": True,
                             "explicit_authorization_required": ["external_enrichment", "sensitive_disclosure", "artifact_routing"]}}
    raise KeyError(f"unknown integration inspect target: {what}")


def run_integration(ws, objective, *, mare_case=None, dfir_case=None, level=None, reason=True,
                    handoff_to=None, handoff_out=None, authorize_artifact_routing=False,
                    authorize_external_enrichment=False, authorize_sensitive_disclosure=False,
                    execute_research=False, max_bridge_claims=60) -> dict:
    _containers(ws)
    out = {"ok": True, "objective": objective, "steps": []}
    if mare_case:
        r = ingest_mare(ws, mare_case, max_bridge_claims=max_bridge_claims)
        out["steps"].append({"step": "ingest_mare", "result": {k: r.get(k) for k in ("integration_source_id", "status", "counts", "validation_errors")}})
    if dfir_case:
        r = ingest_dfir(ws, dfir_case, max_bridge_claims=max_bridge_claims)
        out["steps"].append({"step": "ingest_dfir", "result": {k: r.get(k) for k in ("integration_source_id", "status", "counts", "validation_errors", "timeline_events")}})
    if mare_case or dfir_case or objective:
        corr = correlate_workspace(ws, objective=objective)
        out["steps"].append({"step": "correlate", "result": corr["summary"]})
        out["correlation_ids"] = corr["correlation_ids"]
        rt = route_investigation(ws, objective, level=level)
        out["steps"].append({"step": "route", "result": {"route_id": rt["route"]["route_id"], "skills": [s["skill"] for s in rt["route"]["selected_skills"]], "loop_prevented": rt["route"]["recursion_loop_prevented"]}})
        out["route_id"] = rt["route"]["route_id"]
        if authorize_external_enrichment or authorize_sensitive_disclosure or execute_research:
            res = plan_research(ws, objective=objective, authorize_external_enrichment=authorize_external_enrichment,
                                authorize_sensitive_disclosure=authorize_sensitive_disclosure, execute=execute_research)
            out["steps"].append({"step": "research", "result": {"plan_id": res["plan_id"], "states": res["plan"]["states"],
                                                                 "external_calls_made": res["plan"]["external_calls_made"]}})
            out["research_plan_id"] = res["plan_id"]
        if reason:
            rr = seed_reasoning(ws, objective, level=level, apply=True)
            out["steps"].append({"step": "reasoning_seed", "result": rr.get("result")})
            out["reasoning"] = rr.get("result")
        if handoff_to:
            hr = build_handoff(ws, to=handoff_to, objective=objective, output_dir=handoff_out,
                               authorize_artifact_routing=authorize_artifact_routing)
            out["steps"].append({"step": "handoff", "result": {"handoff_ids": hr["handoff_ids"], "files": hr["written_files"],
                                                                "controlled_mare_routes": [{"route_id": r["route_id"], "status": r["status"],
                                                                                            "duplicate_execution_prevented": r["duplicate_execution_prevented"]}
                                                                                           for r in hr["controlled_mare_routes"]]}})
            out["handoff_ids"] = hr["handoff_ids"]
    out["summary"] = inspect_integration(ws, "summary")
    _record_run(ws, "run", {"objective": _short(objective, 300), "steps": [s["step"] for s in out["steps"]]})
    ws.rebuild_indexes()
    return out
