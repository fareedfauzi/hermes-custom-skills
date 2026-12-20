from __future__ import annotations

"""Phase 5F-A/B/F unified, evidence-linked investigation reporting.

All report types are projections of one canonical investigation state. Original
evidence and case data are read-only; reports/revisions live under
cases/<case_id>/reports/phase5f/. Finalized reports are never overwritten.
"""

import copy
import csv
import hashlib
import io
import json
import os
import shutil
import sqlite3
import uuid
from pathlib import Path

from correlation.common import (Phase4IError, case_context, load_case_metadata, load_custody, load_evidence_map,
                                load_hosts, load_investigations, make_id, now_iso, read_json_file, subdir_inside,
                                write_json_file)
from intelligence.api import IntelligenceAPI
from intelligence.attackchain import STAGES as ATTACK_STAGES
from reporting.findings import load_store as load_findings_store

REPORT_SCHEMA = "windows-dfir.phase5f-report.v1"
REGISTRY_SCHEMA = "windows-dfir.phase5f-report-registry.v1"
REPORT_TYPES = ["executive_incident_summary", "full_technical", "host_specific", "finding_specific", "investigation_progress"]
CONFIDENCE_LABELS = {"none", "low", "medium", "high", "very_high"}
FINDING_STATUSES = {"observation", "hypothesis", "supported_finding", "confirmed_finding", "derived_observation"}
CONCLUSION_CLASSES = {"direct_forensic_observation", "tool_generated_detection", "normalized_observation",
                      "derived_relationship", "analytical_inference", "investigation_hypothesis",
                      "analyst_reviewed_conclusion", "unresolved_contradiction", "unsupported_assertion"}
SECTION_STATUSES = {"observed", "inferred", "not_observed_in_available_evidence", "not_assessed",
                    "insufficient_evidence", "required_telemetry_unavailable", "not_applicable", "investigation_pending"}
REVIEW_GATED_SCOPES = {"initial_access", "malicious_execution", "credential_theft", "lateral_movement",
                       "data_exfiltration", "threat_actor_attribution", "incident_impact", "root_cause",
                       "compromise_or_impact", "intent", "human_attribution"}


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha_bytes(path.read_bytes())


def _safe(v):
    return str(v if v is not None else "")


def _csv_safe(v):
    text = "" if v is None else str(v)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _id(prefix, *parts):
    return prefix + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def _ev_ref_id(*parts):
    return _id("EVR-", *parts)


def _record_key(r):
    ref = r.get("record_ref") if isinstance(r, dict) else None
    if isinstance(ref, dict):
        return ref.get("ingestion_id"), ref.get("record_id")
    if isinstance(r, dict):
        return r.get("ingestion_id"), r.get("record_id")
    return None, None


def _stage_meta():
    return [(s[0], s[1]) for s in ATTACK_STAGES]


def _record_lookup_from_sources(case_dir, case_id, record_ids):
    db = case_dir / "parsed" / "case.sqlite3"
    if not db.is_file() or not record_ids:
        return {}
    ids = list(dict.fromkeys(record_ids))[:2000]
    conn = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    out = {}
    try:
        for rid in ids:
            row = conn.execute("""SELECT r.record_id, r.ingestion_id, r.record_type, r.record_subtype, r.artifact_type,
                                         r.evidence_status, r.primary_timestamp_utc, r.primary_timestamp_raw, r.time_quality,
                                         r.hostname, r.user_name, r.sid, r.pid, r.path_normalized, r.hash_sha256,
                                         r.src_ip, r.dst_ip, r.domain, r.url, r.action, r.summary,
                                         i.tool_id AS source_tool, so.relative_path AS source_relative_path
                                  FROM v_latest_records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
                                  LEFT JOIN source_outputs so ON so.source_output_id=r.source_output_id
                                  WHERE r.record_id=? AND r.case_id=? LIMIT 1""", (rid, case_id)).fetchone()
            if not row:
                continue
            d = dict(row)
            d["evidence_ids"] = [x[0] for x in conn.execute(
                "SELECT evidence_id FROM record_evidence WHERE ingestion_id=? AND record_id=? ORDER BY evidence_id",
                (row["ingestion_id"], rid)).fetchall()]
            d["source_tools"] = [d["source_tool"]] if d.get("source_tool") else []
            out[(row["ingestion_id"], rid)] = d
    finally:
        conn.close()
    return out


class UnifiedReportEngine:
    """Build, verify, export and version canonical Phase 5F reports."""

    def __init__(self, root, case_id, actor="phase5f_reporting"):
        self.root, self.case_id, self.actor = root, case_id, actor
        self.ctx = case_context(root, case_id)
        self.case_dir = self.ctx["case_dir"]
        self.api = IntelligenceAPI(root, case_id)
        self.reports_root = subdir_inside(self.case_dir, "reports") / "phase5f"
        self.registry_path = self.reports_root / "reports.json"

    # ---------------- registry and revisions ----------------
    def _load_registry(self):
        if self.registry_path.is_file():
            return read_json_file(self.registry_path)
        return {"schema": REGISTRY_SCHEMA, "case_id": self.case_id, "reports": {}}

    def _save_registry(self, registry):
        self.reports_root.mkdir(parents=True, exist_ok=True)
        tmp = self.registry_path.with_name(self.registry_path.name + ".tmp")
        tmp.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.registry_path)

    def close(self):
        self.api.close()

    def list_reports(self):
        reg = self._load_registry()
        return {"case_id": self.case_id, "reports": [
            {"report_id": rid, "report_type": info.get("report_type"), "current_revision": info.get("current_revision"),
             "state": info.get("state"), "title": info.get("title"), "generated_at": info.get("last_generated_at"),
             "audit_trail_count": len(info.get("audit", []))}
            for rid, info in sorted(reg.get("reports", {}).items())]}

    def set_report_state(self, report_id, state, *, note="", expected_revision=None):
        if state not in ("draft", "reviewed", "finalized"):
            raise Phase4IError("INVALID_REPORT_STATE", "state must be draft, reviewed or finalized", 3)
        reg = self._load_registry()
        info = reg["reports"].get(report_id)
        if not info:
            raise Phase4IError("REPORT_NOT_FOUND", f"Unknown report: {report_id}", 3)
        if expected_revision is not None and int(expected_revision) != int(info.get("current_revision", 0)):
            raise Phase4IError("REVISION_CONFLICT", "Report revision changed", 3)
        if info.get("state") == "finalized":
            raise Phase4IError("FINALIZED_REPORT_IMMUTABLE",
                               "Finalized reports are immutable; generate a new revision instead", 3)
        previous = info.get("state", "draft")
        info["state"] = state
        info["audit"] = info.get("audit", []) + [{
            "timestamp": now_iso(), "actor": self.actor, "action": "state_change",
            "from": previous, "to": state, "revision": info.get("current_revision"),
            "note": str(note)[:1000],
        }]
        self._save_registry(reg)
        return {"report_id": report_id, "state": state, "revision": info.get("current_revision"),
                "audit_trail_count": len(info["audit"]), "finalized_immutable": True}

    # ---------------- canonical state ----------------
    def _intelligence(self):
        try:
            self.api.index(batch_size=200, resume=True)
        except Exception:
            pass
        try:
            assessment = self.api.assessment(limit=1000)
        except Exception:
            assessment = {"assessment_status": "not_run", "correlation_groups": [], "relationships": [],
                          "contradictions": [], "evidence_gaps": []}
        try:
            reconciliation = self.api.reconcile(refresh=False, limit=1000)
        except Exception:
            reconciliation = {"counts": {}, "per_tool": {}, "notes": "reconciliation not available"}
        try:
            finding_groups = self.api.finding_groups(limit=1000)
        except Exception:
            finding_groups = {"count": 0, "finding_groups": []}
        try:
            cross_host = self.api.cross_host(refresh=False, limit=1000)
        except Exception:
            cross_host = {"host_identities": [], "relationships": [], "limits": {}}
        try:
            attack = self.api.attack_chain(refresh=False, limit=1000)
        except Exception:
            attack = {"stages": [], "stages_present": [], "missing_stages": [], "limits": {}}
        try:
            evidence_summary = self.api.evidence_summary()
        except Exception:
            evidence_summary = {"total_records": 0, "record_types": {}, "artifact_types": {}, "hosts": []}
        try:
            timeline = self.api.timeline(include_untimed=True, limit=1000)
        except Exception:
            timeline = {"count": 0, "events": [], "next_cursor": None}
        try:
            search = self.api.search(limit=1000)
        except Exception:
            search = {"count": 0, "records": []}
        return assessment, reconciliation, finding_groups, cross_host, attack, evidence_summary, timeline, search

    def _execution_jobs(self):
        jobs = []
        runs = self.case_dir / "execution" / "runs"
        if runs.is_dir():
            for jp in sorted(runs.glob("R-*/job.json")):
                try:
                    j = read_json_file(jp)
                except Exception:
                    continue
                jobs.append({
                    "run_id": j.get("run_id"), "case_job_id": j.get("case_job_id"), "case_id": j.get("case_id"),
                    "host_id": j.get("host_id"), "tool_id": j.get("tool_id"), "tool_version": j.get("tool_version"),
                    "status": j.get("status"), "started_at": j.get("started_at"), "finished_at": j.get("finished_at"),
                    "outputs": [{"relative_path": o.get("relative_path"), "sha256": o.get("sha256"),
                                 "size_bytes": o.get("size_bytes")} for o in (j.get("outputs") or [])],
                })
        return jobs

    def _ingestions(self):
        db = self.case_dir / "parsed" / "case.sqlite3"
        if not db.is_file():
            return []
        try:
            conn = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            rows = []
            for r in conn.execute("SELECT i.*, so.relative_path AS source_relative_path, so.sha256 AS source_sha256 "
                                  "FROM ingestions i LEFT JOIN source_outputs so ON so.ingestion_id=i.ingestion_id "
                                  "ORDER BY i.ended_at, i.ingestion_id, so.source_output_id"):
                rows.append(dict(r))
            conn.close()
            return rows
        except Exception:
            return []

    def _evidence_object(self, case_dir):
        ev = load_evidence_map(case_dir)
        return {k: {
            "evidence_id": v.get("evidence_id") or k, "name": v.get("name"), "evidence_type": v.get("evidence_type"),
            "sha256": v.get("sha256"), "host_id": v.get("host_id"), "source_path": v.get("source_path"),
            "storage_path": v.get("storage_path"), "size_bytes": v.get("size_bytes"),
            "integrity_status": v.get("integrity_status"), "derived_from": v.get("derived_from"),
            "duplicate_of": v.get("duplicate_of"), "notes": v.get("notes"),
        } for k, v in sorted(ev.items())}

    def build_canonical_state(self):
        case_dir = self.case_dir
        meta = load_case_metadata(case_dir)
        evidence = self._evidence_object(case_dir)
        custody = load_custody(case_dir)
        hosts = load_hosts(case_dir)
        investigations = load_investigations(case_dir)
        findings_store = load_findings_store(case_dir, self.case_id)
        findings = findings_store.get("findings", [])
        assessment, reconciliation, finding_groups, cross_host, attack, evidence_summary, timeline, search = self._intelligence()
        jobs = self._execution_jobs()
        ingestions = self._ingestions()
        # Normalized records index for evidence refs.
        records = {}
        for rec in search.get("records", []):
            records[_record_key(rec)] = rec
        for rec in timeline.get("events", []):
            records.setdefault(_record_key(rec), rec)
        needed_ids = []
        for f in findings:
            needed_ids += [str(x) for x in f.get("supporting_record_refs", [])]
        for key in needed_ids:
            if not any(k[1] == key for k in records):
                pass
        source_lookup = _record_lookup_from_sources(case_dir, self.case_id, needed_ids)
        revision = {"evidence_refs": {}, "records": {}}

        def add_evidence_ref(ev_id):
            key = _ev_ref_id("evidence", self.case_id, ev_id)
            if key not in revision["evidence_refs"]:
                e = evidence.get(ev_id, {})
                revision["evidence_refs"][key] = {
                    "ref_id": key, "kind": "evidence", "case_id": self.case_id, "evidence_id": ev_id,
                    "host": None, "source_artifact": e.get("evidence_type"), "record_id": None,
                    "original_source_record_id": None, "tool_run_id": None, "tool_name": None,
                    "tool_version": None, "rule_id": None, "output_path": e.get("source_path") or e.get("storage_path"),
                    "timestamp": None, "source_sha256": e.get("sha256"), "correlation_rule_id": None,
                    "hypothesis_id": None, "label": e.get("name") or ev_id,
                }
            return key

        def add_record_ref(rec):
            iid, rid = _record_key(rec)
            if not rid:
                return _ev_ref_id("unknown", self.case_id, "missing")
            key = _ev_ref_id("record", self.case_id, iid or "", rid)
            if key not in revision["evidence_refs"]:
                ev_ids = rec.get("evidence_ids") or []
                sha = None
                for eid in ev_ids:
                    sha = (evidence.get(eid) or {}).get("sha256")
                    if sha:
                        break
                roots = rec.get("evidence_roots") or []
                sha = sha or (roots[0] if roots else None)
                tools = rec.get("source_tools") or ([rec.get("source_tool")] if rec.get("source_tool") else [])
                revision["evidence_refs"][key] = {
                    "ref_id": key, "kind": "normalized_record", "case_id": self.case_id,
                    "host": rec.get("hostname"), "evidence_id": ev_ids[0] if ev_ids else None,
                    "source_artifact": rec.get("artifact_type") or rec.get("record_subtype") or rec.get("record_type"),
                    "record_id": rid, "original_source_record_id": rec.get("source_record_id") or rid,
                    "ingestion_id": iid, "tool_run_id": rec.get("run_id"),
                    "tool_name": tools[0] if tools else (rec.get("source_tool") or None),
                    "tool_version": rec.get("tool_version"), "rule_id": rec.get("rule_id") or rec.get("EventRecordId"),
                    "output_path": rec.get("source_relative_path") or rec.get("source_locator"),
                    "timestamp": rec.get("timestamp_utc"), "timestamp_raw": rec.get("timestamp_raw"),
                    "time_quality": rec.get("time_quality"), "source_sha256": sha,
                    "correlation_rule_id": rec.get("correlation_rule_id"), "hypothesis_id": rec.get("hypothesis_id"),
                    "label": rec.get("summary") or f"{rec.get('record_type')} {rid}",
                }
                revision["records"][key] = rec
            return key

        # Register refs for all evidence items so inventory/custody sections resolve.
        for _eid in evidence:
            add_evidence_ref(_eid)

        def add_refs_for_record_list(ref_list):
            out = []
            for ref in ref_list or []:
                if not isinstance(ref, dict):
                    continue
                r = ref
                key = _record_key(r)
                rec = records.get(key) or source_lookup.get(key)
                if rec is None:
                    rec = {"ingestion_id": key[0], "record_id": key[1], "record_type": r.get("record_type"),
                           "record_subtype": r.get("record_subtype"), "artifact_type": r.get("artifact_type"),
                           "evidence_status": r.get("evidence_status"), "hostname": r.get("hostname"),
                           "summary": r.get("summary"), "timestamp_utc": r.get("timestamp_utc"),
                           "evidence_ids": r.get("evidence_ids") or [], "evidence_roots": r.get("evidence_roots") or [],
                           "source_tools": r.get("source_tools") or []}
                    records[key] = rec
                out.append(add_record_ref(rec))
            return sorted(set(out))

        # Build findings with evidence refs and stable ids.
        canon_findings = []
        for f in findings:
            rec_refs = add_refs_for_record_list([{"record_id": rid, "ingestion_id": next((k[0] for k in records if k[1] == rid), None)}
                                                 for rid in f.get("supporting_record_refs", [])])
            # Also include stored supporting_record_details (has ingestion id).
            details = f.get("supporting_record_details") or []
            if details:
                rec_refs = sorted(set(rec_refs) | set(add_refs_for_record_list(details)))
            for eid in f.get("supporting_evidence_ids", []):
                add_evidence_ref(eid)
            rec_status = {"confirmed_finding": "analyst_reviewed_conclusion",
                          "supported_finding": "analyst_reviewed_conclusion",
                          "hypothesis": "investigation_hypothesis", "observation": "direct_forensic_observation"}
            canon_findings.append({
                "finding_id": f.get("finding_id"), "title": f.get("title"), "description": f.get("description"),
                "status": f.get("status"), "claim_scope": f.get("claim_scope"), "severity": f.get("severity"),
                "confidence": f.get("confidence"), "confidence_dimensions": f.get("confidence_dimensions", {}),
                "confidence_factors": f.get("confidence_factors", []), "classification": rec_status.get(f.get("status"), "analytical_inference"),
                "supporting_record_refs": f.get("supporting_record_refs", []),
                "supporting_record_details": f.get("supporting_record_details", []),
                "supporting_evidence_ids": f.get("supporting_evidence_ids", []),
                "supporting_evidence_groups": f.get("supporting_evidence_groups", []),
                "independent_source_types": f.get("independent_source_types", []),
                "independent_evidence_groups": f.get("independent_evidence_groups", 0),
                "duplicate_source_groups": f.get("duplicate_source_groups", []),
                "duplicate_source_tools_not_independent": bool(f.get("duplicate_source_groups")),
                "evidence_refs": sorted(set(rec_refs) | {add_evidence_ref(e) for e in f.get("supporting_evidence_ids", [])}),
                "contradictory_record_refs": f.get("contradictory_record_refs", []),
                "unresolved_contradiction_ids": f.get("unresolved_contradiction_ids", []),
                "alternatives": f.get("alternatives", []), "evidence_gaps": f.get("evidence_gaps", []),
                "limitations": f.get("limitations", []), "mitre_mappings": f.get("mitre_mappings", []),
                "recommended_actions": f.get("recommended_actions", []),
                "review": {"reviewed_by": f.get("reviewed_by"), "reviewed_at": f.get("reviewed_at"),
                           "review_note": f.get("review_note")},
                "requires_analyst_review": bool(f.get("status") in ("supported_finding", "confirmed_finding") and not f.get("reviewed_by")),
            })
        # Derived observations from reconciliation/correlation are not findings; keep separate.
        reconciled_groups = finding_groups.get("finding_groups", [])
        for g in reconciled_groups:
            g["evidence_refs"] = add_refs_for_record_list(g.get("record_refs", []))
        correlation_groups = assessment.get("correlation_groups", [])
        for g in correlation_groups:
            g["evidence_refs"] = add_refs_for_record_list(g.get("record_refs", []))
        relationships = assessment.get("relationships", [])
        for r in relationships:
            r["evidence_refs"] = add_refs_for_record_list(r.get("record_refs", []))
        contradictions = []
        for c in assessment.get("contradictions", []):
            refs = add_refs_for_record_list(c.get("record_refs", []))
            contradictions.append({
                "contradiction_id": c.get("contradiction_id"), "type": c.get("type") or c.get("contradiction_type"),
                "detail": c.get("detail") or c.get("description"), "record_refs": refs,
                "status": c.get("status", "unresolved"), "resolution": c.get("resolution"),
                "evidence_refs": refs, "source": "intelligence_correlation",
            })
        # Investigation hypotheses/contradictions/gaps.
        hyp = []
        for inv in investigations:
            for h in inv.get("hypotheses", []):
                hyp.append({"hypothesis_id": h.get("hypothesis_id"), "statement": h.get("statement"),
                            "status": h.get("status"), "confidence": h.get("confidence", "none"),
                            "investigation_id": inv.get("investigation_id"), "support_count": len(h.get("support", [])),
                            "evidence_refs": []})
            for con in inv.get("contradictions", []):
                contradictions.append({"contradiction_id": con.get("contradiction_id"), "type": "investigation_contradiction",
                                       "detail": con.get("description"), "record_refs": con.get("record_refs", []),
                                       "status": con.get("status", "unresolved"), "resolution": con.get("resolution"),
                                       "evidence_refs": add_refs_for_record_list([{"record_id": x} for x in con.get("record_refs", [])]),
                                       "source": "investigation_state"})
        evidence_gaps = []
        for g in assessment.get("evidence_gaps", []):
            refs = add_refs_for_record_list(g.get("record_refs", []))
            evidence_gaps.append({"gap_id": g.get("gap_id"), "family": g.get("family"), "gap_type": g.get("gap_type"),
                                  "label": g.get("label"), "negative_proof": False,
                                  "confidence": g.get("confidence"), "rationale": g.get("rationale"),
                                  "evidence_refs": refs, "source": "intelligence_correlation"})
        for inv in investigations:
            for g in inv.get("evidence_gaps", []):
                evidence_gaps.append({"gap_id": g.get("gap_id"), "family": g.get("missing_item"),
                                      "gap_type": "investigation_gap", "negative_proof": False,
                                      "confidence": "low", "rationale": g.get("question"),
                                      "status": g.get("status"), "evidence_refs": [], "source": "investigation_state"})
        if timeline.get("untimed_included") and any(not e.get("timestamp_utc") for e in timeline.get("events", [])):
            evidence_gaps.append({"gap_id": "GAP-TIMELINE-UNTIMED", "family": "timeline", "gap_type": "missing_timestamp",
                                  "negative_proof": False, "confidence": "low",
                                  "rationale": "Some normalized records lack a safe UTC instant; ordering uncertainty remains.",
                                  "evidence_refs": [], "source": "timeline"})

        # Cross-host relationships with refs.
        for r in cross_host.get("relationships", []):
            r["evidence_refs"] = add_refs_for_record_list(r.get("supporting_records") or r.get("record_refs") or [])
        # Attack chain stages.
        attack_stages = attack.get("stages", [])
        for s in attack_stages:
            s["evidence_refs"] = add_refs_for_record_list(s.get("supporting_records") or s.get("record_refs") or [])

        # Timeline events with evidence refs.
        tl_events = []
        for e in timeline.get("events", []):
            ref = add_record_ref(e)
            tl_events.append({"timeline_event_id": e.get("record_id"), "timestamp_utc": e.get("timestamp_utc"),
                              "timestamp_raw": e.get("timestamp_raw"), "time_quality": e.get("time_quality"),
                              "timezone": "UTC" if e.get("timestamp_utc") else "unknown",
                              "hostname": e.get("hostname"), "user_name": e.get("user_name"),
                              "record_type": e.get("record_type"), "artifact_type": e.get("artifact_type"),
                              "event_id": e.get("event_id"), "summary": e.get("summary"),
                              "evidence_refs": [ref]})
        # Affected hosts/accounts only from supported/confirmed findings and observed records, clearly labeled.
        affected_hosts = {}
        affected_accounts = {}
        for f in canon_findings:
            if f["status"] not in ("supported_finding", "confirmed_finding"):
                continue
            for ref in f.get("evidence_refs", []):
                rec = revision["records"].get(ref, {})
                if rec.get("hostname"):
                    affected_hosts.setdefault(rec["hostname"], {"hostname": rec["hostname"], "finding_ids": set(), "evidence_refs": set()})
                    affected_hosts[rec["hostname"]]["finding_ids"].add(f["finding_id"])
                    affected_hosts[rec["hostname"]]["evidence_refs"].add(ref)
                if rec.get("user_name"):
                    key = f"{rec.get('hostname') or ''}|{rec.get('user_name')}"
                    affected_accounts.setdefault(key, {"account": rec.get("user_name"), "hostname": rec.get("hostname"),
                                                       "finding_ids": set(), "evidence_refs": set()})
                    affected_accounts[key]["finding_ids"].add(f["finding_id"])
                    affected_accounts[key]["evidence_refs"].add(ref)
        affected_hosts = [{"hostname": h, "finding_ids": sorted(v["finding_ids"]),
                           "evidence_refs": sorted(v["evidence_refs"]),
                           "basis": "supporting records of supported/confirmed findings"} for h, v in sorted(affected_hosts.items())]
        affected_accounts = [{"account": v["account"], "hostname": v["hostname"],
                              "finding_ids": sorted(v["finding_ids"]), "evidence_refs": sorted(v["evidence_refs"]),
                              "basis": "supporting records of supported/confirmed findings"}
                             for v in sorted(affected_accounts.values(), key=lambda x: (x["hostname"] or "", x["account"] or ""))]
        # IOCs from entity-like observed fields.
        iocs = []
        seen_ioc = set()
        for rec in list(records.values()):
            for typ, field in (("sha256", "hash_sha256"), ("ip", "src_ip"), ("ip", "dst_ip"),
                               ("domain", "domain"), ("url", "url")):
                val = rec.get(field)
                if val and (typ, str(val)) not in seen_ioc:
                    seen_ioc.add((typ, str(val)))
                    iocs.append({"type": typ, "value": str(val), "evidence_refs": [add_record_ref(rec)],
                                 "attribution": "observed_indicator_only; not proof of maliciousness"})
                    if len(iocs) >= 500:
                        break
            if len(iocs) >= 500:
                break
        mitre = []
        for f in canon_findings:
            for m in f.get("mitre_mappings", []):
                mitre.append({"finding_id": f["finding_id"], "technique_id": m.get("technique_id"),
                              "technique_name": m.get("technique_name"), "justification": m.get("justification")})
        # Tool versions from execution jobs and observed source tools.
        tool_versions = {}
        for j in jobs:
            if j.get("tool_id"):
                tool_versions.setdefault(j["tool_id"], set()).add(j.get("tool_version"))
        for ing in ingestions:
            if ing.get("tool_id"):
                tool_versions.setdefault(ing["tool_id"], set()).add(ing.get("parser_id"))
        # Conclusions derived strictly from stored findings (no automatic confirmation).
        conclusions = []
        for f in canon_findings:
            cid = _id("CONC-", f["finding_id"], f["status"])
            classification = f["classification"]
            if f["status"] == "hypothesis":
                classification = "investigation_hypothesis"
            elif f["status"] in ("supported_finding", "confirmed_finding") and not f.get("review"):
                classification = "analyst_reviewed_conclusion"
            conclusions.append({
                "conclusion_id": cid, "finding_id": f["finding_id"], "statement": f["title"],
                "description": f["description"], "status": f["status"], "classification": classification,
                "confidence": f["confidence"], "claim_scope": f["claim_scope"],
                "evidence_refs": f["evidence_refs"], "requires_analyst_review": bool(
                    f.get("requires_analyst_review") or str(f.get("claim_scope")) in REVIEW_GATED_SCOPES),
                "reviewed": bool(f.get("review", {}).get("reviewed_by")),
                "limitations": f.get("limitations", []), "alternatives": f.get("alternatives", []),
                "unresolved_contradiction_ids": f.get("unresolved_contradiction_ids", []),
            })
        source_db = case_dir / "parsed" / "case.sqlite3"
        source_state_sha = _sha_file(source_db) if source_db.is_file() else None
        canonical = {
            "schema": REPORT_SCHEMA, "case_id": self.case_id,
            "synthetic": bool(meta.get("synthetic") or meta.get("synthetic_demo") or "synthetic" in str(meta.get("title", "")).lower()),
            "case_metadata": {k: meta.get(k) for k in ("case_id", "title", "description", "scope", "authorization_basis",
                                                        "requester", "status", "tags", "created_at", "synthetic")},
            "incident_background": meta.get("description") or meta.get("scope") or "",
            "objectives": [inv.get("objective") for inv in investigations if inv.get("objective")],
            "scope": {"case_id": self.case_id, "scope": meta.get("scope"), "authorization_basis": meta.get("authorization_basis"),
                      "hosts": [{"host_id": h.get("host_id"), "hostname": h.get("hostname"), "os": h.get("os"),
                                 "role": h.get("role"), "ip": h.get("ip")} for h in hosts.values()]},
            "evidence": {"items": list(evidence.values()), "chain_of_custody": custody[:500],
                         "custody_truncated": len(custody) > 500,
                         "source_db_sha256": source_state_sha},
            "execution": {"jobs": jobs[:300], "jobs_truncated": len(jobs) > 300,
                          "ingestions": ingestions[:300], "ingestions_truncated": len(ingestions) > 300,
                          "tools": {k: sorted(x for x in v if x) for k, v in sorted(tool_versions.items())}},
            "normalized_evidence": evidence_summary,
            "findings": canon_findings,
            "conclusions": conclusions,
            "reconciliation": {"summary": reconciliation, "finding_groups": reconciled_groups[:500],
                               "finding_groups_truncated": len(reconciled_groups) > 500},
            "intelligence": {
                "assessment_status": assessment.get("assessment_status"),
                "correlation_groups": correlation_groups[:500],
                "relationships": relationships[:500],
                "contradictions": contradictions,
                "evidence_gaps": evidence_gaps,
                "cross_host": cross_host,
                "attack_chain": {"stages": attack_stages, "stages_present": attack.get("stages_present", []),
                                 "missing_stages": attack.get("missing_stages", []), "limits": attack.get("limits", {})},
                "timeline": {"events": tl_events[:1000], "total_events": evidence_summary.get("total_records", 0),
                             "truncated": len(timeline.get("events", [])) > 1000},
                "reconciliation": reconciliation,
            },
            "investigations": investigations,
            "hypotheses": hyp,
            "affected_hosts": affected_hosts,
            "affected_accounts": affected_accounts,
            "iocs": iocs,
            "mitre": mitre,
            "recommendations": {
                "from_findings": [{"source": f"finding:{f['finding_id']}", "action": a, "executed": False,
                                   "requires_approval": True} for f in canon_findings for a in f.get("recommended_actions", [])],
                "containment": [], "remediation": [], "additional_investigation": [],
            },
            "limitations": [
                "Analytical conclusions remain bounded by available normalized evidence; missing records are not negative proof.",
                "Correlation and attack-chain relationships are non-causal observations/inferences; no actor or campaign attribution is asserted.",
                "Multiple tools parsing the same evidence root are not independent corroboration.",
                "Report verification is structural and provenance-focused, not semantic proof that evidence supports a conclusion.",
            ],
            "evidence_refs": revision["evidence_refs"],
            "generated_at": now_iso(),
        }
        # Group-level findings by host/account for host-specific report; retain host filter data.
        return canonical

    # ---------------- report sections ----------------
    def _section(self, sid, title, status, summary, items=None, refs=None):
        if status not in SECTION_STATUSES:
            status = "not_assessed"
        return {"section_id": sid, "title": title, "status": status, "summary": summary,
                "items": items or [], "evidence_refs": sorted(set(refs or []))}

    def _attack_stage_map(self, canonical):
        return {s.get("stage"): s for s in canonical["intelligence"]["attack_chain"].get("stages", [])}

    def build_sections(self, canonical, report_type, host=None, finding_id=None):
        findings = canonical["findings"]
        concl = canonical["conclusions"]
        intel = canonical["intelligence"]
        evs = canonical["evidence"]["items"]
        tl = intel["timeline"]["events"]
        attack = canonical["intelligence"]["attack_chain"]
        stages = self._attack_stage_map(canonical)
        def stage_section(sid, title, stage):
            obs = [s for s in attack.get("stages", []) if s.get("stage") == stage]
            refs = sorted({r for s in obs for r in s.get("evidence_refs", [])})
            if not obs:
                return self._section(sid, title, "not_observed_in_available_evidence",
                                     f"No normalized evidence was mapped to the {title.replace(' Analysis','').replace(' Assessment','')} stage. Absence is not proof the activity did not occur.",
                                     [], [])
            items = [{"stage_id": s.get("stage_id"), "title": s.get("observed_fact") or s.get("title"),
                      "confidence": s.get("confidence"), "evidence_refs": s.get("evidence_refs", []),
                      "limitations": s.get("limitations", [])} for s in obs]
            c = "low"
            return self._section(sid, title, "inferred", f"{len(obs)} evidence-linked stage observation(s); interpretation remains non-causal and requires analyst review.", items, refs)
        def finding_refs(statuses=None):
            fs = [f for f in findings if statuses is None or f.get("status") in statuses]
            return fs, sorted({r for f in fs for r in f.get("evidence_refs", [])})
        key_findings, key_refs = finding_refs({"supported_finding", "confirmed_finding"})
        suspicious = [f for f in findings if f.get("status") in ("hypothesis", "observation")]
        all_finding_refs = sorted({r for f in findings for r in f.get("evidence_refs", [])})
        timeline_section_items = [{"timeline_event_id": e.get("timeline_event_id"), "timestamp_utc": e.get("timestamp_utc"),
                                   "timestamp_raw": e.get("timestamp_raw"), "time_quality": e.get("time_quality"),
                                   "hostname": e.get("hostname"), "summary": e.get("summary"),
                                   "evidence_refs": e.get("evidence_refs", [])} for e in tl[:100]]
        inventory_items = [{"evidence_id": e.get("evidence_id"), "name": e.get("name"), "type": e.get("evidence_type"),
                            "sha256": e.get("sha256"), "host_id": e.get("host_id"), "integrity": e.get("integrity_status"),
                            "evidence_ref": _ev_ref_id("evidence", self.case_id, e.get("evidence_id"))} for e in evs]
        ioc_items = canonical["iocs"]
        mitre_items = canonical["mitre"]
        gaps = intel["evidence_gaps"]
        contradictions = intel["contradictions"]
        tools_items = [{"tool_id": k, "versions": v} for k, v in canonical["execution"]["tools"].items()]
        jobs_items = canonical["execution"]["jobs"]
        sections = []
        sections.append(self._section("F01", "Executive Summary", "observed" if (findings or tl) else "insufficient_evidence",
            f"Case {self.case_id}: {len(findings)} recorded finding(s) ({sum(1 for f in findings if f['status']=='supported_finding')} supported, {sum(1 for f in findings if f['status']=='confirmed_finding')} confirmed); {len(tl)} timeline event(s); {len(gaps)} evidence gap(s); {len(contradictions)} contradiction(s).",
            [{"case_title": canonical["case_metadata"].get("title"), "status": canonical["case_metadata"].get("status"),
              "confirmed_scope": canonical["affected_hosts"], "suspected_scope": canonical["scope"].get("hosts", []),
              "key_findings": [f["finding_id"] for f in key_findings],
              "recommendations": canonical["recommendations"]}], key_refs))
        sections.append(self._section("F02", "Incident Background", "observed" if canonical["incident_background"] else "not_assessed",
            canonical["incident_background"] or "No incident background recorded in case metadata.", [{"case_metadata": canonical["case_metadata"]}], []))
        sections.append(self._section("F03", "Investigation Objectives", "observed" if canonical["objectives"] else "not_assessed",
            "; ".join(str(x) for x in canonical["objectives"]) or "No formal investigation objectives recorded.",
            [{"objectives": canonical["objectives"], "investigations": [{"investigation_id": i.get("investigation_id"), "playbook_id": i.get("playbook_id"), "status": i.get("status")} for i in canonical["investigations"]]}], []))
        sections.append(self._section("F04", "Investigation Scope", "observed" if canonical["scope"].get("scope") or canonical["scope"].get("hosts") else "not_assessed",
            f"Scope: {canonical['scope'].get('scope') or 'not recorded'}; hosts: {len(canonical['scope'].get('hosts', []))}; authorization: {canonical['scope'].get('authorization_basis') or 'not recorded'}.",
            [canonical["scope"]], []))
        sections.append(self._section("F05", "Evidence Inventory", "observed" if inventory_items else "insufficient_evidence",
            f"{len(inventory_items)} registered evidence item(s) in the case-local inventory.", inventory_items,
            [_ev_ref_id("evidence", self.case_id, e.get("evidence_id")) for e in evs]))
        sections.append(self._section("F06", "Evidence Collection and Integrity", "observed" if evs or canonical["evidence"]["chain_of_custody"] else "insufficient_evidence",
            f"Evidence hashes and chain-of-custody metadata are preserved for {len(evs)} evidence item(s); custody events: {len(canonical['evidence']['chain_of_custody'])}; original source DB hash recorded.",
            [{"source_db_sha256": canonical["evidence"].get("source_db_sha256"), "custody_event_count": len(canonical["evidence"]["chain_of_custody"])}],
            [_ev_ref_id("evidence", self.case_id, e.get("evidence_id")) for e in evs]))
        sections.append(self._section("F07", "Investigation Methodology", "observed",
            "Offline, read-only evidence handling; validated adapters/parsers; hash-verified normalization; bounded intelligence queries; deterministic correlation and reasoning; evidence-linked reporting; analyst review gates for significant conclusions.",
            [{"phases": ["evidence registration", "validated offline execution", "parsing/normalization", "intelligence indexing", "reconciliation", "correlation", "reasoning", "reporting", "verification"], "evidence_integrity": "source DB read-only"}], []))
        sections.append(self._section("F08", "Tools and Versions Used", "observed" if tools_items or jobs_items else "insufficient_evidence",
            f"{len(tools_items)} tool(s) observed in normalized provenance; {len(jobs_items)} execution job(s) recorded.", tools_items + [{"execution_jobs": jobs_items[:100]}], []))
        sections.append(self._section("F09", "Key Findings", "observed" if key_findings else "insufficient_evidence",
            f"{len(key_findings)} supported/confirmed finding(s); {len(suspicious)} hypothesis/observation item(s) are not confirmed findings.",
            [{"finding_id": f["finding_id"], "title": f["title"], "status": f["status"], "confidence": f["confidence"],
              "evidence_refs": f["evidence_refs"]} for f in key_findings + suspicious], all_finding_refs))
        sections.append(self._section("F10", "Detailed Technical Analysis", "observed" if canonical["normalized_evidence"].get("total_records", 0) else "insufficient_evidence",
            f"{canonical['normalized_evidence'].get('total_records', 0)} indexed normalized record(s); record types: {canonical['normalized_evidence'].get('record_types', {})}.",
            [{"record_types": canonical["normalized_evidence"].get("record_types", {}),
              "artifact_types": canonical["normalized_evidence"].get("artifact_types", {}),
              "reconciliation_counts": canonical["intelligence"]["reconciliation"].get("counts", {})}], []))
        for idx, (stage_id, stage_title) in enumerate(_stage_meta(), start=11):
            title = {"initial_access": "Initial Access Assessment", "execution": "Execution Analysis",
                     "persistence": "Persistence Analysis", "privilege_escalation": "Privilege Escalation Assessment",
                     "defense_evasion": "Defense Evasion Assessment", "credential_access": "Credential Access Assessment",
                     "discovery": "Discovery Activity", "lateral_movement": "Lateral Movement Assessment",
                     "collection": "Collection and Data Staging", "command_and_control": "Command-and-Control Assessment",
                     "exfiltration": "Potential Exfiltration", "impact": "Impact Assessment", "cleanup": "Cleanup Assessment"}.get(stage_id, stage_title)
            if idx <= 22:
                sections.append(stage_section(f"F{idx:02d}", title, stage_id))
        # Ensure F22 Impact exists even if stages differ.
        if not any(s["section_id"] == "F22" for s in sections):
            sections.append(stage_section("F22", "Impact Assessment", "impact"))
        sections.append(self._section("F23", "Incident Timeline", "observed" if tl else "insufficient_evidence",
            f"{len(tl)} observed-record timeline event(s) included (bounded); timestamps normalized to UTC while raw timestamps and time quality are preserved.",
            timeline_section_items, sorted({r for e in timeline_section_items for r in e.get("evidence_refs", [])})))
        sections.append(self._section("F24", "Affected Hosts", "observed" if canonical["affected_hosts"] else "insufficient_evidence",
            f"{len(canonical['affected_hosts'])} host(s) referenced by supported/confirmed findings; host inventory is separate.",
            canonical["affected_hosts"], [r for h in canonical["affected_hosts"] for r in h.get("evidence_refs", [])]))
        sections.append(self._section("F25", "Affected Accounts", "observed" if canonical["affected_accounts"] else "insufficient_evidence",
            f"{len(canonical['affected_accounts'])} account/host reference(s) linked to supported/confirmed findings.", canonical["affected_accounts"],
            [r for a in canonical["affected_accounts"] for r in a.get("evidence_refs", [])]))
        sections.append(self._section("F26", "Indicators of Compromise", "observed" if ioc_items else "insufficient_evidence",
            f"{len(ioc_items)} observed indicator value(s); indicators are not maliciousness verdicts.", ioc_items,
            sorted({r for i in ioc_items for r in i.get("evidence_refs", [])})))
        sections.append(self._section("F27", "MITRE ATT&CK Mapping", "observed" if mitre_items else "insufficient_evidence",
            f"{len(mitre_items)} analyst-recorded ATT&CK mapping(s); mappings are leads requiring verification.", mitre_items, []))
        sections.append(self._section("F28", "Evidence-Backed Conclusions", "observed" if concl else "insufficient_evidence",
            f"{len(concl)} conclusion(s) derived from recorded findings; no automatic confirmation is performed.",
            [{"conclusion_id": c["conclusion_id"], "finding_id": c["finding_id"], "statement": c["statement"],
              "status": c["status"], "classification": c["classification"], "confidence": c["confidence"],
              "requires_analyst_review": c["requires_analyst_review"], "evidence_refs": c["evidence_refs"]} for c in concl],
            sorted({r for c in concl for r in c.get("evidence_refs", [])})))
        alt_items = [{"finding_id": f["finding_id"], "alternatives": f["alternatives"]} for f in findings if f.get("alternatives")]
        sections.append(self._section("F29", "Alternative Explanations", "observed" if alt_items else "insufficient_evidence",
            f"{len(alt_items)} finding(s) include benign/alternative explanations.", alt_items, all_finding_refs))
        sections.append(self._section("F30", "Contradictions and Unresolved Hypotheses", "observed" if contradictions or canonical["hypotheses"] else "insufficient_evidence",
            f"{len(contradictions)} contradiction(s); {len(canonical['hypotheses'])} hypothesis record(s); unresolved items remain explicit.",
            [{"contradictions": contradictions, "hypotheses": canonical["hypotheses"]}],
            sorted({r for c in contradictions for r in c.get("evidence_refs", [])})))
        sections.append(self._section("F31", "Evidence Gaps and Investigation Limitations", "observed" if gaps else "insufficient_evidence",
            f"{len(gaps)} evidence gap(s) and {len(canonical['limitations'])} methodology limitation(s) recorded; gaps are not negative proof.",
            [{"evidence_gaps": gaps, "limitations": canonical["limitations"]}],
            sorted({r for g in gaps for r in g.get("evidence_refs", [])})))
        sections.append(self._section("F32", "Containment Recommendations", "not_assessed",
            "No containment action has been performed or automatically recommended by this engine. Analyst-authored containment recommendations require review and approval.",
            canonical["recommendations"].get("containment", []), []))
        sections.append(self._section("F33", "Remediation and Recovery Recommendations", "not_assessed",
            "No remediation or recovery action has been performed or automatically recommended. Any remediation requires analyst review and approval.",
            canonical["recommendations"].get("remediation", []), []))
        additional = canonical["recommendations"].get("additional_investigation", [])
        sections.append(self._section("F34", "Additional Investigation Recommendations", "observed" if additional or gaps else "insufficient_evidence",
            "Additional investigation should address explicit evidence gaps and unresolved contradictions; recommendations are suggestions, not executed actions.",
            additional + [{"gap_id": g.get("gap_id"), "family": g.get("family"), "rationale": g.get("rationale")} for g in gaps[:50]], []))
        sections.append(self._section("F35", "Supporting Evidence and References", "observed" if canonical["evidence_refs"] else "insufficient_evidence",
            f"{len(canonical['evidence_refs'])} evidence reference(s) are registered; each provides the normalized-record-to-evidence traceability chain where available.",
            [{"ref_id": k, "kind": v.get("kind"), "label": v.get("label"), "evidence_id": v.get("evidence_id"),
              "record_id": v.get("record_id"), "tool_name": v.get("tool_name"), "source_sha256": v.get("source_sha256"),
              "correlation_rule_id": v.get("correlation_rule_id"), "hypothesis_id": v.get("hypothesis_id")}
             for k, v in sorted(canonical["evidence_refs"].items())[:500]],
            list(sorted(canonical["evidence_refs"]))[:500]))
        # Report-type projections.
        if report_type == "executive_incident_summary":
            return self._exec_sections(canonical, sections)
        if report_type == "host_specific":
            return self._host_sections(canonical, sections, host)
        if report_type == "finding_specific":
            return self._finding_sections(canonical, sections, finding_id)
        if report_type == "investigation_progress":
            return self._progress_sections(canonical, sections)
        return sections

    def _exec_sections(self, canonical, full):
        by = {s["section_id"]: s for s in full}
        findings = canonical["findings"]
        return [
            self._section("X01", "Incident Overview", "observed" if canonical["case_metadata"].get("title") or canonical["incident_background"] else "insufficient_evidence",
                          canonical["incident_background"] or canonical["case_metadata"].get("title") or "No incident overview recorded.",
                          [{"case_id": self.case_id, "title": canonical["case_metadata"].get("title"), "scope": canonical["scope"].get("scope")}], []),
            self._section("X02", "Current Investigation Status", "observed",
                          f"Case status: {canonical['case_metadata'].get('status')}; {len(canonical['investigations'])} investigation record(s); {len(canonical['execution']['jobs'])} tool execution record(s); {len(findings)} recorded finding(s).",
                          [{"case_status": canonical["case_metadata"].get("status"), "investigations": canonical["investigations"]}], []),
            by["F24"] | {"section_id": "X03", "title": "Confirmed and Suspected Scope"} if len(canonical["affected_hosts"]) else self._section("X03", "Confirmed and Suspected Scope", "insufficient_evidence",
                          "No supported/confirmed finding currently establishes confirmed affected hosts; scope remains bounded to the registered case evidence.", [{"host_inventory": canonical["scope"].get("hosts", [])}], []),
            by["F09"] | {"section_id": "X04", "title": "Key Findings"},
            self._section("X05", "Business and Operational Impact (where supported)", "insufficient_evidence",
                          "No impact conclusion is asserted without supported/confirmed findings and explicit evidence. Observed technical activity must be distinguished from potential impact.",
                          [{"impact_claims": [c["statement"] for c in canonical["conclusions"] if c.get("claim_scope") in ("compromise_or_impact", "incident_impact")]}], []),
            self._section("X06", "Major Risks", "insufficient_evidence",
                          "Risk statements remain bounded to recorded findings, contradictions and gaps; no unsupported severity inflation is performed.",
                          [{"risks": [{"finding_id": f["finding_id"], "severity": f["severity"], "status": f["status"]} for f in findings if f.get("severity") in ("critical", "high")]}], []),
            by["F30"] | {"section_id": "X07", "title": "Important Uncertainties"},
            self._section("X08", "Recommended Next Actions", "observed" if canonical["recommendations"].get("from_findings") or canonical["intelligence"]["evidence_gaps"] else "insufficient_evidence",
                          "Recommendations are analyst suggestions derived from recorded findings and evidence gaps; none are automatically executed.",
                          [{"from_findings": canonical["recommendations"].get("from_findings", []), "evidence_gaps": canonical["intelligence"]["evidence_gaps"][:25]}], key_refs_for(canonical)),
        ]

    def _host_sections(self, canonical, full, host):
        if not host:
            raise Phase4IError("HOST_REQUIRED", "host_specific report requires host", 3)
        host_l = str(host).casefold()
        rec_refs = {k for k, v in canonical["evidence_refs"].items() if (v.get("host") or "").casefold() == host_l}
        findings = [f for f in canonical["findings"] if set(f.get("evidence_refs", [])) & rec_refs or any(
            str(rec.get("hostname") or "").casefold() == host_l for k, rec in canonical["evidence_refs"].items() if False)]
        # Include findings whose supporting detail host matches.
        findings = [f for f in canonical["findings"] if f["status"] in ("supported_finding", "confirmed_finding", "observation", "hypothesis") and
                    (set(f.get("evidence_refs", [])) & rec_refs or any(str(d.get("hostname") or "").casefold() == host_l for d in f.get("supporting_record_details", [])))]
        events = [e for e in canonical["intelligence"]["timeline"]["events"] if (e.get("hostname") or "").casefold() == host_l]
        findings_refs = sorted({r for f in findings for r in f.get("evidence_refs", [])})
        return [
            self._section("H01", f"Host Investigation Report — {host}", "observed" if rec_refs or findings else "insufficient_evidence",
                          f"Focused report for host {host}; {len(rec_refs)} evidence reference(s), {len(findings)} finding(s), {len(events)} timeline event(s).",
                          [{"host": host, "evidence_refs": sorted(rec_refs)}], sorted(rec_refs)),
            self._section("H02", "Host Evidence and Inventory", "observed" if rec_refs else "insufficient_evidence",
                          "Registered evidence and normalized records associated with this host.", [{"evidence_refs": sorted(rec_refs)}], sorted(rec_refs)),
            self._section("H03", "Host Findings and Suspicious Activity", "observed" if findings else "insufficient_evidence",
                          f"{len(findings)} finding(s) linked to host {host}; hypotheses/observations are not confirmed findings.",
                          [{"finding_id": f["finding_id"], "title": f["title"], "status": f["status"], "confidence": f["confidence"], "evidence_refs": f["evidence_refs"]} for f in findings], findings_refs),
            self._section("H04", "Host Timeline", "observed" if events else "insufficient_evidence",
                          f"{len(events)} observed-record event(s) on host {host}.", events[:100], sorted({r for e in events[:100] for r in e.get("evidence_refs", [])})),
            self._section("H05", "Host Relationships", "observed" if canonical["intelligence"]["cross_host"].get("relationships") else "insufficient_evidence",
                          "Cross-host relationships remain conservative and are not automatic lateral-movement assertions.",
                          [r for r in canonical["intelligence"]["cross_host"].get("relationships", []) if host_l in str(r).casefold()], []),
            self._section("H06", "Unresolved Questions and Gaps", "observed" if canonical["intelligence"]["evidence_gaps"] or canonical["intelligence"]["contradictions"] else "insufficient_evidence",
                          "Unresolved contradictions and evidence gaps relevant to the host and case.", [{"contradictions": canonical["intelligence"]["contradictions"], "gaps": canonical["intelligence"]["evidence_gaps"]}], []),
        ]

    def _finding_sections(self, canonical, full, finding_id):
        if not finding_id:
            raise Phase4IError("FINDING_REQUIRED", "finding_specific report requires finding_id", 3)
        f = next((x for x in canonical["findings"] if x["finding_id"] == finding_id), None)
        if f is None:
            raise Phase4IError("FINDING_NOT_FOUND", f"Finding not found: {finding_id}", 3)
        c = next((x for x in canonical["conclusions"] if x["finding_id"] == finding_id), None) or {}
        contradictions = [x for x in canonical["intelligence"]["contradictions"] if x.get("evidence_refs") and set(x["evidence_refs"]) & set(f.get("evidence_refs", []))]
        return [
            self._section("D01", f"Finding-Specific Technical Report — {finding_id}", "observed",
                          f["title"], [{"finding": f, "conclusion": c}], f.get("evidence_refs", [])),
            self._section("D02", "Technical Interpretation and Supporting Evidence", "observed" if f.get("evidence_refs") else "insufficient_evidence",
                          f.get("description") or "", f.get("evidence_refs", []), f.get("evidence_refs", [])),
            self._section("D03", "Contradictory Evidence and Alternatives", "observed" if contradictions or f.get("alternatives") else "insufficient_evidence",
                          f"{len(contradictions)} contradictory item(s); {len(f.get('alternatives', []))} alternative explanation(s).",
                          [{"contradictions": contradictions, "alternatives": f.get("alternatives", [])}],
                          sorted({r for x in contradictions for r in x.get("evidence_refs", [])})),
            self._section("D04", "Confidence and Review Status", "observed",
                          f"Status {f['status']}; confidence {f['confidence']}; requires analyst review: {f.get('requires_analyst_review')}.",
                          [{"confidence_dimensions": f.get("confidence_dimensions", {}), "confidence_factors": f.get("confidence_factors", []),
                            "review": f.get("review", {}), "claim_scope": f.get("claim_scope")}], f.get("evidence_refs", [])),
            self._section("D05", "Recommended Verification", "observed" if f.get("recommended_actions") or f.get("limitations") else "insufficient_evidence",
                          "Verification suggestions remain analyst work and are not executed by this report.", [{"recommended_actions": f.get("recommended_actions", []), "limitations": f.get("limitations", [])}], f.get("evidence_refs", [])),
        ]

    def _progress_sections(self, canonical, full):
        return [
            self._section("P01", "Investigation Progress Summary", "observed",
                          f"{len(canonical['execution']['jobs'])} execution job(s); {len(canonical['investigations'])} investigation record(s); {len(canonical['findings'])} finding(s); {len(canonical['intelligence']['evidence_gaps'])} gap(s).",
                          [{"case_status": canonical["case_metadata"].get("status"), "investigations": canonical["investigations"]}], []),
            self._section("P02", "Completed Work and Provenance", "observed" if canonical["execution"]["jobs"] or canonical["normalized_evidence"].get("total_records", 0) else "insufficient_evidence",
                          "Completed tool executions, ingestions and normalized records are preserved with hashes and provenance.",
                          [{"jobs": canonical["execution"]["jobs"], "ingestions": canonical["execution"]["ingestions"]}], []),
            self._section("P03", "Pending Tasks and Evidence Gaps", "observed" if canonical["intelligence"]["evidence_gaps"] else "insufficient_evidence",
                          "Pending work includes evidence gaps and unresolved contradictions; gaps are not negative proof.",
                          [{"evidence_gaps": canonical["intelligence"]["evidence_gaps"], "contradictions": canonical["intelligence"]["contradictions"]}], []),
            self._section("P04", "Current Hypotheses", "observed" if canonical["hypotheses"] or canonical["findings"] else "insufficient_evidence",
                          "Hypotheses and recorded findings remain unconfirmed unless explicitly reviewed and corroborated.",
                          [{"hypotheses": canonical["hypotheses"], "findings": [{"finding_id": f["finding_id"], "status": f["status"]} for f in canonical["findings"]]}], []),
            self._section("P05", "Blockers and Recommended Next Steps", "observed" if canonical["recommendations"].get("from_findings") or canonical["intelligence"]["evidence_gaps"] else "insufficient_evidence",
                          "Recommended next steps derive from gaps and findings; no destructive action is executed.",
                          [{"recommended_actions": canonical["recommendations"].get("from_findings", []), "evidence_gaps": canonical["intelligence"]["evidence_gaps"][:25]}], []),
        ]

    # ---------------- rendering and export ----------------
    def _md_escape(self, text):
        return str(text if text is not None else "").replace("{{", "&#123;&#123;").replace("\r", "")

    def render_markdown(self, report):
        lines = []
        md = report.get("metadata", {})
        lines += [f"# {self._md_escape(report.get('title'))}", "",
                  f"- **Report ID:** `{report.get('report_id')}`",
                  f"- **Report type:** `{report.get('report_type')}`",
                  f"- **Revision:** {report.get('revision')}",
                  f"- **State:** `{report.get('state')}`",
                  f"- **Case:** `{report.get('case_id')}`",
                  f"- **Generated:** {report.get('generated_at')} by `{report.get('generated_by')}`",
                  f"- **Synthetic demonstration:** **{str(report.get('synthetic', False)).lower()}**",
                  f"- **Timezone convention:** timestamps normalized to UTC where available; raw timestamps and time quality preserved.",
                  "- **Claim boundary:** observed records, tool detections, analytical inferences, hypotheses and analyst-reviewed conclusions are explicitly distinguished; no automatic confirmation is performed.", ""]
        if report.get("redacted"):
            lines += ["> **REDACTED COPY:** This is a sanitized copy for external distribution. The original internal report is preserved unchanged.", ""]
        if report.get("report_type") == "full_technical":
            summary = report.get("executive_summary", {})
            lines += ["## Executive Summary", "", self._md_escape(summary.get("summary") or ""), ""]
            lines += [f"- {self._md_escape(x)}" for x in summary.get("highlights", [])] + [""]
        for idx, sec in enumerate(report.get("sections", []), start=1):
            title = sec.get("title") or sec.get("section_id")
            heading = f"## {idx}. {title}" if report.get("report_type") != "full_technical" else f"## {sec.get('section_id')} — {title}"
            lines += [heading, "", f"**Status:** `{sec.get('status')}`", "", self._md_escape(sec.get("summary") or ""), ""]
            for item in (sec.get("items") or [])[:40]:
                if isinstance(item, dict):
                    label = item.get("title") or item.get("finding_id") or item.get("evidence_id") or item.get("ref_id") or item.get("gap_id") or item.get("contradiction_id") or item.get("conclusion_id") or item.get("hostname") or ""
                    detail = item.get("summary") or item.get("description") or item.get("statement") or item.get("evidence") or item.get("action") or ""
                    refs = item.get("evidence_refs") or []
                    extra = ""
                    if item.get("status"):
                        extra += f" status=`{item.get('status')}`"
                    if item.get("confidence"):
                        extra += f" confidence=`{item.get('confidence')}`"
                    ref_txt = f" refs={', '.join(refs[:6])}" if refs else ""
                    if label or detail:
                        lines.append(f"- {self._md_escape(label)}: {self._md_escape(detail)}{extra}{self._md_escape(ref_txt)}")
            if sec.get("evidence_refs"):
                lines += ["", f"**Evidence references:** {', '.join(sec['evidence_refs'][:30])}" + (" …" if len(sec["evidence_refs"]) > 30 else "")]
            lines += [""]
        lines += ["## Limitations and Verification", ""]
        lines += [f"- {self._md_escape(x)}" for x in report.get("limitations", [])]
        lines += ["", f"Structural verification: `{report.get('verification_summary', {})}`", ""]
        return "\n".join(lines)

    def _export_csv(self, rows, fields, path):
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow({k: _csv_safe(";".join(str(x) for x in row.get(k)) if isinstance(row.get(k), list) else row.get(k)) for k in fields})
        path.write_text(buf.getvalue(), encoding="utf-8", newline="\n")

    def export_files(self, report, target_dir, formats=("json", "md", "csv")):
        target_dir.mkdir(parents=True, exist_ok=True)
        exports = {}
        if "md" in formats:
            md = self.render_markdown(report)
            p = target_dir / "report.md"
            p.write_text(md, encoding="utf-8", newline="\n")
            exports["report.md"] = {"relative_path": "report.md", "sha256": _sha_file(p), "bytes": p.stat().st_size, "count": 1}
        if "csv" in formats:
            csv_dir = target_dir / "csv"
            csv_dir.mkdir(exist_ok=True)
            tables = {
                "timeline.csv": (report["canonical_state"]["intelligence"]["timeline"]["events"],
                                 ["timeline_event_id", "timestamp_utc", "timestamp_raw", "time_quality", "timezone", "hostname", "user_name", "record_type", "artifact_type", "event_id", "summary", "evidence_refs"]),
                "findings.csv": (report["canonical_state"]["findings"],
                                 ["finding_id", "status", "classification", "claim_scope", "severity", "confidence", "title", "evidence_refs", "independent_source_types", "evidence_gaps", "recommended_actions"]),
                "iocs.csv": (report["canonical_state"]["iocs"], ["type", "value", "attribution", "evidence_refs"]),
                "affected_hosts.csv": (report["canonical_state"]["affected_hosts"], ["hostname", "finding_ids", "basis", "evidence_refs"]),
                "affected_accounts.csv": (report["canonical_state"]["affected_accounts"], ["account", "hostname", "finding_ids", "basis", "evidence_refs"]),
                "evidence_inventory.csv": (report["canonical_state"]["evidence"]["items"],
                                           ["evidence_id", "name", "evidence_type", "host_id", "sha256", "size_bytes", "integrity_status"]),
                "cross_host_relationships.csv": (report["canonical_state"]["intelligence"]["cross_host"].get("relationships", []),
                                                  ["relationship_id", "confidence_class", "source_host", "target_host", "basis", "evidence_refs"]),
                "evidence_gaps.csv": (report["canonical_state"]["intelligence"]["evidence_gaps"],
                                      ["gap_id", "family", "gap_type", "negative_proof", "confidence", "rationale", "evidence_refs"]),
                "contradictions.csv": (report["canonical_state"]["intelligence"]["contradictions"],
                                       ["contradiction_id", "type", "detail", "status", "resolution", "evidence_refs"]),
                "mitre_mapping.csv": (report["canonical_state"]["mitre"],
                                      ["finding_id", "technique_id", "technique_name", "justification"]),
            }
            for name, (rows, fields) in tables.items():
                p = csv_dir / name
                self._export_csv(rows, fields, p)
                exports[f"csv/{name}"] = {"relative_path": f"csv/{name}", "sha256": _sha_file(p), "bytes": p.stat().st_size, "count": len(rows)}
        report["exports"] = exports
        if "json" in formats:
            p = target_dir / "report.json"
            p.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
            exports["report.json"] = {"relative_path": "report.json", "sha256": _sha_file(p), "bytes": p.stat().st_size, "count": 1}
        return exports

    # ---------------- public generation ----------------
    def generate(self, report_type="full_technical", *, title=None, subject=None, host=None, finding_id=None,
                 report_id=None, state="draft", formats=("json", "md", "csv"), redact=False,
                 redact_terms=None):
        if report_type not in REPORT_TYPES:
            raise Phase4IError("INVALID_REPORT_TYPE", f"Unsupported report type: {report_type}", 3)
        if report_type == "host_specific" and not host:
            raise Phase4IError("HOST_REQUIRED", "host_specific report requires host", 3)
        if report_type == "finding_specific" and not finding_id:
            raise Phase4IError("FINDING_REQUIRED", "finding_specific report requires finding_id", 3)
        if state not in ("draft", "reviewed", "finalized"):
            raise Phase4IError("INVALID_REPORT_STATE", "state must be draft, reviewed or finalized", 3)
        canonical = self.build_canonical_state()
        sections = self.build_sections(canonical, report_type, host=host, finding_id=finding_id)
        reg = self._load_registry()
        if report_id is None:
            report_id = "RPT5F-" + uuid.uuid4().hex[:10]
        info = reg["reports"].get(report_id)
        if info:
            revision = int(info.get("current_revision", 0)) + 1
            audit = info.get("audit", []) + [{"timestamp": now_iso(), "actor": self.actor,
                                               "action": "new_revision", "from_revision": info.get("current_revision"),
                                               "to_revision": revision, "previous_state": info.get("state"),
                                               "note": "Report regeneration preserves prior revisions; finalized reports are never overwritten."}]
        else:
            revision = 1
            audit = [{"timestamp": now_iso(), "actor": self.actor, "action": "report_created",
                      "revision": revision, "state": state, "report_type": report_type}]
        revision_dir = self.reports_root / report_id / f"r{revision:04d}"
        if revision_dir.exists():
            raise Phase4IError("REVISION_EXISTS", f"Revision directory already exists: {revision_dir}", 3)
        exec_summary = {
            "summary": (f"Synthetic demonstration case." if canonical.get("synthetic") else "") +
                       f" Case {self.case_id} includes {len(canonical['findings'])} recorded finding(s), "
                       f"{canonical['normalized_evidence'].get('total_records', 0)} indexed normalized record(s), "
                       f"{len(canonical['intelligence']['evidence_gaps'])} evidence gap(s), and "
                       f"{len(canonical['intelligence']['contradictions'])} contradiction(s).",
            "highlights": [
                f"Supported/confirmed findings: {sum(1 for f in canonical['findings'] if f['status'] in ('supported_finding','confirmed_finding'))}; hypotheses/observations: {sum(1 for f in canonical['findings'] if f['status'] in ('hypothesis','observation'))}.",
                f"Timeline events: {len(canonical['intelligence']['timeline']['events'])}; cross-host relationships: {len(canonical['intelligence']['cross_host'].get('relationships', []))}.",
                "No containment, remediation, live action or automatic confirmation was performed.",
            ],
        }
        report = {
            "schema": REPORT_SCHEMA, "schema_version": "1.0", "report_id": report_id, "revision": revision,
            "report_type": report_type, "state": state, "case_id": self.case_id,
            "title": title or (f"{report_type.replace('_', ' ').title()} — {self.case_id}"),
            "generated_at": now_iso(), "generated_by": self.actor, "synthetic": canonical.get("synthetic", False),
            "redacted": False, "subject": {"host": host, "finding_id": finding_id},
            "metadata": {"case_metadata": canonical["case_metadata"], "report_type": report_type,
                         "revision": revision, "state": state,
                         "timezone_convention": "UTC normalized where available; raw timestamps and time quality preserved",
                         "synthetic": canonical.get("synthetic", False)},
            "executive_summary": exec_summary,
            "sections": sections,
            "canonical_state": canonical,
            "limitations": canonical["limitations"],
            "recommendations": canonical["recommendations"],
            "exports": {},
        }
        target_dir = revision_dir
        exports = self.export_files(report, target_dir, formats=formats)
        # Verify draft using structural verifier before recording.
        from .verify import verify_report as _verify
        ver = _verify(report, root=self.root, case_id=self.case_id)
        report["verification_summary"] = ver["summary"]
        report["verification_results"] = ver["checks"]
        exports = self.export_files(report, target_dir, formats=formats)
        # Write verification artifact.
        ver_path = target_dir / "verification.json"
        ver_path.write_text(json.dumps(ver, indent=2) + "\n", encoding="utf-8")
        audit.append({"timestamp": now_iso(), "actor": self.actor, "action": "generated",
                      "revision": revision, "state": state, "report_type": report_type,
                      "report_sha256": _sha_file(target_dir / "report.json"),
                      "verification_passed": ver["passed"]})
        reg["reports"][report_id] = {
            "report_id": report_id, "case_id": self.case_id, "report_type": report_type, "title": report["title"],
            "current_revision": revision, "state": state, "last_generated_at": report["generated_at"],
            "revisions": (info.get("revisions", []) if info else []) + [{
                "revision": revision, "state": state, "generated_at": report["generated_at"],
                "directory": str(revision_dir.relative_to(self.reports_root)), "actor": self.actor,
                "report_sha256": _sha_file(target_dir / "report.json"),
            }], "audit": audit,
        }
        self._save_registry(reg)
        result = {
            "report_id": report_id, "revision": revision, "state": state, "report_type": report_type,
            "case_id": self.case_id, "directory": str(target_dir), "files": exports,
            "verification": ver["summary"], "verification_passed": ver["passed"],
            "synthetic": bool(canonical.get("synthetic")),
        }
        if redact:
            red_report = redact_report_copy(report, terms=redact_terms)
            red_dir = self.reports_root / report_id / f"r{revision:04d}-redacted"
            if red_dir.exists():
                raise Phase4IError("REVISION_EXISTS", f"Redacted revision directory exists: {red_dir}", 3)
            red_exports = self.export_files(red_report, red_dir, formats=formats)
            red_ver = _verify(red_report, root=None, case_id=self.case_id)
            (red_dir / "verification.json").write_text(json.dumps(red_ver, indent=2) + "\n", encoding="utf-8")
            result["redacted_copy"] = {"directory": str(red_dir), "files": red_exports,
                                       "verification_passed": red_ver["passed"],
                                       "note": "Original internal report preserved unchanged; redacted copy separately generated."}
        self.api.close()
        return result

    def load_report(self, report_id, revision=None):
        reg = self._load_registry()
        info = reg["reports"].get(report_id)
        if not info:
            raise Phase4IError("REPORT_NOT_FOUND", f"Unknown report: {report_id}", 3)
        rev = int(revision or info["current_revision"])
        p = self.reports_root / report_id / f"r{rev:04d}" / "report.json"
        if not p.is_file():
            raise Phase4IError("REPORT_NOT_FOUND", f"Revision not found: {report_id} r{rev}", 3)
        return read_json_file(p)


def key_refs_for(canonical):
    return sorted({r for f in canonical["findings"] for r in f.get("evidence_refs", [])})


def redact_report_copy(report, terms=None, redact_paths=True):
    """Return a sanitized deep copy; never modify the original internal report."""
    copy_obj = copy.deepcopy(report)
    terms = [str(t) for t in (terms or []) if str(t)]
    path_fields = {"source_path", "storage_path", "source_relative_path", "source_absolute_path", "output_path",
                   "absolute_path", "source_locator", "prompt", "response_text"}
    def walk(v, key=None):
        if isinstance(v, dict):
            out = {}
            for k, val in v.items():
                if redact_paths and k in path_fields and val not in (None, ""):
                    out[k] = "[REDACTED_PATH]"
                elif k in ("source_sha256", "sha256", "evidence_refs", "finding_id", "report_id", "case_id",
                           "conclusion_id", "ref_id", "kind", "record_id", "ingestion_id", "timestamp_utc"):
                    out[k] = val
                else:
                    out[k] = walk(val, k)
            return out
        if isinstance(v, list):
            return [walk(x, key) for x in v]
        if isinstance(v, str):
            s = v
            for t in terms:
                if t:
                    s = s.replace(t, "[REDACTED]")
            if redact_paths and key in path_fields:
                return "[REDACTED_PATH]"
            return s
        return v
    copy_obj = walk(copy_obj)
    copy_obj["redacted"] = True
    copy_obj.setdefault("metadata", {})["redacted_copy"] = True
    copy_obj.setdefault("metadata", {})["original_report_id"] = report.get("report_id")
    copy_obj.setdefault("metadata", {})["original_revision"] = report.get("revision")
    copy_obj["limitations"] = list(copy_obj.get("limitations", [])) + [
        "This is a redacted copy. Some paths/sensitive values were sanitized for external distribution; original internal report remains authoritative."]
    copy_obj.pop("verification_results", None)
    return copy_obj
