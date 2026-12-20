from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from collections import Counter
from pathlib import Path

from correlation.common import (SKILL_ROOT, Phase4IError, case_context, load_case_metadata, load_custody,
                                load_evidence_map, load_hosts, load_investigations, make_id, now_iso, open_ro,
                                read_json_file, subdir_inside, write_json_file)
from correlation.engine import build_correlation
from correlation.timeline import build_timeline, query_timeline
from reporting.findings import load_store as load_findings_store, _summary as findings_summary

TEMPLATE_PATH = SKILL_ROOT / "templates" / "reports" / "dfir-investigation-report.md"
IOC_TYPES = {"hash_sha256", "hash_md5", "hash_sha1", "ip", "domain", "url"}


def _csv_safe(value):
    """Neutralize spreadsheet formulas while preserving evidence text."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _md_data_safe(value):
    """Keep evidence text inert when inserted into the report template."""
    return str(value if value is not None else "").replace("{{", "&#123;&#123;")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_execution_jobs(case_dir: Path) -> list[dict]:
    jobs = []
    runs = case_dir / "execution" / "runs"
    if runs.is_dir():
        for jp in sorted(runs.glob("R-*/job.json")):
            try:
                job = read_json_file(jp)
            except Exception:
                continue
            jobs.append({
                "run_id": job.get("run_id"), "case_job_id": job.get("case_job_id"),
                "case_id": job.get("case_id"), "host_id": job.get("host_id"),
                "evidence_ids": job.get("evidence_ids", []), "tool_id": job.get("tool_id"),
                "tool_version": job.get("tool_version"), "status": job.get("status"), "phase": job.get("phase"),
                "started_at": job.get("started_at"), "finished_at": job.get("finished_at"),
                "exit_code": job.get("exit_code"), "output_count": len(job.get("outputs", []) or []),
                "request_options": (job.get("request") or {}).get("options", {}),
                "outputs": [{"relative_path": o.get("relative_path"), "size_bytes": o.get("size_bytes"),
                             "sha256": o.get("sha256"), "kind": o.get("kind")} for o in (job.get("outputs") or [])],
            })
    return jobs


def _load_ingestions(case_dir: Path, case_id: str) -> list[dict]:
    db = case_dir / "parsed" / "case.sqlite3"
    if not db.is_file():
        return []
    conn = open_ro(db, case_id)
    try:
        out = []
        for row in conn.execute("SELECT * FROM ingestions ORDER BY ended_at, ingestion_id"):
            d = dict(row)
            d["metadata"] = json.loads(d.pop("metadata_json", "{}") or "{}")
            srcs = [dict(s) for s in conn.execute("SELECT relative_path, sha256, size_bytes, format, parser_role, status FROM source_outputs WHERE ingestion_id=? ORDER BY relative_path", (d["ingestion_id"],))]
            d["source_outputs"] = srcs
            out.append(d)
        return out
    finally:
        conn.close()


def _collect_iocs(correlation: dict, limit: int = 500) -> dict:
    iocs = []
    for ent in correlation.get("entities", {}).get("items", []):
        if ent.get("entity_type") in IOC_TYPES:
            iocs.append({"type": ent["entity_type"], "value": ent["value_normalized"],
                         "occurrence_count": ent.get("occurrence_count", 0),
                         "record_count": len(ent.get("record_ids", [])),
                         "record_ids_sample": ent.get("record_ids", [])[:10],
                         "evidence_group_ids": ent.get("evidence_group_ids", []),
                         "artifact_families": ent.get("artifact_families", []),
                         "attribution": "observed_indicator_only; not proof of maliciousness"})
    iocs.sort(key=lambda x: (-x["occurrence_count"], x["type"], x["value"]))
    total = len(iocs)
    return {"total_indicators": total, "included_indicators": len(iocs[:limit]), "truncated": total > limit,
            "items": iocs[:limit], "note": "Indicators are observed values from normalized records; no maliciousness verdict is assigned."}


def _collect_manual_requirements(investigations: list[dict]) -> list[dict]:
    items = []
    seen = set()
    for inv in investigations:
        inv_id = inv.get("investigation_id")
        playbook = inv.get("playbook_id")
        for rec in inv.get("manual_recommendations", []):
            tool = rec.get("tool_id")
            key = (inv_id, "manual", tool)
            if key in seen:
                continue
            seen.add(key)
            items.append({"investigation_id": inv_id, "playbook_id": playbook, "source_kind": "workflow_manual_recommendation",
                          "tool_id": tool, "tool_name": rec.get("name"), "note": rec.get("note"),
                          "evidence_to_open": rec.get("evidence_to_open"), "reason": rec.get("reason"),
                          "status": rec.get("status", "pending_manual")})
        for step in inv.get("steps", []):
            if step.get("kind") == "manual":
                key = (inv_id, "manual", step.get("manual_tool_id"))
                if key in seen:
                    continue
                seen.add(key)
                items.append({"investigation_id": inv_id, "playbook_id": playbook, "source_kind": "workflow_manual_step",
                              "step_id": step.get("id"), "tool_id": step.get("manual_tool_id"),
                              "note": step.get("note") or step.get("title"), "status": step.get("status", "pending")})
    return items


def _collect_gaps(correlation: dict, findings: list[dict], timeline_summary: dict) -> list[dict]:
    gaps = []
    for g in correlation.get("evidence_gaps", []):
        gaps.append({"source": "correlation", "id": g.get("gap_id"), "scope": g.get("scope"),
                     "family": g.get("family"), "status": g.get("status"), "note": g.get("note")})
    for f in findings:
        for i, gap in enumerate(f.get("evidence_gaps", [])):
            gaps.append({"source": f"finding:{f.get('finding_id')}", "id": f"{f.get('finding_id')}-G{i+1}",
                         "scope": "finding", "family": None, "status": "recorded_evidence_gap", "note": gap})
        for i, lim in enumerate(f.get("limitations", [])):
            gaps.append({"source": f"finding:{f.get('finding_id')}", "id": f"{f.get('finding_id')}-L{i+1}",
                         "scope": "finding_limitation", "family": None, "status": "analysis_limitation", "note": lim})
    if timeline_summary.get("untimed_count", 0) or timeline_summary.get("clock_discrepancy_count", 0):
        gaps.append({"source": "timeline", "id": "TIMELINE-UNTIMED", "scope": "timeline",
                     "family": None, "status": "uncertain_timestamps_present",
                     "note": f"Timeline has {timeline_summary.get('untimed_count', 0)} events without a safe UTC instant (unknown timezone/time quality) and {timeline_summary.get('clock_discrepancy_count', 0)} clock-discrepancy groups; exact cross-host ordering requires clock/skew assessment (TS-006/TS-010)."})
    for u in correlation.get("unsupported_correlations", []):
        gaps.append({"source": "correlation_capability", "id": u.get("capability"), "scope": "capability", "family": None,
                     "status": u.get("status"), "note": f"Unsupported correlation capability: {u.get('capability')}."})
    return gaps


def _md_table(headers: list[str], rows: list[list]) -> str:
    def esc(v):
        return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(esc(x) for x in row) + " |")
    return "\n".join(lines)


def generate_report(root, case_id: str, actor: str = "dfir_report", *, title: str | None = None,
                    formats: list[str] | None = None, out_dir: str | None = None,
                    timeline_limit: int = 200, timeline_csv_limit: int = 1000, findings_limit: int = 200,
                    rebuild: bool = False) -> dict:
    formats = formats or ["md", "json", "csv"]
    invalid = [f for f in formats if f not in ("md", "json", "csv")]
    if invalid:
        raise Phase4IError("INVALID_FORMAT", f"Unsupported report format(s): {invalid}")
    if not 1 <= timeline_limit <= 1000 or not 1 <= timeline_csv_limit <= 1000 or not 1 <= findings_limit <= 1000:
        raise Phase4IError("INVALID_LIMIT", "Timeline/report/findings limits must be 1..1000")
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    meta = load_case_metadata(case_dir)
    evidence_map = load_evidence_map(case_dir)
    hosts = load_hosts(case_dir)
    custody = load_custody(case_dir)
    investigations = load_investigations(case_dir)
    # Ensure timeline/correlation exist (or rebuild on request)
    timeline_db = case_dir / "timeline" / "timeline.sqlite3"
    corr_path = case_dir / "correlation" / "correlation.json"
    if rebuild or not timeline_db.is_file():
        build_timeline(root, case_id, actor=actor)
    if rebuild or not corr_path.is_file():
        build_correlation(root, case_id, actor=actor)
    timeline_summary = read_json_file(case_dir / "timeline" / "timeline-summary.json") if (case_dir / "timeline" / "timeline-summary.json").is_file() else build_timeline(root, case_id, actor=actor)
    correlation = read_json_file(corr_path)
    findings_store = load_findings_store(case_dir, case_id)
    findings = findings_store.get("findings", [])
    jobs = _load_execution_jobs(case_dir)
    ingestions = _load_ingestions(case_dir, case_id)
    timeline_result = query_timeline(root, case_id, limit=timeline_limit, include_untimed=True)
    significant_result = query_timeline(root, case_id, limit=min(100, timeline_limit), significant_only=True, include_untimed=False)
    iocs = _collect_iocs(correlation)
    manual_requirements = _collect_manual_requirements(investigations)
    gaps = _collect_gaps(correlation, findings, timeline_summary)
    report_id = make_id("RPT-", 6)

    # Affected assets only from supported/confirmed findings, clearly separated from host inventory.
    affected_hosts = {}
    affected_evidence = set()
    for f in findings:
        if f.get("status") not in ("supported_finding", "confirmed_finding"):
            continue
        for d in f.get("supporting_record_details", []):
            if d.get("hostname"):
                affected_hosts.setdefault(d["hostname"], set()).add(f["finding_id"])
            for eid in d.get("evidence_ids", []):
                affected_evidence.add(eid)
    affected_assets = [{"hostname": h, "finding_ids": sorted(fids), "basis": "supporting records of supported/confirmed findings"}
                       for h, fids in sorted(affected_hosts.items())]
    mitre = []
    for f in findings:
        for m in f.get("mitre_mappings", []):
            mitre.append({"finding_id": f["finding_id"], "technique_id": m.get("technique_id"),
                          "technique_name": m.get("technique_name"), "justification": m.get("justification")})
    recommendations = []
    for f in findings:
        for a in f.get("recommended_actions", []):
            recommendations.append({"source": f"finding:{f['finding_id']}", "action": a})
    for g in gaps:
        if g.get("scope") in ("capability", "case_artifact_family") and g.get("status") in ("not_present_in_normalized_dataset", "unsupported_unvalidated", "unsupported_manual", "unsupported_no_adapter"):
            recommendations.append({"source": f"gap:{g.get('id')}", "action": f"Review/obtain offline evidence for {g.get('family') or g.get('scope')} if relevant to the investigation question; absence is a coverage gap, not negative evidence."})

    exec_summary = {
        "case_title": meta.get("title"), "report_id": report_id,
        "authorization_basis": meta.get("authorization_basis"), "scope": meta.get("scope"),
        "evidence_count": len(evidence_map), "normalized_record_count": correlation.get("inputs", {}).get("record_count"),
        "ingestion_count": len(ingestions), "execution_run_count": len(jobs),
        "timeline_event_count": timeline_summary.get("event_count"), "timeline_untimed_count": timeline_summary.get("untimed_count"),
        "correlation": {"entity_count": correlation.get("entities", {}).get("count"),
                        "relationship_count": len(correlation.get("relationships", [])),
                        "relationship_counts": correlation.get("relationship_counts", {}),
                        "contradiction_count": len(correlation.get("contradictions", [])),
                        "host_pivot_count": len(correlation.get("host_pivots", [])),
                        "duplicate_source_group_count": len(correlation.get("evidence_independence", {}).get("duplicate_source_groups", []))},
        "findings_summary": findings_summary(findings),
        "statement": "This report is generated only from registered evidence, normalized records, execution/ingestion provenance, timeline events, correlation relationships and analyst-authored findings. It does not assert compromise, attribution or impact without applicable findings and evidence.",
    }
    scope_section = {
        "case_id": case_id, "case_title": meta.get("title"), "description": meta.get("description"),
        "scope": meta.get("scope"), "authorization_basis": meta.get("authorization_basis"),
        "requester": meta.get("requester"), "case_status": meta.get("status"), "tags": meta.get("tags", []),
        "objectives": [inv.get("objective") for inv in investigations if inv.get("objective")],
        "investigations": [{"investigation_id": inv.get("investigation_id"), "playbook_id": inv.get("playbook_id"),
                            "status": inv.get("status"), "objective": inv.get("objective"),
                            "parent_investigation_id": inv.get("parent_investigation_id"),
                            "pivot_reason": inv.get("pivot_reason")} for inv in investigations],
        "hosts": [{"host_id": h.get("host_id"), "hostname": h.get("hostname"), "os": h.get("os"),
                   "role": h.get("role"), "ip": h.get("ip")} for h in hosts.values()],
    }
    evidence_inventory = {
        "evidence_count": len(evidence_map),
        "items": [{"evidence_id": e.get("evidence_id"), "name": e.get("name"), "evidence_type": e.get("evidence_type"),
                   "host_id": e.get("host_id"), "sha256": e.get("sha256"), "size_bytes": e.get("size_bytes"),
                   "source_path": e.get("source_path"), "storage_path": e.get("storage_path"),
                   "integrity_status": e.get("integrity_status"), "duplicate_of": e.get("duplicate_of"),
                   "derived_from": e.get("derived_from"), "notes": e.get("notes")}
                  for _, e in sorted(evidence_map.items())],
        "custody_event_count": len(custody),
        "chain_of_custody": custody[:500],
        "chain_of_custody_truncated": len(custody) > 500,
    }
    methodology = {
        "phases": ["evidence registration/preservation", "validated tool execution", "hash-verified parsing/normalization",
                   "bounded SQLite queries", "observed-record timeline reconstruction", "entity/relationship correlation",
                   "analyst findings and promotion rules", "report generation"],
        "reasoning_rules": ["RR-001", "RR-004", "RR-007", "RR-010", "RR-011", "RR-012", "RR-014", "RR-015", "RR-016", "RR-018", "RR-020", "RR-022", "RR-023", "RR-024"],
        "timestamp_rules": ["TS-001", "TS-002", "TS-003", "TS-004", "TS-006", "TS-007", "TS-008", "TS-010", "TS-011", "TS-012"],
        "normalized_db": "cases/<case_id>/parsed/case.sqlite3 (read-only for reporting/correlation)",
        "timeline": {"timeline_db": "cases/<case_id>/timeline/timeline.sqlite3", "event_count": timeline_summary.get("event_count"),
                     "timed_count": timeline_summary.get("timed_count"), "untimed_count": timeline_summary.get("untimed_count"),
                     "time_quality_counts": timeline_summary.get("time_quality_counts"),
                     "clock_discrepancy_count": timeline_summary.get("clock_discrepancy_count")},
        "correlation": {"rules": correlation.get("rules", {}), "options": correlation.get("options", {}),
                        "evidence_independence_note": "Multiple tools parsing the same underlying evidence are duplicate-source derivatives, not independent corroboration (RR-007)."},
        "parser_status": "normalization registry: 34 fixture_validated, 0 parser_defined, 1 unsupported_opaque (RLA); Plaso raw storage opaque/psort JSONL normalized; derived artifacts preserve provenance",
        "synthetic_or_public_data_notice": "Only registered evidence stated in the evidence inventory was used; validation cases use synthetic/public non-sensitive fixtures.",
    }
    timeline_section = {
        "totals": {"event_count": timeline_summary.get("event_count"), "timed_count": timeline_summary.get("timed_count"),
                   "untimed_count": timeline_summary.get("untimed_count"), "significant_count": timeline_summary.get("significant_count"),
                   "clock_discrepancy_count": timeline_summary.get("clock_discrepancy_count")},
        "included_events": timeline_result["count"], "total_matching_for_query": timeline_result["total_matching"],
        "truncated": timeline_result["count"] < timeline_result["total_matching"],
        "event_origin": "observed_record (inferred relationships are in attack_reconstruction, not timeline events)",
        "uncertain_timestamp_events": [e["timeline_event_id"] for e in timeline_result["events"] if e.get("timestamp_uncertain")],
        "clock_discrepancies": timeline_summary.get("clock_discrepancies", []),
        "events": timeline_result["events"],
        "significant_events": significant_result["events"],
        "annotations": [a for e in timeline_result["events"] for a in (e.get("annotations") or [])],
    }
    technical_findings = {"summary": findings_summary(findings), "included_findings": len(findings[:findings_limit]),
                          "total_findings": len(findings), "findings": findings[:findings_limit],
                          "note": "Status/confidence are separate. Observations and hypotheses are not confirmed compromise; confirmed findings require documented analyst review and corroboration/deterministic criteria."}
    attack_reconstruction = {
        "status": "inferred_relationships_only; not a proven causal chain",
        "relationship_count": len(correlation.get("relationships", [])),
        "relationship_counts": correlation.get("relationship_counts", {}),
        "relationships": correlation.get("relationships", [])[:200],
        "relationships_truncated": len(correlation.get("relationships", [])) > 200,
        "logical_links": correlation.get("logical_links", []),
        "host_pivots": correlation.get("host_pivots", [])[:100],
        "contradictions": correlation.get("contradictions", []),
        "statement": "Relationships are supporting observations or inferences with explicit confidence and limitations; no end-to-end attack chain, compromise or causation is asserted without independent corroboration.",
    }
    ioc_section = iocs
    impact_section = {
        "affected_assets": affected_assets,
        "affected_evidence_ids": sorted(affected_evidence),
        "host_inventory": [{"host_id": h.get("host_id"), "hostname": h.get("hostname")} for h in hosts.values()],
        "statement": "Affected assets are listed only when referenced by supporting records of supported/confirmed findings; hypothesis-only host references are excluded. No impact is inferred without findings.",
    }
    mitre_section = {"mappings": mitre, "note": "ATT&CK mappings are included only when explicitly recorded on findings with justification; no automatic mapping is generated."}
    manual_section = {"pending_count": len(manual_requirements), "items": manual_requirements,
                      "statement": "Manual recommendations are pending analyst work, not completed analysis and not executed by automation."}
    gaps_section = {"evidence_gaps": gaps, "unsupported_correlations": correlation.get("unsupported_correlations", []),
                    "contradictions": correlation.get("contradictions", []),
                    "limitations": ["No real/customer evidence was processed in validation reports unless explicitly registered by the case.",
                                    "Temporal/shared-entity relationships are not causal proof; clock skew and timezone uncertainty limit ordering.",
                                    "Memory/disk-image/cloud correlations remain unsupported where no validated adapter exists."]}
    provenance = {
        "tool_execution_count": len(jobs), "jobs": jobs[:300], "jobs_truncated": len(jobs) > 300,
        "ingestion_count": len(ingestions), "ingestions": ingestions[:300], "ingestions_truncated": len(ingestions) > 300,
        "source_outputs_count": sum(len(x.get("source_outputs", [])) for x in ingestions),
    }
    report_json = {
        "schema": "windows-dfir-phase4i-report.v1", "report_id": report_id, "case_id": case_id,
        "title": title or meta.get("title") or f"DFIR Investigation Report — {case_id}",
        "generated_at": now_iso(), "generated_by": actor,
        "claim_boundaries": {"observed_records": "timeline/evidence/provenance", "detection_results": "explicit evidence_status",
                             "interpretations_and_inferences": "attack_reconstruction relationships with limitations",
                             "hypotheses": "findings status=hypothesis", "supported_findings": "findings status=supported_finding",
                             "confirmed_findings": "findings status=confirmed_finding with analyst review"},
        "sections": {
            "executive_summary": exec_summary,
            "scope_and_objectives": scope_section,
            "evidence_inventory_and_custody": evidence_inventory,
            "methodology": methodology,
            "incident_timeline": timeline_section,
            "technical_findings": technical_findings,
            "attack_reconstruction": attack_reconstruction,
            "indicators_of_compromise": ioc_section,
            "impact_and_affected_assets": impact_section,
            "mitre_attack": mitre_section,
            "recommendations": {"items": recommendations, "count": len(recommendations)},
            "manual_investigation_requirements": manual_section,
            "evidence_gaps_and_limitations": gaps_section,
            "tool_execution_and_provenance": provenance,
        },
        "exports": {},
    }

    # output dir inside case reports/
    reports_root = subdir_inside(case_dir, "reports")
    if out_dir:
        target_dir = Path(out_dir)
        try:
            target_dir.resolve(strict=False).relative_to(reports_root.resolve())
        except ValueError as exc:
            raise Phase4IError("OUTPUT_PATH_ESCAPE", "Report output dir must be inside case reports/ directory", 3) from exc
    else:
        target_dir = reports_root / report_id
    target_dir.mkdir(parents=True, exist_ok=True)
    csv_dir = target_dir / "csv"
    csv_dir.mkdir(exist_ok=True)
    exports = {}

    def write_export(path: Path, content: str, count: int):
        path.write_text(content, encoding="utf-8", newline="\n")
        exports[path.name] = {"relative_path": path.relative_to(target_dir).as_posix(), "count": count,
                              "bytes": path.stat().st_size, "sha256": _sha(path)}

    if "csv" in formats:
        # timeline.csv (bounded)
        tl = query_timeline(root, case_id, limit=timeline_csv_limit, include_untimed=True)
        fields = ["timeline_event_id", "timestamp_utc", "timestamp_raw", "time_quality", "timestamp_uncertain",
                  "hostname", "user_name", "sid", "record_type", "record_subtype", "artifact_type", "event_id",
                  "evidence_status", "source_tool", "record_id", "ingestion_id", "evidence_ids", "path_raw", "url", "domain",
                  "summary", "significant", "significant_reason", "clock_conflict"]
        buf = io.StringIO(); w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore"); w.writeheader()
        for ev in tl["events"]:
            row = {k: _csv_safe(v) for k, v in dict(ev).items()}; row["evidence_ids"] = _csv_safe(";".join(ev.get("evidence_ids") or [])); w.writerow(row)
        write_export(csv_dir / "timeline.csv", buf.getvalue(), tl["count"])
        report_json["timeline_csv_exported_count"] = tl["count"]
        report_json["timeline_csv_total_matching"] = tl["total_matching"]
        # findings.csv
        fbuf = io.StringIO()
        ffields = ["finding_id", "status", "title", "claim_scope", "severity", "confidence", "record_count",
                   "independent_source_type_count", "supporting_record_refs", "supporting_evidence_ids", "alternatives",
                   "evidence_gaps", "mitre_ids", "recommended_actions"]
        fw = csv.DictWriter(fbuf, fieldnames=ffields, extrasaction="ignore"); fw.writeheader()
        for f in findings:
            row = dict(f)
            row["supporting_record_refs"] = ";".join(f.get("supporting_record_refs", []))
            row["supporting_evidence_ids"] = ";".join(f.get("supporting_evidence_ids", []))
            row["alternatives"] = " | ".join(str(x) for x in f.get("alternatives", []))
            row["evidence_gaps"] = " | ".join(str(x) for x in f.get("evidence_gaps", []))
            row["mitre_ids"] = ";".join(str(m.get("technique_id")) for m in f.get("mitre_mappings", []))
            row["recommended_actions"] = " | ".join(str(x) for x in f.get("recommended_actions", []))
            fw.writerow({k: _csv_safe(v) for k, v in row.items()})
        write_export(csv_dir / "findings.csv", fbuf.getvalue(), len(findings))
        # iocs.csv
        ibuf = io.StringIO(); iw = csv.writer(ibuf); iw.writerow(["type", "value", "occurrence_count", "record_count", "record_ids_sample"])
        for x in iocs["items"]:
            iw.writerow([_csv_safe(x["type"]), _csv_safe(x["value"]), x["occurrence_count"], x["record_count"], _csv_safe(";".join(x["record_ids_sample"]))])
        write_export(csv_dir / "iocs.csv", ibuf.getvalue(), len(iocs["items"]))
        # evidence.csv
        ebuf = io.StringIO(); ew = csv.writer(ebuf); ew.writerow(["evidence_id", "name", "evidence_type", "host_id", "sha256", "size_bytes", "integrity_status"])
        for e in evidence_inventory["items"]:
            ew.writerow([_csv_safe(e["evidence_id"]), _csv_safe(e["name"]), _csv_safe(e["evidence_type"]), _csv_safe(e["host_id"]), e["sha256"], e["size_bytes"], _csv_safe(e["integrity_status"])])
        write_export(csv_dir / "evidence.csv", ebuf.getvalue(), len(evidence_inventory["items"]))
        # relationships.csv
        rbuf = io.StringIO(); rw = csv.writer(rbuf); rw.writerow(["relationship_id", "relationship_type", "status", "confidence", "supporting_record_ids", "independent_source_types", "basis", "causation_claimed"])
        for r in correlation.get("relationships", [])[:200]:
            rw.writerow([r["relationship_id"], r["relationship_type"], r["status"], r["confidence"],
                         ";".join(r.get("corroboration", {}).get("supporting_record_ids", [])),
                         ";".join(r.get("independent_source_types", [])), _csv_safe(r.get("basis")), r.get("causation_claimed")])
        write_export(csv_dir / "relationships.csv", rbuf.getvalue(), min(len(correlation.get("relationships", [])), 200))
        # executions.csv & ingestions.csv
        xbuf = io.StringIO(); xw = csv.writer(xbuf); xw.writerow(["run_id", "case_job_id", "tool_id", "tool_version", "status", "phase", "evidence_ids", "exit_code", "output_count"])
        for j in jobs:
            xw.writerow([j["run_id"], j["case_job_id"], j["tool_id"], j["tool_version"], j["status"], j["phase"], ";".join(j["evidence_ids"]), j["exit_code"], j["output_count"]])
        write_export(csv_dir / "executions.csv", xbuf.getvalue(), len(jobs))
        nbuf = io.StringIO(); nw = csv.writer(nbuf); nw.writerow(["ingestion_id", "run_id", "tool_id", "parser_id", "parser_version", "status", "record_count", "rejected_count", "warning_count"])
        for i in ingestions:
            nw.writerow([i["ingestion_id"], i["run_id"], i["tool_id"], i["parser_id"], i["parser_version"], i["status"], i["record_count"], i["rejected_count"], i["warning_count"]])
        write_export(csv_dir / "ingestions.csv", nbuf.getvalue(), len(ingestions))
    report_json["exports"] = exports

    # Markdown sections
    ev_rows = [[e["evidence_id"], e["name"], e["evidence_type"], e["host_id"], (e["sha256"] or "")[:16] + "…", e["integrity_status"]] for e in evidence_inventory["items"]]
    custody_rows = [[c.get("timestamp") or c.get("created_at"), c.get("actor"), c.get("action") or c.get("event"), c.get("evidence_id"), c.get("details")] for c in custody[:100]]
    tl_rows = [[e["timeline_event_id"], e["timestamp_utc"] or "(untimed)", e["timestamp_raw"], e["time_quality"], e.get("hostname"), e.get("artifact_type"), e.get("event_id"), e.get("evidence_status"), e.get("summary")] for e in timeline_section["events"][:100]]
    f_rows = [[f["finding_id"], f["status"], f["claim_scope"], f["severity"], f["confidence"], f["title"]] for f in technical_findings["findings"]]
    f_detail_lines = []
    for f in technical_findings["findings"]:
        f_detail_lines += [f"### {f['finding_id']} — {f['title']}",
                           f"- **Status:** `{f['status']}`; **Claim scope:** `{f['claim_scope']}`; **Severity:** `{f['severity']}`; **Confidence:** `{f['confidence']}`",
                           f"- **Description:** {f['description']}",
                           f"- **Supporting records:** {', '.join(f.get('supporting_record_refs', [])) or 'none'}",
                           f"- **Supporting evidence IDs:** {', '.join(f.get('supporting_evidence_ids', [])) or 'none'}",
                           f"- **Independent source types:** {', '.join(f.get('independent_source_types', [])) or 'none'} (groups: {f.get('independent_evidence_groups', 0)})",
                           f"- **Confidence dimensions:** `{json.dumps(f.get('confidence_dimensions', {}), sort_keys=True)}`; factors: {', '.join(f.get('confidence_factors', []))}",
                           f"- **Alternatives:** {'; '.join(str(x) for x in f.get('alternatives', [])) or 'none recorded'}",
                           f"- **Evidence gaps / limitations:** {'; '.join(str(x) for x in f.get('evidence_gaps', []) + f.get('limitations', [])) or 'none recorded'}",
                           f"- **Contradictory record refs / unresolved contradictions:** {', '.join(f.get('contradictory_record_refs', [])) or 'none'}; {', '.join(f.get('unresolved_contradiction_ids', [])) or 'none'}",
                           f"- **ATT&CK mappings:** {', '.join(str(m.get('technique_id')) + (' (' + str(m.get('technique_name')) + ')' if m.get('technique_name') else '') for m in f.get('mitre_mappings', [])) or 'none recorded'}",
                           f"- **Recommended actions:** {'; '.join(str(x) for x in f.get('recommended_actions', [])) or 'none recorded'}", ""]
    rel_rows = [[r["relationship_type"], r["confidence"], r["status"], (r.get("basis") or "")[:120], ", ".join(r.get("corroboration", {}).get("supporting_record_ids", []))] for r in attack_reconstruction["relationships"][:60]]
    ioc_rows = [[x["type"], x["value"][:100], x["occurrence_count"], x["record_count"]] for x in iocs["items"][:100]]
    impact_lines = ([f"- Host `{a['hostname']}` — referenced by findings {', '.join(a['finding_ids'])}" for a in affected_assets] or ["- No supported/confirmed finding references an affected asset."])
    mitre_rows = [[m["finding_id"], m.get("technique_id"), m.get("technique_name"), m.get("justification")] for m in mitre]
    rec_lines = ([f"- {r['action']} _(source: {r['source']})_" for r in recommendations] or ["- No recommendations recorded."])
    manual_lines = ([f"- **{m.get('tool_name') or m.get('tool_id')}** (`{m.get('tool_id')}`) — investigation `{m.get('investigation_id')}` playbook `{m.get('playbook_id')}` status `{m.get('status')}`: {m.get('note') or ''} {m.get('reason') or ''}" for m in manual_requirements] or ["- No pending manual recommendations recorded in investigations."])
    gap_lines = ([f"- **{g.get('id')}** (`{g.get('scope')}` / {g.get('family')}) — {g.get('status')}: {g.get('note')}" for g in gaps] or ["- No evidence gaps recorded."])
    job_rows = [[j["run_id"], j["case_job_id"], j["tool_id"], j["status"], j["phase"], ", ".join(j["evidence_ids"]), j["output_count"]] for j in jobs[:100]]
    ing_rows = [[i["ingestion_id"], i["run_id"], i["tool_id"], i["parser_id"], i["status"], i["record_count"], i["rejected_count"], i["warning_count"]] for i in ingestions[:100]]
    md_sections = {
        "report_id": report_id, "case_id": case_id, "title": report_json["title"],
        "generated_at": report_json["generated_at"], "generated_by": actor,
        "executive_summary": "\n".join([
            f"- **Case:** {meta.get('title')} (`{case_id}`); **scope:** {meta.get('scope')}; **authorization:** {meta.get('authorization_basis')}.",
            f"- **Evidence:** {len(evidence_map)} registered evidence items; **normalized records:** {correlation.get('inputs', {}).get('record_count')}; **ingestions:** {len(ingestions)}; **execution runs:** {len(jobs)}.",
            f"- **Timeline:** {timeline_summary.get('event_count')} observed-record events ({timeline_summary.get('timed_count')} timed, {timeline_summary.get('untimed_count')} untimed; {len(timeline_summary.get('clock_discrepancies', []))} clock-discrepancy group(s)).",
            f"- **Correlation:** {correlation.get('entities', {}).get('count')} entities; {len(correlation.get('relationships', []))} relationships; {len(correlation.get('host_pivots', []))} cross-host pivots; {len(correlation.get('contradictions', []))} contradiction(s). Relationships are non-causal.",
            f"- **Findings:** {findings_summary(findings)}.",
            "- **Interpretation boundary:** This report separates observed records, detection results, analyst observations, hypotheses, supported findings and confirmed findings. No compromise, attribution or impact conclusion is invented.",
        ]),
        "scope_and_objectives": "\n".join([
            f"- **Case ID:** `{case_id}`", f"- **Title:** {meta.get('title')}", f"- **Description:** {meta.get('description') or '—'}",
            f"- **Scope:** {meta.get('scope') or '—'}", f"- **Authorization basis:** {meta.get('authorization_basis') or '—'}",
            f"- **Requester:** {meta.get('requester') or '—'}", f"- **Status:** {meta.get('status')}",
            "- **Investigation objectives:** " + ("; ".join(scope_section["objectives"]) if scope_section["objectives"] else "none recorded"),
            f"- **Investigations:** {len(investigations)} workflow investigation(s) linked in case; **hosts:** {len(hosts)}.",
        ]),
        "evidence_inventory_and_custody": "\n".join([
            f"**Evidence inventory:** {len(evidence_map)} item(s).", "", _md_table(["Evidence", "Name", "Type", "Host", "SHA256 prefix", "Integrity"], ev_rows),
            "", f"**Chain of custody events:** {len(custody)} (showing up to 100).", "", _md_table(["Timestamp/created", "Actor", "Action", "Evidence", "Details"], custody_rows) if custody_rows else "No custody events recorded.",
        ]),
        "methodology": "\n".join([
            "- **Pipeline:** " + " → ".join(methodology["phases"]) + ".",
            "- **Reasoning rules:** " + ", ".join(methodology["reasoning_rules"]) + ".",
            "- **Timestamp rules:** " + ", ".join(methodology["timestamp_rules"]) + ".",
            f"- **Normalized store:** read-only `cases/<case_id>/parsed/case.sqlite3`; **timeline:** {timeline_summary.get('timed_count')} timed / {timeline_summary.get('untimed_count')} untimed; **clock discrepancies:** {timeline_summary.get('clock_discrepancy_count')}.",
            f"- **Correlation:** {len(correlation.get('relationships', []))} relationships; duplicate source groups detected: {len(correlation.get('evidence_independence', {}).get('duplicate_source_groups', []))}; duplicate tools are not counted as independent corroboration.",
            f"- **Parser/provenance policy:** {methodology['parser_status']}.",
            f"- **Data notice:** {methodology['synthetic_or_public_data_notice']}",
        ]),
        "incident_timeline": "\n".join([
            f"**Observed-record timeline:** {timeline_summary.get('event_count')} total events; {len(timeline_section['events'])} included below (limit {timeline_limit}); {timeline_section['totals']['significant_count']} significant triage leads; {timeline_section['totals']['untimed_count']} untimed. Inferred relationships are excluded from this table.",
            "", _md_table(["Timeline event", "UTC", "Raw", "Quality", "Host", "Artifact", "Event ID", "Status", "Summary"], tl_rows) if tl_rows else "No timeline events.",
            "", "**Clock discrepancies:** " + (json.dumps(timeline_section["clock_discrepancies"], ensure_ascii=False) if timeline_section["clock_discrepancies"] else "none detected."),
            "", f"**Significant triage leads:** {len(timeline_section['significant_events'])} returned (detections/significant event IDs are triage leads, not proof of compromise).",
        ]),
        "technical_findings": ("\n".join([
            f"**Findings summary:** {findings_summary(findings)}.", "", _md_table(["ID", "Status", "Claim scope", "Severity", "Confidence", "Title"], f_rows) if f_rows else "No findings recorded.",
            "", "**Finding details:**", ""] + f_detail_lines)) if findings else "No findings recorded.",
        "attack_reconstruction": "\n".join([
            f"**Inferred relationships (non-causal):** {attack_reconstruction['relationship_count']} total; showing up to 60. {attack_reconstruction['statement']}",
            "", _md_table(["Relationship", "Confidence", "Status", "Basis", "Supporting record IDs"], rel_rows) if rel_rows else "No relationships derived.",
            "", f"**Cross-host pivots:** {len(correlation.get('host_pivots', []))}; **Contradictions:** {len(correlation.get('contradictions', []))}. " + ("Some contradictions are unresolved; see gaps/limitations and correlation JSON." if correlation.get("contradictions") else "No unresolved contradictions detected by rules."),
        ]),
        "indicators_of_compromise": "\n".join([
            f"**Observed indicators:** {iocs['total_indicators']} total; showing up to 100. {iocs['note']}", "",
            _md_table(["Type", "Value", "Occurrences", "Records"], ioc_rows) if ioc_rows else "No hash/IP/domain/URL indicators observed in normalized records.",
        ]),
        "impact_and_affected_assets": "\n".join([f"- {impact_section['statement']}"] + impact_lines),
        "mitre_attack": "\n".join([f"- {mitre_section['note']}", "", _md_table(["Finding", "Technique", "Name", "Justification"], mitre_rows) if mitre_rows else "No ATT&CK mappings recorded."]),
        "recommendations": "\n".join(rec_lines),
        "manual_investigation_requirements": "\n".join([f"- {manual_section['statement']}", ""] + manual_lines),
        "evidence_gaps_and_limitations": "\n".join(gap_lines),
        "tool_execution_and_provenance": "\n".join([
            f"**Execution runs:** {len(jobs)} (showing up to 100).", "", _md_table(["Run", "Case job", "Tool", "Status", "Phase", "Evidence", "Outputs"], job_rows) if job_rows else "No execution runs.",
            "", f"**Normalized ingestions:** {len(ingestions)} (showing up to 100).", "", _md_table(["Ingestion", "Run", "Tool", "Parser", "Status", "Records", "Rejected", "Warnings"], ing_rows) if ing_rows else "No ingestions.",
            "", "Full execution/ingestion/source-output provenance is available in `report.json` and case execution/parsed records.",
        ]),
    }
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    md = template
    for key, val in md_sections.items():
        # Evidence-controlled template-like text is data, never a template instruction.
        md = md.replace("{{" + key + "}}", _md_data_safe(val))
    if "{{" in md:
        raise Phase4IError("TEMPLATE_RENDER_ERROR", "Unrendered template placeholders remain")
    if "md" in formats:
        md_path = target_dir / "report.md"
        md_path.write_text(md, encoding="utf-8", newline="\n")
        exports["report.md"] = {"relative_path": "report.md", "count": 1, "bytes": md_path.stat().st_size, "sha256": _sha(md_path)}
    if "json" in formats:
        report_json["exports"] = exports
        ja = target_dir / "report.json"
        write_json_file(ja, report_json)
        exports["report.json"] = {"relative_path": "report.json", "count": 1, "bytes": ja.stat().st_size, "sha256": _sha(ja)}
        # rewrite JSON export map to include itself (self-referential hash excluded; include report.json record after write)
        # Keep the on-disk JSON map immutable for verification; record Markdown/CSV hashes only in JSON, file itself is not in exports.
    return {"case_id": case_id, "report_id": report_id, "directory": str(target_dir), "formats": formats,
            "files": exports, "timeline_events_in_report": timeline_result["count"],
            "findings_in_report": len(findings), "iocs_in_report": len(iocs["items"]),
            "manual_pending": len(manual_requirements), "gaps": len(gaps)}


def _locate_report(case_dir: Path, target: str) -> Path:
    p = Path(target)
    reports_root = (case_dir / "reports").resolve()
    candidates = []
    if p.is_dir():
        candidates.append(p)
    if p.is_file() and p.name == "report.json":
        candidates.append(p.parent)
    candidates.append(case_dir / "reports" / target)
    for candidate in candidates:
        if not candidate.is_dir() or candidate.is_symlink():
            continue
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(reports_root)
        except (OSError, ValueError):
            continue
        return resolved
    raise Phase4IError("REPORT_NOT_FOUND", f"Report directory not found: {target}", 3)


def verify_report(root, case_id: str, target: str) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    report_dir = _locate_report(case_dir, target)
    rj_path = report_dir / "report.json"
    if not rj_path.is_file():
        raise Phase4IError("REPORT_NOT_FOUND", "report.json not found in report directory", 3)
    report = read_json_file(rj_path)
    checks = []
    def check(name, cond, detail=""):
        checks.append({"check": name, "passed": bool(cond), "detail": str(detail)[:500]})
    check("report case_id matches", report.get("case_id") == case_id)
    check("report schema present", report.get("schema") == "windows-dfir-phase4i-report.v1")
    sections = report.get("sections", {})
    required_sections = ["executive_summary", "scope_and_objectives", "evidence_inventory_and_custody", "methodology",
                         "incident_timeline", "technical_findings", "attack_reconstruction", "indicators_of_compromise",
                         "impact_and_affected_assets", "mitre_attack", "recommendations", "manual_investigation_requirements",
                         "evidence_gaps_and_limitations", "tool_execution_and_provenance"]
    check("all 14 report sections present", all(s in sections for s in required_sections), [s for s in required_sections if s not in sections])
    # evidence accuracy
    case_ev = load_evidence_map(case_dir)
    inv_items = {e["evidence_id"]: e for e in sections.get("evidence_inventory_and_custody", {}).get("items", [])}
    ev_ok = set(inv_items) == set(case_ev) and all(inv_items[k].get("sha256") == case_ev[k].get("sha256") for k in inv_items if k in case_ev)
    check("evidence inventory matches registered evidence hashes/IDs", ev_ok, {"report": sorted(inv_items), "case": sorted(case_ev)})
    # timeline accuracy vs DB
    tl_db = case_dir / "timeline" / "timeline.sqlite3"
    conn = sqlite3.connect(tl_db.resolve().as_uri() + "?mode=ro", uri=True); conn.row_factory = sqlite3.Row
    try:
        tl_events = sections.get("incident_timeline", {}).get("events", [])
        tl_bad = []
        for ev in tl_events:
            row = conn.execute("SELECT record_id, ingestion_id, timestamp_utc, json FROM timeline_events WHERE timeline_event_id=?", (ev.get("timeline_event_id"),)).fetchone()
            if not row:
                tl_bad.append(ev.get("timeline_event_id")); continue
            stored = json.loads(row["json"])
            if (ev.get("record_id") != row["record_id"] or ev.get("timestamp_utc") != row["timestamp_utc"]
                    or ev.get("source_sha256") != stored.get("source_sha256") or ev.get("record_id") != stored.get("record_id")):
                tl_bad.append(ev.get("timeline_event_id"))
        check("report timeline events match timeline source records", not tl_bad and len(tl_events) > 0 or (sections.get("incident_timeline", {}).get("included_events", 0) == 0), tl_bad[:10])
        # findings accuracy
        store = load_findings_store(case_dir, case_id)
        store_map = {f["finding_id"]: f for f in store.get("findings", [])}
        rep_findings = {f["finding_id"]: f for f in sections.get("technical_findings", {}).get("findings", [])}
        if sections.get("technical_findings", {}).get("total_findings", 0) <= len(rep_findings):
            f_ok = set(rep_findings) == set(store_map) and all(rep_findings[k].get("status") == store_map[k].get("status") and rep_findings[k].get("confidence") == store_map[k].get("confidence") and rep_findings[k].get("supporting_record_refs") == store_map[k].get("supporting_record_refs") for k in rep_findings)
        else:
            f_ok = all(k in store_map and rep_findings[k].get("status") == store_map[k].get("status") for k in rep_findings)
        check("report findings match findings store", f_ok, {"report": sorted(rep_findings), "store": sorted(store_map)})
    finally:
        conn.close()
    # provenance accuracy
    jobs = _load_execution_jobs(case_dir)
    ing = _load_ingestions(case_dir, case_id)
    rep_jobs = sections.get("tool_execution_and_provenance", {}).get("jobs", [])
    rep_ing = sections.get("tool_execution_and_provenance", {}).get("ingestions", [])
    check("report jobs subset matches execution records", all(any(j.get("run_id") == r.get("run_id") and j.get("tool_id") == r.get("tool_id") and j.get("status") == r.get("status") for r in jobs) for j in rep_jobs) and (len(jobs) > 300 or len(rep_jobs) == len(jobs)))
    check("report ingestions subset matches normalized ingestions", all(any(i.get("ingestion_id") == r.get("ingestion_id") and i.get("record_count") == r.get("record_count") and i.get("tool_id") == r.get("tool_id") for r in ing) for i in rep_ing) and (len(ing) > 300 or len(rep_ing) == len(ing)))
    # CSV exports hashes and row consistency
    exports = report.get("exports", {})
    for name, meta in exports.items():
        if name == "report.json":
            continue
        p = report_dir / meta["relative_path"]
        check(f"export {name} exists/hash matches", p.is_file() and _sha(p) == meta.get("sha256"), str(p))
    if "timeline.csv" in exports:
        with (report_dir / exports["timeline.csv"]["relative_path"]).open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        check("timeline.csv row count matches report metadata", len(rows) == report.get("timeline_csv_exported_count"), {"csv": len(rows), "meta": report.get("timeline_csv_exported_count")})
        conn = sqlite3.connect(tl_db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            ids_ok = all(conn.execute("SELECT 1 FROM timeline_events WHERE timeline_event_id=?", (r["timeline_event_id"],)).fetchone() for r in rows)
        finally:
            conn.close()
        check("timeline.csv record refs exist in timeline DB", ids_ok)
    if "findings.csv" in exports:
        with (report_dir / exports["findings.csv"]["relative_path"]).open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        check("findings.csv rows match findings store", len(rows) == len(load_findings_store(case_dir, case_id).get("findings", [])))
    # IOC accuracy vs correlation entities
    corr_path = case_dir / "correlation" / "correlation.json"
    if corr_path.is_file():
        corr = read_json_file(corr_path)
        ent_values = {(e["entity_type"], e["value_normalized"]) for e in corr.get("entities", {}).get("items", [])}
        ioc_items = sections.get("indicators_of_compromise", {}).get("items", [])
        check("report IOCs exist in correlation entity set", all((i["type"], i["value"]) in ent_values for i in ioc_items))
    # forbidden fabricated markers / placeholders
    md_path = report_dir / "report.md"
    if md_path.is_file():
        md = md_path.read_text(encoding="utf-8")
        check("markdown has no unrendered placeholders", "{{" not in md)
        check("markdown includes claim discipline statement", "Claim discipline" in md and "not proof of causation" in md)
        for heading in ("## 1. Executive Summary", "## 2. Incident Scope and Investigation Objectives",
                        "## 3. Evidence Inventory and Chain of Custody", "## 4. Investigation Methodology",
                        "## 5. Incident Timeline", "## 6. Technical Findings and Supporting Evidence",
                        "## 7. Attack Reconstruction", "## 8. Indicators of Compromise", "## 9. Impact and Affected Assets",
                        "## 10. MITRE ATT&CK Mapping", "## 11. Recommendations", "## 12. Manual Investigation Requirements",
                        "## 13. Evidence Gaps and Limitations", "## 14. Tool Execution and Provenance Appendix"):
            check(f"markdown section present: {heading[3:35]}", heading in md)
    passed = all(c["passed"] for c in checks)
    return {"case_id": case_id, "report_dir": str(report_dir), "passed": passed,
            "summary": {"total_checks": len(checks), "passed_checks": sum(1 for c in checks if c["passed"]),
                        "failed_checks": sum(1 for c in checks if not c["passed"])}, "checks": checks}
