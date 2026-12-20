#!/usr/bin/env python3
"""Phase 4I CLI: correlation, timeline, findings and DFIR report generation."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from correlation.common import Phase4IError, clean_output  # noqa: E402
from correlation.engine import build_correlation  # noqa: E402
from correlation.timeline import add_annotation, build_timeline, export_timeline, query_timeline  # noqa: E402
from reporting.findings import (add_finding, list_findings, promote_finding, show_finding, update_finding,
                                sync_workflow_hypotheses)  # noqa: E402
from reporting.reporting import generate_report, verify_report  # noqa: E402

DEFAULT_ROOT = r"D:\DFIR-Cases" if __import__("os").name == "nt" else __import__("os").environ.get("DFIR_CASE_ROOT", "/tmp/DFIR-Cases")


def ok(result):
    print(json.dumps({"ok": True, "result": result}, indent=2, ensure_ascii=False, default=str))
    return 0


def fail(exc):
    print(json.dumps(clean_output(exc), indent=2, ensure_ascii=False, default=str))
    return getattr(exc, "exit_code", 1)


def json_arg_list(values):
    out = []
    for v in values or []:
        try:
            obj = json.loads(v)
            out.append(obj)
        except Exception:
            out.append(v)
    return out


def parse_kv(value: str) -> dict:
    try:
        obj = json.loads(value)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    raise Phase4IError("INVALID_JSON_ARGUMENT", f"Expected JSON object argument: {value}")


def timeline_filter_args(args):
    return {"start": args.start, "end": args.end, "host": args.host, "artifact": args.artifact,
            "record_type": args.record_type, "event_id": args.event_id, "entity_type": args.entity_type,
            "entity_value": args.entity_value, "text": args.text, "significant_only": args.significant_only,
            "include_untimed": args.include_untimed}


def build_parser():
    p = argparse.ArgumentParser(description="Windows DFIR Phase 4I correlation/timeline/findings/report CLI")
    p.add_argument("--root", default=DEFAULT_ROOT)
    p.add_argument("--actor", default="dfir_correlate")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("correlate"); c.add_argument("--case-id", required=True)
    c.add_argument("--process-window-seconds", type=float, default=300)
    c.add_argument("--temporal-window-seconds", type=float, default=300)
    c.add_argument("--clock-tolerance-seconds", type=float, default=2.0)
    c.add_argument("--max-temporal-links", type=int, default=100)

    c = sub.add_parser("timeline-build"); c.add_argument("--case-id", required=True); c.add_argument("--clock-tolerance", type=float, default=2.0)
    for name in ("timeline-query", "timeline-export"):
        c = sub.add_parser(name); c.add_argument("--case-id", required=True)
        c.add_argument("--start"); c.add_argument("--end"); c.add_argument("--host"); c.add_argument("--artifact")
        c.add_argument("--record-type"); c.add_argument("--event-id"); c.add_argument("--entity-type"); c.add_argument("--entity-value")
        c.add_argument("--text"); c.add_argument("--significant-only", action="store_true"); c.add_argument("--include-untimed", action="store_true")
        c.add_argument("--limit", type=int, default=100); c.add_argument("--order", choices=["asc", "desc"], default="asc")
        if name == "timeline-query":
            c.add_argument("--cursor")
        else:
            c.add_argument("--format", choices=["csv", "json", "md"], required=True); c.add_argument("--out")
    c = sub.add_parser("timeline-annotate"); c.add_argument("--case-id", required=True)
    c.add_argument("--event-id"); c.add_argument("--record-id"); c.add_argument("--text", required=True)
    c.add_argument("--kind", choices=["note", "question", "hypothesis", "finding_reference"], default="note")

    c = sub.add_parser("finding-add"); c.add_argument("--case-id", required=True)
    c.add_argument("--title", required=True); c.add_argument("--description", required=True)
    c.add_argument("--status", choices=["observation", "hypothesis"], default="hypothesis")
    c.add_argument("--claim-scope", default="narrow_technical_fact"); c.add_argument("--severity", default="info")
    c.add_argument("--supporting-record", action="append", default=[]); c.add_argument("--record-id", action="append", default=[])
    c.add_argument("--contradicting-record", action="append", default=[]); c.add_argument("--alternative", action="append", default=[])
    c.add_argument("--gap", action="append", default=[]); c.add_argument("--limitation", action="append", default=[])
    c.add_argument("--action", action="append", default=[]); c.add_argument("--mitre", action="append", default=[])
    c.add_argument("--entity", action="append", default=[]); c.add_argument("--timeline-event", action="append", default=[])
    c.add_argument("--investigation-id"); c.add_argument("--workflow-hypothesis-id")
    c.add_argument("--workflow-evidence-ref", action="append", default=[]); c.add_argument("--contradiction-id", action="append", default=[])
    c = sub.add_parser("finding-list"); c.add_argument("--case-id", required=True); c.add_argument("--status")
    c = sub.add_parser("finding-show"); c.add_argument("--case-id", required=True); c.add_argument("--finding-id", required=True)
    c = sub.add_parser("finding-update"); c.add_argument("--case-id", required=True); c.add_argument("--finding-id", required=True)
    c.add_argument("--description"); c.add_argument("--severity"); c.add_argument("--claim-scope")
    c.add_argument("--add-record", action="append", default=[]); c.add_argument("--add-contradicting-record", action="append", default=[])
    c.add_argument("--add-alternative", action="append", default=[]); c.add_argument("--add-gap", action="append", default=[])
    c.add_argument("--add-limitation", action="append", default=[]); c.add_argument("--add-action", action="append", default=[])
    c.add_argument("--add-mitre", action="append", default=[]); c.add_argument("--add-timeline-event", action="append", default=[])
    c.add_argument("--add-contradiction", action="append", default=[]); c.add_argument("--resolve-contradiction", action="append", default=[])
    c.add_argument("--add-entity", action="append", default=[])
    c = sub.add_parser("finding-promote"); c.add_argument("--case-id", required=True); c.add_argument("--finding-id", required=True)
    c.add_argument("--status", choices=["supported_finding", "confirmed_finding"], required=True)
    c.add_argument("--reviewer", required=True); c.add_argument("--review-note", required=True)
    c.add_argument("--deterministic-fact", action="store_true"); c.add_argument("--deterministic-basis"); c.add_argument("--rationale")
    c = sub.add_parser("finding-sync-workflow"); c.add_argument("--case-id", required=True)

    c = sub.add_parser("report"); c.add_argument("--case-id", required=True); c.add_argument("--title")
    c.add_argument("--formats", default="md,json,csv"); c.add_argument("--out-dir")
    c.add_argument("--timeline-limit", type=int, default=200); c.add_argument("--timeline-csv-limit", type=int, default=1000)
    c.add_argument("--findings-limit", type=int, default=200); c.add_argument("--rebuild", action="store_true")
    c = sub.add_parser("report-verify"); c.add_argument("--case-id", required=True); c.add_argument("report")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cmd = args.command
        if cmd == "correlate":
            result = build_correlation(args.root, args.case_id, actor=args.actor,
                                       options={"process_window_seconds": args.process_window_seconds,
                                                "temporal_window_seconds": args.temporal_window_seconds,
                                                "clock_tolerance_seconds": args.clock_tolerance_seconds,
                                                "max_temporal_links": args.max_temporal_links})
        elif cmd == "timeline-build":
            result = build_timeline(args.root, args.case_id, actor=args.actor, tolerance_seconds=args.clock_tolerance)
        elif cmd == "timeline-query":
            result = query_timeline(args.root, args.case_id, limit=args.limit, cursor=args.cursor, order=args.order, **timeline_filter_args(args))
        elif cmd == "timeline-export":
            result = export_timeline(args.root, args.case_id, args.format, limit=args.limit,
                                     filters={**timeline_filter_args(args), "order": args.order}, out_path=args.out)
        elif cmd == "timeline-annotate":
            result = add_annotation(args.root, args.case_id, args.actor, args.text, timeline_event_id=args.event_id,
                                    record_id=args.record_id, kind=args.kind)
        elif cmd == "finding-add":
            mitre = []
            for m in args.mitre:
                obj = json.loads(m) if m.strip().startswith("{") else {"technique_id": m}
                mitre.append(obj)
            result = add_finding(args.root, args.case_id, args.actor, {
                "title": args.title, "description": args.description, "status": args.status,
                "claim_scope": args.claim_scope, "severity": args.severity,
                "supporting_record_refs": list(args.supporting_record) + list(args.record_id),
                "contradictory_record_refs": args.contradicting_record,
                "contradiction_ids": args.contradiction_id, "alternatives": args.alternative,
                "evidence_gaps": args.gap, "limitations": args.limitation, "recommended_actions": args.action,
                "mitre_mappings": mitre, "related_entities": args.entity, "timeline_event_ids": args.timeline_event,
                "investigation_id": args.investigation_id, "workflow_hypothesis_id": args.workflow_hypothesis_id,
                "workflow_evidence_refs": args.workflow_evidence_ref,
            })
        elif cmd == "finding-list":
            result = list_findings(args.root, args.case_id, status=args.status)
        elif cmd == "finding-show":
            result = show_finding(args.root, args.case_id, args.finding_id)
        elif cmd == "finding-update":
            mitre = []
            for m in args.add_mitre:
                mitre.append(json.loads(m) if m.strip().startswith("{") else {"technique_id": m})
            result = update_finding(args.root, args.case_id, args.finding_id, args.actor, {
                "description": args.description, "severity": args.severity, "claim_scope": args.claim_scope,
                "supporting_record_refs": args.add_record, "contradictory_record_refs": args.add_contradicting_record,
                "alternatives": args.add_alternative, "evidence_gaps": args.add_gap, "limitations": args.add_limitation,
                "recommended_actions": args.add_action, "mitre_mappings": mitre, "timeline_event_ids": args.add_timeline_event,
                "contradiction_ids": args.add_contradiction, "resolve_contradictions": args.resolve_contradiction,
                "related_entities": args.add_entity,
            })
        elif cmd == "finding-promote":
            result = promote_finding(args.root, args.case_id, args.finding_id, args.actor, args.status,
                                     args.reviewer, args.review_note, deterministic_fact=args.deterministic_fact,
                                     deterministic_basis=args.deterministic_basis, rationale=args.rationale)
        elif cmd == "finding-sync-workflow":
            result = sync_workflow_hypotheses(args.root, args.case_id, args.actor)
        elif cmd == "report":
            result = generate_report(args.root, args.case_id, args.actor, title=args.title,
                                     formats=[x.strip() for x in args.formats.split(",") if x.strip()],
                                     out_dir=args.out_dir, timeline_limit=args.timeline_limit,
                                     timeline_csv_limit=args.timeline_csv_limit, findings_limit=args.findings_limit,
                                     rebuild=args.rebuild)
        elif cmd == "report-verify":
            result = verify_report(args.root, args.case_id, args.report)
        else:
            raise Phase4IError("UNKNOWN_COMMAND", f"Unknown command: {cmd}")
        return ok(result)
    except (Phase4IError, Exception) as exc:
        return fail(exc)


if __name__ == "__main__":
    raise SystemExit(main())
