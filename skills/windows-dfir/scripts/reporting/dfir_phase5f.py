#!/usr/bin/env python3
"""Phase 5F unified reporting, reasoning, orchestration and hardening CLI."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from correlation.common import Phase4IError, clean_output  # noqa: E402
from intelligence.api import IntelligenceAPI  # noqa: E402
from intelligence.common import IntelligenceError  # noqa: E402
from investigation.reasoning import ForensicReasoningEngine, QUESTION_CATALOG  # noqa: E402
from investigation.orchestration import InvestigationOrchestrator, PROFILES  # noqa: E402
from reporting.unified import UnifiedReportEngine, REPORT_TYPES  # noqa: E402
from reporting.verify import verify_report  # noqa: E402


def emit(obj, rc=0):
    print(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True, default=str))
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dfir_phase5f.py")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("report")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--type", choices=REPORT_TYPES, default="full_technical")
    p.add_argument("--title")
    p.add_argument("--host")
    p.add_argument("--finding-id")
    p.add_argument("--report-id")
    p.add_argument("--state", choices=["draft", "reviewed", "finalized"], default="draft")
    p.add_argument("--formats", default="json,md,csv")
    p.add_argument("--redact", action="store_true")
    p.add_argument("--redact-term", action="append", default=[])
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("verify")
    p.add_argument("--root")
    p.add_argument("--case-id")
    p.add_argument("--report-id")
    p.add_argument("--revision", type=int)
    p.add_argument("--report", help="Path to report.json or report directory")
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("report-state")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--report-id", required=True)
    p.add_argument("--state", choices=["draft", "reviewed", "finalized"], required=True)
    p.add_argument("--note", default="")
    p.add_argument("--expected-revision", type=int)
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("list-reports")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("reason")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--question-id", choices=sorted(QUESTION_CATALOG))
    p.add_argument("--question")
    p.add_argument("--subject")
    p.add_argument("--host")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("orchestrate")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--profile", choices=sorted(PROFILES), default="standard")
    p.add_argument("--playbook")
    p.add_argument("--objective")
    p.add_argument("--plan", action="store_true", help="Plan only (default)")
    p.add_argument("--run", action="store_true", help="Run offline intelligence/correlation/reasoning/report pipeline")
    p.add_argument("--execute-tools", action="store_true", help="Also invoke the existing validated workflow engine")
    p.add_argument("--report-type", choices=REPORT_TYPES, default="full_technical")
    p.add_argument("--host")
    p.add_argument("--finding-id")
    p.add_argument("--report-id")
    p.add_argument("--actor", default="dfir_phase5f_cli")

    p = sub.add_parser("index")
    p.add_argument("--root", required=True)
    p.add_argument("--case-id", required=True)
    p.add_argument("--batch-size", type=int, default=500)
    p.add_argument("--max-batches", type=int)
    p.add_argument("--bulk", action="store_true")
    p.add_argument("--rebuild", action="store_true")
    p.add_argument("--actor", default="dfir_phase5f_cli")

    args = parser.parse_args(argv)
    try:
        if args.command == "report":
            formats = [f.strip() for f in args.formats.split(",") if f.strip()]
            result = UnifiedReportEngine(args.root, args.case_id, actor=args.actor).generate(
                args.type, title=args.title, host=args.host, finding_id=args.finding_id,
                report_id=args.report_id, state=args.state, formats=formats,
                redact=args.redact, redact_terms=args.redact_term)
            return emit(result, 0 if result.get("verification_passed") else 1)
        if args.command == "verify":
            if args.report:
                result = verify_report(args.report, root=args.root, case_id=args.case_id)
            else:
                if not (args.root and args.case_id and args.report_id):
                    raise Phase4IError("MISSING_ARGUMENTS", "--root, --case-id and --report-id or --report are required", 3)
                tgt = UnifiedReportEngine(args.root, args.case_id, actor=args.actor)
                report = tgt.load_report(args.report_id, revision=args.revision)
                p = Path(tgt.reports_root / args.report_id / f"r{int(args.revision or target_revision(tgt, args.report_id)):04d}")
                result = verify_report(p / "report.json", root=args.root, case_id=args.case_id)
            return emit(result, 0 if result.get("passed") else 1)
        if args.command == "report-state":
            result = UnifiedReportEngine(args.root, args.case_id, actor=args.actor).set_report_state(
                args.report_id, args.state, note=args.note, expected_revision=args.expected_revision)
            return emit(result)
        if args.command == "list-reports":
            return emit(UnifiedReportEngine(args.root, args.case_id, actor=args.actor).list_reports())
        if args.command == "reason":
            result = ForensicReasoningEngine(args.root, args.case_id, actor=args.actor, limit=args.limit).reason(
                question_id=args.question_id, question_text=args.question, subject=args.subject, host=args.host)
            return emit(result)
        if args.command == "orchestrate":
            orch = InvestigationOrchestrator(args.root, args.case_id, profile=args.profile, actor=args.actor)
            if args.run:
                return emit(orch.run_pipeline(objective=args.objective, playbook_id=args.playbook, host=args.host,
                                              report_type=args.report_type, finding_id=args.finding_id,
                                              execute_tools=args.execute_tools, report_id=args.report_id))
            selection = orch.select(objective=args.objective, playbook_id=args.playbook)
            if not selection.get("selected"):
                return emit(selection, 1)
            plan = orch.plan(selection["selected"]["playbook_id"], objective=args.objective, host=args.host)
            return emit({"selection": selection, "plan": plan})
        if args.command == "index":
            api = IntelligenceAPI(args.root, args.case_id)
            try:
                return emit(api.index(batch_size=args.batch_size, max_batches=args.max_batches,
                                      resume=True, rebuild=args.rebuild, bulk=args.bulk))
            finally:
                api.close()
    except (Phase4IError, IntelligenceError) as exc:
        return emit(clean_output(exc), getattr(exc, "exit_code", 2))
    except Exception as exc:
        return emit({"ok": False, "error": {"code": "UNEXPECTED_ERROR", "message": str(exc)}}, 2)
    return 0


def target_revision(engine, report_id):
    reg = engine._load_registry()
    return reg["reports"][report_id]["current_revision"]


if __name__ == "__main__":
    sys.exit(main())
