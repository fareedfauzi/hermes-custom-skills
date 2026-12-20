#!/usr/bin/env python3
"""Phase 5B workspace-first CLI: evidence discovery/extraction, workspace build/query and comprehensive execution."""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS_DIR = HERE.parent
while str(HERE) in sys.path:
    sys.path.remove(str(HERE))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from workspace.common import WorkspaceError, case_dir  # noqa: E402
from workspace import evidence as ev  # noqa: E402
from workspace import workspace as ws  # noqa: E402
from workspace import comprehensive as comp  # noqa: E402
try:
    from execution import manual_tools as manual_tools_mod  # noqa: E402
except Exception:
    manual_tools_mod = None

DEFAULT_ROOT = r"D:\DFIR-Cases" if sys.platform == "win32" else "/tmp/DFIR-Cases"


def _emit(obj, code: int = 0):
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
    return code


def _filters(values):
    out = []
    for v in values or []:
        try:
            obj = json.loads(v)
        except Exception as exc:
            raise WorkspaceError("INVALID_QUERY", f"--filter must be JSON: {exc}", 2)
        if not isinstance(obj, dict):
            raise WorkspaceError("INVALID_QUERY", "--filter must be a JSON object", 2)
        out.append(obj)
    return out


def build_parser():
    p = argparse.ArgumentParser(description="Windows DFIR Phase 5B workspace-first evidence/workspace CLI")
    p.add_argument("--root", default=DEFAULT_ROOT)
    p.add_argument("--actor", default="hermes")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("discover"); c.add_argument("--case-id", required=True); c.add_argument("--input", required=True)
    c.add_argument("--host", default=""); c.add_argument("--max-files", type=int, default=5000)
    c = sub.add_parser("extract"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True)
    c.add_argument("--include", action="append", default=[]); c.add_argument("--list-only", action="store_true")
    c.add_argument("--max-files", type=int, default=200)
    c = sub.add_parser("evidence-verify"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id")
    c = sub.add_parser("workspace-build"); c.add_argument("--case-id", required=True)
    c = sub.add_parser("status"); c.add_argument("--case-id", required=True)
    c = sub.add_parser("evidence-list"); c.add_argument("--case-id", required=True); c.add_argument("--kind"); c.add_argument("--host")
    c.add_argument("--limit", type=int, default=200); c.add_argument("--cursor")
    c = sub.add_parser("artifacts-list"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id")
    c.add_argument("--limit", type=int, default=200)
    c = sub.add_parser("coverage"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-class")
    c = sub.add_parser("compare"); c.add_argument("--case-id", required=True); c.add_argument("--group-key")
    c.add_argument("--tool"); c.add_argument("--evidence-id"); c.add_argument("--limit", type=int, default=100)
    c = sub.add_parser("query"); c.add_argument("--case-id", required=True); c.add_argument("--view", default="latest")
    c.add_argument("--filter", action="append", default=[]); c.add_argument("--limit", type=int, default=100)
    c.add_argument("--cursor"); c.add_argument("--sort", default="primary_timestamp_utc"); c.add_argument("--descending", action="store_true")
    c.add_argument("--host")
    c = sub.add_parser("record-show"); c.add_argument("--case-id", required=True); c.add_argument("--record-id", required=True)
    c.add_argument("--ingestion-id"); c.add_argument("--excerpt", action="store_true"); c.add_argument("--max-chars", type=int, default=2048)
    c = sub.add_parser("runs"); c.add_argument("--case-id", required=True); c.add_argument("--tool"); c.add_argument("--status")
    c.add_argument("--evidence-id"); c.add_argument("--limit", type=int, default=200)
    c = sub.add_parser("comprehensive-run"); c.add_argument("--case-id", required=True); c.add_argument("--evidence-id", required=True)
    c.add_argument("--profile", default=""); c.add_argument("--max-parallel", type=int)
    c = sub.add_parser("resume"); c.add_argument("--case-id", required=True); c.add_argument("--job-id", required=True)
    c.add_argument("--retry-failed", action="store_true"); c.add_argument("--max-parallel", type=int)
    c = sub.add_parser("manual-reference")
    c = sub.add_parser("_dispatch"); c.add_argument("--b64", required=True)
    return p


def run(args):
    root = Path(args.root)
    if args.cmd == "_dispatch":
        argv = json.loads(base64.b64decode(args.b64 + "===").decode("utf-8"))
        if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
            raise WorkspaceError("INVALID_DISPATCH", "dispatch args must be strings", 2)
        a = build_parser().parse_args(argv)
        return run(a)
    if args.cmd == "manual-reference":
        return {"ok": True, "command": "manual-reference", "reference": manual_tools_mod.default_manual_reference() if manual_tools_mod else {}}
    if args.cmd == "discover":
        res = ev.discover(root, args.case_id, args.input, args.actor, host_override=args.host, max_files=args.max_files)
        return {"ok": True, "command": "discover", **res}
    if args.cmd == "extract":
        res = ev.extract(root, args.case_id, args.evidence_id, args.actor, include=args.include, list_only=args.list_only, max_files=args.max_files)
        try:
            ws.build_workspace(root, args.case_id, args.actor)
            rebuilt = True
        except Exception:
            rebuilt = False
        return {"ok": True, "command": "extract", "case_id": args.case_id, "manifest": res, "workspace_rebuilt": rebuilt}
    if args.cmd == "evidence-verify":
        case_path = case_dir(root, args.case_id)
        res = ev.verify(case_path, args.case_id, args.actor, args.evidence_id)
        return {"ok": res["ok"], "command": "evidence-verify", **res}
    if args.cmd == "workspace-build":
        res = ws.build_workspace(root, args.case_id, args.actor)
        return {"ok": True, "command": "workspace-build", **res}
    if args.cmd == "status":
        res = ws.workspace_status(root, args.case_id)
        return {"ok": True, "command": "status", **res}
    if args.cmd == "evidence-list":
        res = ws.evidence_list(root, args.case_id, args.kind, args.host, args.limit, args.cursor)
        return {"ok": True, "command": "evidence-list", **res}
    if args.cmd == "artifacts-list":
        res = ws.artifacts_list(root, args.case_id, args.evidence_id, args.limit)
        return {"ok": True, "command": "artifacts-list", **res}
    if args.cmd == "coverage":
        res = ws.coverage_view(root, args.case_id, args.evidence_class)
        return {"ok": True, "command": "coverage", **res}
    if args.cmd == "compare":
        res = ws.compare_view(root, args.case_id, args.group_key, args.tool, args.evidence_id, args.limit)
        return {"ok": True, "command": "compare", **res}
    if args.cmd == "query":
        filters = _filters(args.filter)
        res = ws.records_query(root, args.case_id, args.view, filters, args.limit, args.cursor, args.sort, args.descending, args.host)
        return {"ok": True, "command": "query", **res}
    if args.cmd == "record-show":
        res = ws.record_show(root, args.case_id, args.record_id, args.ingestion_id, args.excerpt, args.max_chars)
        return {"ok": True, "command": "record-show", **res}
    if args.cmd == "runs":
        res = ws.run_list(root, args.case_id, args.tool, args.status, args.evidence_id, args.limit)
        return {"ok": True, "command": "runs", **res}
    if args.cmd == "comprehensive-run":
        case_path = case_dir(root, args.case_id)
        evp = case_path / "evidence" / f"{args.evidence_id}.json"
        if not evp.is_file():
            raise WorkspaceError("EVIDENCE_NOT_FOUND", f"Evidence not found: {args.evidence_id}", 2)
        rec = json.loads(evp.read_text(encoding="utf-8-sig"))
        cls = ws.evidence_class(rec)
        profile = args.profile or comp.CLASS_TO_PROFILE.get(cls)
        if not profile:
            raise WorkspaceError("NO_COMPREHENSIVE_PROFILE", f"No comprehensive profile for evidence class {cls!r}; Phase 5B profiles: evtx, registry_hive", 4)
        res = comp.run_comprehensive(root, args.case_id, profile, args.evidence_id, args.actor,
                                     max_parallel_override=args.max_parallel)
        try:
            ws.build_workspace(root, args.case_id, args.actor)
            res["workspace_rebuilt"] = True
        except Exception as exc:
            res["workspace_rebuilt"] = False; res["workspace_rebuild_error"] = str(exc)
        return {"ok": res.get("ok"), "command": "comprehensive-run", **res}
    if args.cmd == "resume":
        res = comp.resume_comprehensive(root, args.case_id, args.job_id, args.actor, retry_failed=args.retry_failed)
        # resume_comprehensive uses the persisted job policy; max-parallel override is applied on initial run/profile.
        try:
            ws.build_workspace(root, args.case_id, args.actor)
            res["workspace_rebuilt"] = True
        except Exception as exc:
            res["workspace_rebuilt"] = False; res["workspace_rebuild_error"] = str(exc)
        return {"ok": res.get("ok"), "command": "resume", **res}
    raise WorkspaceError("UNKNOWN_COMMAND", "Unknown command", 2)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = run(args)
        code = 0
        if result.get("command") == "evidence-verify" and not result.get("ok", True):
            code = 3
        if result.get("command") in ("comprehensive-run", "resume") and result.get("status") == "failed":
            code = 5
        return _emit(result, code)
    except WorkspaceError as exc:
        return _emit({"ok": False, "error": {"code": exc.code, "message": exc.message, "details": exc.details}}, exc.exit_code)
    except Exception as exc:
        return _emit({"ok": False, "error": {"code": "UNEXPECTED_ERROR", "message": str(exc)}}, 1)


if __name__ == "__main__":
    raise SystemExit(main())
