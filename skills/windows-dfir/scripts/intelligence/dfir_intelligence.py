#!/usr/bin/env python3
"""Phase 5D additive intelligence CLI. Case-local, structured, bounded queries only."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from intelligence import IntelligenceAPI, IntelligenceError  # noqa: E402

DEFAULT_ROOT = "/root/DFIR-Cases"


def emit(payload, code=0):
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    return code


def build_parser():
    p = argparse.ArgumentParser(description="Windows DFIR Phase 5D intelligence CLI")
    p.add_argument("--root", default=DEFAULT_ROOT)
    p.add_argument("--actor", default="dfir_intelligence")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("status"); c.add_argument("--case-id", required=True)

    c = sub.add_parser("index"); c.add_argument("--case-id", required=True)
    c.add_argument("--batch-size", type=int, default=50)
    c.add_argument("--max-batches", type=int)
    c.add_argument("--resume", action="store_true")
    c.add_argument("--rebuild", action="store_true")

    c = sub.add_parser("search"); c.add_argument("--case-id", required=True)
    c.add_argument("--text"); c.add_argument("--host"); c.add_argument("--record-type")
    c.add_argument("--entity-type"); c.add_argument("--entity-value")
    c.add_argument("--start"); c.add_argument("--end")
    c.add_argument("--limit", type=int, default=100); c.add_argument("--cursor")
    c.add_argument("--include-untimed", action="store_true")

    c = sub.add_parser("timeline"); c.add_argument("--case-id", required=True)
    c.add_argument("--host"); c.add_argument("--start"); c.add_argument("--end")
    c.add_argument("--include-untimed", action="store_true")
    c.add_argument("--limit", type=int, default=100); c.add_argument("--cursor")

    c = sub.add_parser("entities"); c.add_argument("--case-id", required=True)
    c.add_argument("--entity-type"); c.add_argument("--value")
    c.add_argument("--limit", type=int, default=100); c.add_argument("--cursor")

    c = sub.add_parser("correlate"); c.add_argument("--case-id", required=True)
    c.add_argument("--batch-size", type=int, default=50)
    c.add_argument("--max-batches", type=int)
    c.add_argument("--resume", action="store_true")

    c = sub.add_parser("assessment"); c.add_argument("--case-id", required=True)
    c.add_argument("--limit", type=int, default=1000)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    api = None
    try:
        api = IntelligenceAPI(args.root, args.case_id)
        if args.command == "status":
            result = api.status()
        elif args.command == "index":
            result = api.index(batch_size=args.batch_size, max_batches=args.max_batches,
                               resume=args.resume, rebuild=args.rebuild)
        elif args.command == "search":
            result = api.search(text=args.text, host=args.host, record_type=args.record_type,
                                entity_type=args.entity_type, entity_value=args.entity_value,
                                start=args.start, end=args.end, limit=args.limit, cursor=args.cursor,
                                include_untimed=args.include_untimed)
        elif args.command == "timeline":
            result = api.timeline(host=args.host, start=args.start, end=args.end,
                                  include_untimed=args.include_untimed, limit=args.limit, cursor=args.cursor)
        elif args.command == "entities":
            result = api.entities(entity_type=args.entity_type, value=args.value,
                                  limit=args.limit, cursor=args.cursor)
        elif args.command == "correlate":
            result = api.correlate(batch_size=args.batch_size, max_batches=args.max_batches,
                                   resume=args.resume)
        elif args.command == "assessment":
            result = api.assessment(limit=args.limit)
        else:
            raise IntelligenceError("UNKNOWN_COMMAND", f"Unknown command: {args.command}")
        return emit({"ok": True, "result": result})
    except IntelligenceError as exc:
        return emit(exc.as_dict(), exc.exit_code)
    except Exception as exc:
        return emit({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(exc)}}, 1)
    finally:
        if api is not None:
            api.close()


if __name__ == "__main__":
    raise SystemExit(main())
