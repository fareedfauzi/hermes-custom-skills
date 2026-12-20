#!/usr/bin/env python3
"""CLI for Phase 4G per-case normalized SQLite data."""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

if __package__ in (None, ""):
    SCRIPTS = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(SCRIPTS))
    from normalization.errors import NormalizationError
    from normalization.ingest import ensure_case_layout, ingest_run, recover_case, resolve_case
    from normalization.sqlite_store import aggregate, connect, migrate, query_records, restore_backup, verify_case
    from normalization.util import sha256_file, validate_id
else:
    from .errors import NormalizationError
    from .ingest import ensure_case_layout, ingest_run, recover_case, resolve_case
    from .sqlite_store import aggregate, connect, migrate, query_records, restore_backup, verify_case
    from .util import sha256_file, validate_id

DEFAULT_ROOT = r"D:\DFIR-Cases" if os.name == "nt" else os.environ.get("DFIR_CASE_ROOT", "/tmp/DFIR-Cases")


def bounded_excerpt_size(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= number <= 8192:
        raise argparse.ArgumentTypeError("must be 1..8192")
    return number


def envelope_ok(result):
    return {"ok": True, "result": result}


def parse_filters(values: list[str]) -> list[dict]:
    result = []
    for value in values:
        try:
            item = json.loads(value)
        except json.JSONDecodeError as exc:
            raise NormalizationError("INVALID_QUERY", f"--filter must be a JSON object: {exc}") from exc
        if not isinstance(item, dict):
            raise NormalizationError("INVALID_QUERY", "--filter must be a JSON object")
        result.append(item)
    return result


def case_db(root: str, case_id: str, readonly: bool = True):
    case_dir = resolve_case(Path(root), case_id)
    if readonly:
        parsed = case_dir / "parsed"
        paths = {"parsed": parsed, "db": parsed / "case.sqlite3", "backups": parsed / "backups",
                 "index": parsed / "index.json"}
    else:
        paths = ensure_case_layout(case_dir)
    if readonly and not paths["db"].is_file():
        raise NormalizationError("DATABASE_NOT_FOUND", f"No normalized database for case {case_id}")
    conn = connect(paths["db"], readonly=readonly)
    if not readonly:
        migrate(conn, paths["db"])
    verify_case(conn, case_id)
    return case_dir, paths, conn


def cmd_ingest(args):
    return ingest_run(Path(args.root), args.case_id, args.run_id, reingest=args.reingest,
                      allow_failed=args.allow_failed, actor=args.actor)


def cmd_query(args):
    _, _, conn = case_db(args.root, args.case_id)
    try:
        return query_records(conn, args.view, parse_filters(args.filter), args.limit, args.cursor, args.sort, args.descending)
    finally:
        conn.close()


def cmd_aggregate(args):
    _, _, conn = case_db(args.root, args.case_id)
    try:
        return aggregate(conn, args.view, args.group_by, parse_filters(args.filter), args.limit)
    finally:
        conn.close()


def cmd_ingestions(args):
    _, _, conn = case_db(args.root, args.case_id)
    try:
        sql = "SELECT * FROM ingestions"
        params = ()
        if args.run_id:
            validate_id("run", args.run_id); sql += " WHERE run_id=?"; params = (args.run_id,)
        sql += " ORDER BY ended_at DESC, ingestion_id DESC LIMIT ?"
        rows = [dict(row) for row in conn.execute(sql, (*params, args.limit)).fetchall()]
        return {"ingestions": rows, "count": len(rows)}
    finally:
        conn.close()


def _bounded_excerpt(path: Path, locator: dict, max_chars: int) -> str | None:
    if path.suffix.casefold() not in {".txt", ".log", ".csv", ".jsonl", ".json", ".xml"}:
        return None
    target = locator.get("line") or locator.get("row") or locator.get("index")
    if not isinstance(target, int) or target < 1 or target > 10_000_000:
        return None
    try:
        with path.open("r", encoding="utf-8-sig", errors="strict") as handle:
            for line_number, line in enumerate(handle, 1):
                if line_number == target:
                    return line[:max_chars]
    except (OSError, UnicodeError):
        return None
    return None


def cmd_source(args):
    case_dir, _, conn = case_db(args.root, args.case_id)
    try:
        where = "r.record_id=?"; params = [args.record_id]
        if args.ingestion_id:
            validate_id("ingestion", args.ingestion_id); where += " AND r.ingestion_id=?"; params.append(args.ingestion_id)
        rows = conn.execute(
            f"""SELECT r.ingestion_id,r.record_id,r.source_record_id,r.source_locator_json,s.relative_path,s.absolute_path,
                       s.sha256,s.size_bytes,s.format,s.parser_role,i.run_id,i.tool_id
                FROM records r JOIN source_outputs s ON s.source_output_id=r.source_output_id
                JOIN ingestions i ON i.ingestion_id=r.ingestion_id WHERE {where}
                ORDER BY i.ended_at DESC LIMIT 2""", params).fetchall()
        if not rows:
            raise NormalizationError("RECORD_NOT_FOUND", f"Record not found: {args.record_id}")
        if len(rows) > 1 and not args.ingestion_id:
            raise NormalizationError("AMBIGUOUS_RECORD", "record_id exists in multiple immutable ingestions; provide --ingestion-id")
        row = dict(rows[0]); row["source_locator"] = json.loads(row.pop("source_locator_json"))
        source = Path(row["absolute_path"])
        try:
            source.resolve(strict=True).relative_to(case_dir.resolve(strict=True))
        except (OSError, ValueError):
            raise NormalizationError("SOURCE_UNAVAILABLE", "Registered source is missing or outside the case", 3)
        row["current_sha256"] = sha256_file(source)
        row["hash_matches"] = row["current_sha256"] == row["sha256"]
        if args.excerpt:
            row["excerpt"] = _bounded_excerpt(source, row["source_locator"], args.max_chars)
        return row
    finally:
        conn.close()


def cmd_migrate(args):
    _, paths, conn = case_db(args.root, args.case_id, readonly=False)
    try:
        backups = migrate(conn, paths["db"])
        return {"database": str(paths["db"]), "schema_version": conn.execute("PRAGMA user_version").fetchone()[0], "backups": backups}
    finally:
        conn.close()


def cmd_backup(args):
    _, paths, conn = case_db(args.root, args.case_id)
    name = args.name or f"case.sqlite3.manual-{args.case_id}.bak"
    if Path(name).name != name or not name.endswith(".bak"):
        conn.close(); raise NormalizationError("INVALID_BACKUP", "Backup name must be a basename ending in .bak")
    destination = paths["backups"] / name
    if destination.exists():
        conn.close(); raise NormalizationError("BACKUP_EXISTS", f"Backup already exists: {destination}")
    target = sqlite3.connect(destination)
    try:
        conn.backup(target)
    finally:
        target.close(); conn.close()
    return {"backup": str(destination), "sha256": sha256_file(destination)}


def cmd_restore(args):
    case_dir = resolve_case(Path(args.root), args.case_id)
    paths = ensure_case_layout(case_dir)
    backup = Path(args.backup)
    try:
        backup.resolve(strict=True).relative_to(paths["backups"].resolve(strict=True))
    except (OSError, ValueError):
        raise NormalizationError("INVALID_BACKUP", "Restore accepts only a file under this case's parsed/backups directory")
    if __package__ in (None, ""):
        from normalization.util import CaseLock
    else:
        from .util import CaseLock
    with CaseLock(case_dir, args.actor):
        restore_backup(paths["db"], backup)
        conn = connect(paths["db"], readonly=True)
        try:
            verify_case(conn, args.case_id)
        finally:
            conn.close()
    recovery = recover_case(Path(args.root), args.case_id, args.actor)
    return {"restored": str(paths["db"]), "from": str(backup), "recovery": recovery}


def cmd_recover(args):
    return recover_case(Path(args.root), args.case_id, args.actor)


def build_parser():
    parser = argparse.ArgumentParser(description="Per-case normalized DFIR SQLite store (SQLite only; DuckDB unsupported)")
    parser.add_argument("--root", default=DEFAULT_ROOT)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest-run"); p.add_argument("--case-id", required=True); p.add_argument("--run-id", required=True)
    p.add_argument("--reingest", action="store_true"); p.add_argument("--allow-failed", action="store_true")
    p.add_argument("--actor", default="dfir_ingest"); p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("query"); p.add_argument("--case-id", required=True); p.add_argument("--view", default="latest")
    p.add_argument("--filter", action="append", default=[], metavar='JSON'); p.add_argument("--limit", type=int, default=100)
    p.add_argument("--cursor"); p.add_argument("--sort", default="primary_timestamp_utc"); p.add_argument("--descending", action="store_true")
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("aggregate"); p.add_argument("--case-id", required=True); p.add_argument("--view", default="latest")
    p.add_argument("--group-by", required=True); p.add_argument("--filter", action="append", default=[], metavar='JSON')
    p.add_argument("--limit", type=int, default=100); p.set_defaults(func=cmd_aggregate)

    p = sub.add_parser("list-ingestions"); p.add_argument("--case-id", required=True); p.add_argument("--run-id")
    p.add_argument("--limit", type=int, default=100); p.set_defaults(func=cmd_ingestions)

    p = sub.add_parser("source"); p.add_argument("--case-id", required=True); p.add_argument("--record-id", required=True)
    p.add_argument("--ingestion-id"); p.add_argument("--excerpt", action="store_true"); p.add_argument("--max-chars", type=bounded_excerpt_size, default=2048)
    p.set_defaults(func=cmd_source)

    p = sub.add_parser("migrate"); p.add_argument("--case-id", required=True); p.set_defaults(func=cmd_migrate)
    p = sub.add_parser("backup"); p.add_argument("--case-id", required=True); p.add_argument("--name"); p.set_defaults(func=cmd_backup)
    p = sub.add_parser("restore"); p.add_argument("--case-id", required=True); p.add_argument("--backup", required=True)
    p.add_argument("--actor", default="dfir_restore"); p.set_defaults(func=cmd_restore)
    p = sub.add_parser("recover"); p.add_argument("--case-id", required=True); p.add_argument("--actor", default="dfir_recover"); p.set_defaults(func=cmd_recover)
    return parser


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if len(raw_argv) == 3 and raw_argv[0] == "_dispatch" and raw_argv[1] == "--b64":
        try:
            raw_argv = json.loads(base64.b64decode(raw_argv[2] + "===").decode("utf-8"))
            if not isinstance(raw_argv, list) or not all(isinstance(x, str) for x in raw_argv):
                raise ValueError("dispatch args must be a JSON string array")
        except Exception as exc:
            print(json.dumps({"ok": False, "error": {"code": "INVALID_DISPATCH", "message": str(exc)}}))
            return 2
        argv = raw_argv
    args = build_parser().parse_args(argv)
    try:
        result = args.func(args)
        print(json.dumps(envelope_ok(result), ensure_ascii=False, sort_keys=True, indent=2))
        if isinstance(result, dict) and result.get("status") == "partial":
            return 6
        return 0
    except NormalizationError as exc:
        print(json.dumps({"ok": False, "error": {"code": exc.code, "message": exc.message, "details": exc.details}},
                         ensure_ascii=False, sort_keys=True, indent=2))
        return exc.exit_code
    except Exception as exc:
        print(json.dumps({"ok": False, "error": {"code": "INTERNAL_ERROR", "message": str(exc)}}, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
