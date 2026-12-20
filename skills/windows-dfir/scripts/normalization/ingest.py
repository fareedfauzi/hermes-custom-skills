from __future__ import annotations

import importlib
import inspect
import json
import os
import shutil
import sqlite3
import sys
import traceback
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

from . import NORMALIZED_SCHEMA_VERSION
from .errors import NormalizationError
from .ids import record_id as make_record_id, source_record_id as make_source_record_id
from .models import ParserBinding, SourceOutput
from .sqlite_store import connect, existing_ingestion, insert_record, latest_for_run_parser, migrate, verify_case
from .util import (CaseLock, SHA256_RE, append_jsonl, canonical_json, ensure_inside, make_ingestion_id,
                   now_iso, read_json, sha256_file, validate_id, write_json_atomic)

STDOUT_TOOLS = {"hashdeep", "ssdeep", "trid", "exiftool", "7-zip", "7zip", "strings", "pdfid", "ripgrep", "tshark", "regripper"}
MAX_REJECTION_EXCERPT = 4096


def ensure_case_layout(case_dir: Path) -> dict[str, Path]:
    parsed = case_dir / "parsed"
    paths = {
        "parsed": parsed, "ingestions": parsed / "ingestions", "backups": parsed / "backups",
        "staging": parsed / ".staging", "recovery": parsed / "recovery", "db": parsed / "case.sqlite3",
        "index": parsed / "index.json",
    }
    for key in ("parsed", "ingestions", "backups", "staging", "recovery"):
        paths[key].mkdir(parents=True, exist_ok=True)
    return paths


def resolve_case(root: Path, case_id: str) -> Path:
    validate_id("case", case_id)
    case_dir = root / "cases" / case_id
    try:
        resolved = case_dir.resolve(strict=True)
        resolved.relative_to((root / "cases").resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise NormalizationError("CASE_NOT_FOUND", f"Case not found: {case_id} under {root}") from exc
    meta = read_json(resolved / "case.json")
    if meta.get("case_id") != case_id:
        raise NormalizationError("CASE_ISOLATION_VIOLATION", "case.json ID does not match directory", 3)
    return resolved


def load_finished_job(case_dir: Path, case_id: str, run_id: str, allow_failed: bool = False) -> tuple[dict, Path]:
    validate_id("run", run_id)
    job_path = case_dir / "execution" / "runs" / run_id / "job.json"
    if not job_path.is_file():
        raise NormalizationError("RUN_NOT_FOUND", f"Execution run not found: {run_id}")
    job = read_json(job_path)
    if job.get("case_id") != case_id or job.get("run_id") != run_id:
        raise NormalizationError("CASE_ISOLATION_VIOLATION", "Execution job provenance does not match requested case/run", 3)
    if job.get("phase") != "finished":
        raise NormalizationError("RUN_NOT_FINISHED", f"Run phase is {job.get('phase')!r}, not finished")
    if not allow_failed and job.get("status") != "succeeded":
        raise NormalizationError("RUN_NOT_SUCCESSFUL", f"Run status is {job.get('status')!r}")
    if not job.get("case_job_id"):
        raise NormalizationError("PROVENANCE_MISSING", "Finished execution job has no case_job_id")
    output_dir = Path(job.get("output_dir", ""))
    if not output_dir.is_absolute():
        output_dir = case_dir / output_dir
    output_dir = ensure_inside(output_dir, case_dir, "CASE_ISOLATION_VIOLATION")
    return job, output_dir


def _format_for(path: Path) -> str:
    suffix = path.suffix.casefold()
    return {".csv": "csv", ".json": "json", ".jsonl": "jsonl", ".xml": "xml", ".sqlite": "sqlite",
            ".sqlite3": "sqlite", ".db": "sqlite", ".txt": "text", ".log": "text", ".plaso": "sqlite"}.get(suffix, "binary")


def build_candidates(job: dict, output_dir: Path) -> list[dict]:
    outputs = job.get("outputs")
    if not isinstance(outputs, list) or not outputs:
        raise NormalizationError("PROVENANCE_MISSING", "Execution job has no registered outputs")
    candidates = []
    seen = set()
    for item in outputs:
        if not isinstance(item, dict):
            raise NormalizationError("PROVENANCE_MISSING", "Malformed output entry")
        relative = str(item.get("relative_path") or "").replace("\\", "/")
        if not relative:
            raw_path = Path(str(item.get("path", "")))
            try:
                relative = raw_path.relative_to(output_dir).as_posix()
            except ValueError as exc:
                raise NormalizationError("OUTPUT_PATH_ESCAPE", f"Output has no valid relative path: {raw_path}", 3) from exc
        if relative in seen or relative.startswith("/") or ".." in Path(relative).parts:
            raise NormalizationError("OUTPUT_PATH_ESCAPE", f"Invalid or duplicate output relative path: {relative}", 3)
        seen.add(relative)
        path = output_dir.joinpath(*Path(relative).parts)
        resolved = ensure_inside(path, output_dir)
        expected_size = item.get("size_bytes")
        expected_hash = str(item.get("sha256", ""))
        if not isinstance(expected_size, int) or not SHA256_RE.fullmatch(expected_hash):
            raise NormalizationError("PROVENANCE_MISSING", f"Output lacks size/hash provenance: {relative}")
        stat = resolved.stat()
        if stat.st_size != expected_size:
            raise NormalizationError("OUTPUT_HASH_MISMATCH", f"Output size changed: {relative}", 3)
        actual = sha256_file(resolved)
        if actual != expected_hash:
            raise NormalizationError("OUTPUT_HASH_MISMATCH", f"Output hash mismatch: {relative}", 3)
        candidates.append({"path": resolved, "relative_path": relative, "size_bytes": expected_size,
                           "sha256": expected_hash, "kind": item.get("kind", "output"), "format": _format_for(resolved)})
    return candidates


def _load_registry(registry=None):
    if registry is not None:
        return registry
    try:
        return importlib.import_module("parsers.registry")
    except ImportError as exc:
        raise NormalizationError("PARSER_NOT_REGISTERED", "scripts/parsers registry is unavailable", 4,
                                 {"assumption": "parsers.registry must expose resolve_for_job, resolve, or get_parser"}) from exc


def _call_resolver(registry, job: dict, candidates: list[dict]):
    for name in ("resolve_for_job", "resolve", "get_binding"):
        func = getattr(registry, name, None)
        if callable(func):
            try:
                return func(job, candidates)
            except TypeError:
                return func(job=job, outputs=candidates)
    getter = getattr(registry, "get_parser", None) or getattr(registry, "get", None)
    if callable(getter):
        return getter(job["tool_id"])
    mapping = getattr(registry, "REGISTRY", None)
    if isinstance(mapping, dict):
        return mapping.get(job["tool_id"])
    raise NormalizationError("PARSER_NOT_REGISTERED", "Parser registry has no supported resolver API", 4)


def _get(obj, name, default=None):
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


def resolve_binding(job: dict, candidates: list[dict], case_id: str, registry=None) -> ParserBinding:
    resolved = _call_resolver(_load_registry(registry), job, candidates)
    if resolved is None:
        raise NormalizationError("PARSER_NOT_REGISTERED", f"No parser registered for tool {job.get('tool_id')}", 4)
    parser_id = str(_get(resolved, "parser_id", ""))
    parser_version = str(_get(resolved, "parser_version", ""))
    parser_obj = _get(resolved, "parser", resolved)
    parse_callable = _get(parser_obj, "parse", None)
    if not callable(parse_callable) and callable(parser_obj):
        parse_callable = parser_obj
    if not parser_id or not parser_version or not callable(parse_callable):
        raise NormalizationError("PARSER_NOT_REGISTERED", "Parser binding must provide parser_id, parser_version and parse", 4)

    selected = _get(resolved, "selected_outputs") or _get(resolved, "outputs")
    if selected is None:
        selector = _get(resolved, "select_outputs") or _get(parser_obj, "select_outputs")
        if callable(selector):
            selected = selector(job, candidates)
    if selected is None:
        selected = [c for c in candidates if c["kind"] != "execution_log" or
                    (job.get("tool_id") in STDOUT_TOOLS and Path(c["relative_path"]).name == "_execution_stdout.log")]
    selected_by_path = {}
    for item in selected:
        if isinstance(item, str):
            selected_by_path[item.replace("\\", "/")] = {}
        else:
            rel = str(_get(item, "relative_path", "")).replace("\\", "/")
            if rel:
                selected_by_path[rel] = item
    if not selected_by_path:
        raise NormalizationError("UNSUPPORTED_OUTPUT_ROLE", "Parser selected no registered outputs", 4)
    by_rel = {c["relative_path"]: c for c in candidates}
    sources = []
    for ordinal, (relative, selection) in enumerate(selected_by_path.items(), 1):
        if relative not in by_rel:
            raise NormalizationError("OUTPUT_NOT_FOUND", f"Parser selected unregistered output: {relative}", 3)
        c = by_rel[relative]
        source_id = f"{make_ingestion_id()}-S{ordinal:03d}"  # replaced with ingestion-scoped ID before persistence
        sources.append(SourceOutput(
            source_output_id=source_id, case_id=case_id, run_id=job["run_id"], case_job_id=job.get("case_job_id"),
            evidence_ids=tuple(job.get("evidence_ids", [])), tool_id=job["tool_id"], tool_version=str(job.get("tool_version", "")),
            path=c["path"], relative_path=relative, expected_sha256=c["sha256"], size_bytes=c["size_bytes"],
            output_kind=c["kind"], format=str(_get(selection, "format", c["format"])),
            parser_role=str(_get(selection, "parser_role", _get(selection, "role", "primary"))),
        ))
    metadata = dict(_get(resolved, "metadata", {}) or {})
    metadata["unclaimed_outputs"] = [
        {"relative_path": path, "error_code": "UNCLAIMED_OUTPUT"}
        for path in sorted(set(by_rel) - set(selected_by_path))
    ]
    return ParserBinding(parser_id, parser_version, tuple(sources), parse_callable, metadata)


def _invoke_parser(binding: ParserBinding, source: SourceOutput):
    func = binding.parse_callable
    try:
        signature = inspect.signature(func)
        names = list(signature.parameters)
    except (TypeError, ValueError):
        names = []
    if "source" in names:
        return func(source=source)
    if len(names) >= 2:
        return func(source.path, source)
    return func(source)


def _normalize_record(raw: dict, source: SourceOutput, ingestion_id: str, job: dict) -> dict:
    if not isinstance(raw, dict):
        raise ValueError("parser item is not an object")
    locator = raw.get("source_locator")
    if not isinstance(locator, dict) or not locator:
        index = raw.get("source_record_index")
        locator = {"kind": "record_index", "index": index} if index is not None else {"kind": "parser_record", "key": raw.get("subrecord_key", "")}
    source_id = raw.get("source_record_id") or make_source_record_id(source.expected_sha256, source.relative_path, locator)
    record_type = str(raw.get("record_type", "")).strip()
    if not record_type:
        raise ValueError("record_type is required")
    subtype = str(raw.get("record_subtype", ""))
    rec_id = raw.get("record_id") or make_record_id(source_id, record_type, subtype, str(raw.get("subrecord_key", "")))
    evidence_status = raw.get("evidence_status", raw.get("status", "parsed_evidence"))
    if evidence_status == "confirmed_finding":
        raise ValueError("parsers may not emit confirmed_finding")
    result = dict(raw)
    result.update({
        "schema_version": NORMALIZED_SCHEMA_VERSION, "record_id": str(rec_id), "source_record_id": str(source_id),
        "case_id": source.case_id, "ingestion_id": ingestion_id, "evidence_ids": list(source.evidence_ids),
        "run_id": source.run_id, "case_job_id": source.case_job_id, "source_tool": source.tool_id,
        "source_tool_version": source.tool_version, "source_file": str(source.path),
        "source_relative_path": source.relative_path, "source_sha256": source.expected_sha256,
        "source_locator": locator, "record_type": record_type, "record_subtype": subtype,
        "artifact_type": str(raw.get("artifact_type", "")), "evidence_status": evidence_status,
        "attributes": raw.get("attributes", {}) if isinstance(raw.get("attributes", {}), dict) else {"value": raw.get("attributes")},
        "warnings": raw.get("warnings", []) if isinstance(raw.get("warnings", []), list) else [raw.get("warnings")],
        "timestamps": raw.get("timestamps", []) if isinstance(raw.get("timestamps", []), list) else [],
        "entities": raw.get("entities", []) if isinstance(raw.get("entities", []), list) else [],
    })
    return result


def _rejection(source: SourceOutput, code: str, message: str, raw=None, locator=None, field_name=None) -> dict:
    text = "" if raw is None else raw if isinstance(raw, str) else canonical_json(raw)
    encoded = text.encode("utf-8", errors="backslashreplace")
    excerpt = encoded[:MAX_REJECTION_EXCERPT].decode("utf-8", errors="ignore")
    import hashlib
    return {"source_relative_path": source.relative_path, "source_locator": locator or {},
            "raw_sha256": hashlib.sha256(encoded).hexdigest() if encoded else None, "raw_excerpt": excerpt,
            "error_code": code, "error_message": str(message), "field_name": field_name, "created_at": now_iso()}


def _parse_to_staging(binding: ParserBinding, staging: Path, ingestion_id: str, job: dict) -> dict:
    records_path = staging / "records.jsonl"
    rejected_path = staging / "rejected.jsonl"
    seen_path = staging / ".seen.sqlite3"
    seen = sqlite3.connect(seen_path)
    seen.execute("CREATE TABLE seen(record_id TEXT PRIMARY KEY)")
    counts = {"records": 0, "rejected": 0, "warnings": 0, "duplicates": 0, "source_errors": 0}
    source_reports = []
    try:
        for ordinal, original in enumerate(binding.selected_outputs, 1):
            source = SourceOutput(**{**original.__dict__, "source_output_id": f"{ingestion_id}-S{ordinal:03d}"})
            report = {"relative_path": source.relative_path, "parser_role": source.parser_role, "format": source.format,
                      "pre_parse_sha256": source.expected_sha256, "records": 0, "rejected": 0, "status": "succeeded"}
            try:
                stream = _invoke_parser(binding, source)
                for raw in stream:
                    rejection = raw.get("rejection") if isinstance(raw, dict) else None
                    if rejection is not None or (isinstance(raw, dict) and raw.get("kind") == "rejection"):
                        data = rejection if isinstance(rejection, dict) else raw
                        item = _rejection(source, data.get("error_code", "PARSER_REJECTION"), data.get("error_message", "Parser rejected row"),
                                          data.get("raw"), data.get("source_locator"), data.get("field_name"))
                        append_jsonl(rejected_path, item); counts["rejected"] += 1; report["rejected"] += 1
                        continue
                    try:
                        record = _normalize_record(raw, source, ingestion_id, job)
                        try:
                            seen.execute("INSERT INTO seen VALUES(?)", (record["record_id"],))
                        except sqlite3.IntegrityError:
                            item = _rejection(source, "DUPLICATE_RECORD_ID", f"Duplicate record_id {record['record_id']}", raw, record["source_locator"])
                            append_jsonl(rejected_path, item); counts["rejected"] += 1; counts["duplicates"] += 1; report["rejected"] += 1
                            continue
                        append_jsonl(records_path, record)
                        counts["records"] += 1; report["records"] += 1; counts["warnings"] += len(record["warnings"])
                    except Exception as exc:
                        item = _rejection(source, "NORMALIZATION_REJECTED", str(exc), raw)
                        append_jsonl(rejected_path, item); counts["rejected"] += 1; report["rejected"] += 1
            except Exception as exc:
                report["status"] = "failed"; report["error_code"] = "PARSER_SOURCE_FAILED"; report["error_message"] = str(exc)
                counts["source_errors"] += 1
            report["post_parse_sha256"] = sha256_file(source.path)
            if report["post_parse_sha256"] != source.expected_sha256:
                raise NormalizationError("SOURCE_CHANGED_DURING_PARSE", f"Source changed during parsing: {source.relative_path}", 3)
            source_reports.append(report)
    finally:
        seen.close()
        seen_path.unlink(missing_ok=True)
    if counts["source_errors"] == len(binding.selected_outputs):
        raise NormalizationError("PARSING_FAILED", "All selected source outputs failed parsing", 5, {"sources": source_reports})
    return {**counts, "sources": source_reports}


def _relative(case_dir: Path, path: Path) -> str:
    return path.relative_to(case_dir).as_posix()


def _load_jsonl(path: Path):
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as exc:
                    raise NormalizationError("PUBLISH_ERROR", f"Staged JSONL corrupt at {path}:{line_number}: {exc}", 5) from exc


def _write_index(conn, case_dir: Path, index_path: Path) -> None:
    rows = [dict(row) for row in conn.execute("SELECT ingestion_id,run_id,tool_id,parser_id,parser_version,status,ended_at,record_count,rejected_count FROM ingestions ORDER BY ended_at,ingestion_id")]
    write_json_atomic(index_path, {"schema_version": "1.0", "case_id": case_dir.name, "updated_at": now_iso(), "ingestions": rows})


def _append_history(case_dir: Path, case_id: str, details: dict) -> None:
    history = case_dir / "history" / "history.jsonl"
    entries = 0
    if history.exists():
        with history.open("rb") as handle:
            entries = sum(1 for line in handle if line.strip())
    append_jsonl(history, {"schema_version": "1.0", "event_id": f"EV-{entries + 1:04d}", "case_id": case_id,
                           "timestamp": now_iso(), "event": "output_ingested", "actor": "dfir_ingest", "details": details})


def ingest_run(root: Path, case_id: str, run_id: str, *, reingest: bool = False, allow_failed: bool = False,
               registry=None, actor: str = "dfir_ingest") -> dict:
    root = Path(root)
    case_dir = resolve_case(root, case_id)
    paths = ensure_case_layout(case_dir)
    job, output_dir = load_finished_job(case_dir, case_id, run_id, allow_failed)
    for evidence_id in job.get("evidence_ids", []):
        validate_id("evidence", evidence_id)
        evidence_path = case_dir / "evidence" / f"{evidence_id}.json"
        if not evidence_path.is_file() or read_json(evidence_path).get("case_id") != case_id:
            raise NormalizationError("PROVENANCE_MISSING", f"Referenced evidence is missing from case: {evidence_id}")
    candidates = build_candidates(job, output_dir)
    binding = resolve_binding(job, candidates, case_id, registry)

    conn = connect(paths["db"])
    try:
        migrate(conn, paths["db"]); verify_case(conn, case_id)
        existing = existing_ingestion(conn, case_id, run_id, binding.parser_id, binding.parser_version, NORMALIZED_SCHEMA_VERSION)
        if existing and not reingest:
            return {"ok": True, "deduplicated": True, "ingestion": dict(existing)}
    finally:
        conn.close()

    ingestion_id = make_ingestion_id()
    staging = paths["staging"] / ingestion_id
    staging.mkdir(parents=False)
    started_at = now_iso()
    try:
        parsed = _parse_to_staging(binding, staging, ingestion_id, job)
        ended_at = now_iso()
        status = "partial" if parsed["source_errors"] else "succeeded"
        final_dir = paths["ingestions"] / ingestion_id
        source_manifest = {"schema_version": "1.0", "case_id": case_id, "run_id": run_id, "ingestion_id": ingestion_id,
                           "outputs": parsed["sources"], "unclaimed_outputs": binding.metadata.get("unclaimed_outputs", [])}
        report = {"schema_version": "1.0", "case_id": case_id, "run_id": run_id, "ingestion_id": ingestion_id,
                  "parser_id": binding.parser_id, "parser_version": binding.parser_version, "status": status,
                  "started_at": started_at, "ended_at": ended_at, "record_count": parsed["records"],
                  "rejected_count": parsed["rejected"], "warning_count": parsed["warnings"],
                  "duplicate_count": parsed["duplicates"], "source_file_count": len(binding.selected_outputs),
                  "source_errors": parsed["source_errors"], "sources": parsed["sources"],
                  "limitations": binding.metadata.get("limitations", [])}
        ingestion_doc = {**report, "tool_id": job["tool_id"], "tool_version": str(job.get("tool_version", "")),
                         "case_job_id": job.get("case_job_id"), "evidence_ids": job.get("evidence_ids", []),
                         "normalized_schema_version": NORMALIZED_SCHEMA_VERSION}
        write_json_atomic(staging / "source-manifest.json", source_manifest)
        write_json_atomic(staging / "parse-report.json", report)
        write_json_atomic(staging / "ingestion.json", ingestion_doc)
        for name in ("records.jsonl", "rejected.jsonl"):
            (staging / name).touch(exist_ok=True)

        with CaseLock(case_dir, actor):
            fresh_job, _ = load_finished_job(case_dir, case_id, run_id, allow_failed)
            if canonical_json(fresh_job.get("outputs")) != canonical_json(job.get("outputs")):
                raise NormalizationError("SOURCE_CHANGED_DURING_PARSE", "Execution output manifest changed during parsing", 3)
            for source in binding.selected_outputs:
                if sha256_file(source.path) != source.expected_sha256:
                    raise NormalizationError("SOURCE_CHANGED_DURING_PARSE", f"Source changed before publication: {source.relative_path}", 3)
            conn = connect(paths["db"])
            published = False
            old_index = paths["index"].read_bytes() if paths["index"].exists() else None
            try:
                migrate(conn, paths["db"]); verify_case(conn, case_id)
                conn.execute("BEGIN IMMEDIATE")
                final_existing = existing_ingestion(conn, case_id, run_id, binding.parser_id,
                                                    binding.parser_version, NORMALIZED_SCHEMA_VERSION)
                if final_existing and not reingest:
                    conn.rollback()
                    shutil.rmtree(staging, ignore_errors=True)
                    return {"ok": True, "deduplicated": True, "ingestion": dict(final_existing)}
                prior = latest_for_run_parser(conn, case_id, run_id, binding.parser_id)
                conn.execute(
                    """INSERT INTO ingestions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (ingestion_id, case_id, run_id, job.get("case_job_id"), job["tool_id"], str(job.get("tool_version", "")),
                     binding.parser_id, binding.parser_version, NORMALIZED_SCHEMA_VERSION, status, started_at, ended_at,
                     parsed["records"], parsed["rejected"], parsed["warnings"], parsed["duplicates"], len(binding.selected_outputs),
                     _relative(case_dir, final_dir / "parse-report.json"), _relative(case_dir, final_dir / "records.jsonl"),
                     _relative(case_dir, final_dir / "rejected.jsonl"), _relative(case_dir, final_dir / "source-manifest.json"),
                     prior["ingestion_id"] if prior else None, canonical_json(binding.metadata)),
                )
                source_ids = {}
                source_reports = {x["relative_path"]: x for x in parsed["sources"]}
                for ordinal, source in enumerate(binding.selected_outputs, 1):
                    source_id = f"{ingestion_id}-S{ordinal:03d}"; source_ids[source.relative_path] = source_id
                    sr = source_reports[source.relative_path]
                    conn.execute("INSERT INTO source_outputs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                 (source_id, ingestion_id, run_id, source.relative_path, str(source.path), source.expected_sha256,
                                  source.size_bytes, source.output_kind, source.format, source.parser_role, sr["pre_parse_sha256"],
                                  sr["post_parse_sha256"], sr["status"],))
                for record in _load_jsonl(staging / "records.jsonl"):
                    source_id = source_ids.get(record.get("source_relative_path"))
                    if not source_id:
                        raise NormalizationError("PUBLISH_ERROR", "Record references an unselected source output", 5)
                    insert_record(conn, ingestion_id, case_id, run_id, job.get("case_job_id"), source_id, record)
                for rejection in _load_jsonl(staging / "rejected.jsonl"):
                    conn.execute("""INSERT INTO rejections(ingestion_id,source_output_id,source_locator_json,raw_sha256,raw_excerpt,
                                  error_code,error_message,field_name,created_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                                 (ingestion_id, source_ids.get(rejection.get("source_relative_path")),
                                  canonical_json(rejection.get("source_locator", {})), rejection.get("raw_sha256"),
                                  rejection.get("raw_excerpt", "")[:MAX_REJECTION_EXCERPT], rejection["error_code"],
                                  rejection["error_message"], rejection.get("field_name"), rejection.get("created_at", now_iso())))
                os.replace(staging, final_dir); published = True
                _write_index(conn, case_dir, paths["index"])
                conn.commit()
            except Exception:
                conn.rollback()
                if published:
                    shutil.rmtree(final_dir, ignore_errors=True)
                if old_index is None:
                    paths["index"].unlink(missing_ok=True)
                else:
                    tmp = paths["index"].with_suffix(".restore.tmp"); tmp.write_bytes(old_index); os.replace(tmp, paths["index"])
                raise
            finally:
                conn.close()
            history_error = None
            try:
                _append_history(case_dir, case_id, {"ingestion_id": ingestion_id, "run_id": run_id, "status": status,
                                                    "record_count": parsed["records"], "rejected_count": parsed["rejected"]})
            except OSError as exc:
                # The committed ingestion remains authoritative; history is an auxiliary case log.
                history_error = str(exc)
        return {"ok": True, "deduplicated": False, "ingestion_id": ingestion_id, "status": status,
                "record_count": parsed["records"], "rejected_count": parsed["rejected"],
                "warning_count": parsed["warnings"], "duplicate_count": parsed["duplicates"],
                "ingestion_dir": str(final_dir), "database": str(paths["db"]), "history_error": history_error}
    except NormalizationError:
        if staging.exists():
            failure = {"failed_at": now_iso(), "error": traceback.format_exc(limit=3)}
            write_json_atomic(staging / "failure.json", failure)
        raise
    except Exception as exc:
        if staging.exists():
            write_json_atomic(staging / "failure.json", {"failed_at": now_iso(), "error": str(exc)})
        raise NormalizationError("PUBLISH_ERROR", str(exc), 5) from exc


def recover_case(root: Path, case_id: str, actor: str = "dfir_recover") -> dict:
    case_dir = resolve_case(Path(root), case_id)
    paths = ensure_case_layout(case_dir)
    moved = []
    missing_packages = []
    # Recovery is an explicit maintenance operation; it may break a lock left
    # behind by a crashed writer, while normal ingestion never does.
    with CaseLock(case_dir, actor, stale_seconds=0):
        conn = connect(paths["db"])
        try:
            migrate(conn, paths["db"]); verify_case(conn, case_id)
            committed = {row[0] for row in conn.execute("SELECT ingestion_id FROM ingestions")}
            missing_packages = sorted(ingestion_id for ingestion_id in committed
                                      if not (paths["ingestions"] / ingestion_id).is_dir())
            for directory in list(paths["staging"].iterdir()) + list(paths["ingestions"].iterdir()):
                if not directory.is_dir():
                    continue
                if directory.parent == paths["ingestions"] and directory.name in committed:
                    continue
                destination = paths["recovery"] / f"{directory.name}.orphan-{uuid.uuid4().hex[:8]}"
                os.replace(directory, destination); moved.append(str(destination))
            _write_index(conn, case_dir, paths["index"])
        finally:
            conn.close()
    return {"ok": True, "case_id": case_id, "orphan_packages_moved": moved,
            "missing_committed_packages": missing_packages, "index_rebuilt": True}
