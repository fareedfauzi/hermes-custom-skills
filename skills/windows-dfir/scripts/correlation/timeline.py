from __future__ import annotations

import base64
import csv
import io
import json
import os
import sqlite3
from collections import defaultdict
from pathlib import Path

from .common import (NS_TIMELINE, Phase4IError, Phase4ILock, atomic_replace_db, case_context, deterministic_id,
                     load_evidence_map, load_hosts, make_id, normalize_domain, normalize_host, normalize_path,
                     normalize_text, now_iso, open_ro, parse_iso, parse_jsonish, parse_filter_time, subdir_inside,
                     write_json_file)
from .entities import extract_record_entities

HIGH_VALUE_EVENT_IDS = {"1102", "4104", "4648", "4672", "4688", "4697", "4720", "4722", "4726", "4728", "4732",
                        "4738", "4740", "4756", "4767", "4778", "4779", "7045"}
MEDIUM_VALUE_EVENT_IDS = {"4624", "4625", "4768", "4769", "4771", "4776", "4688", "1", "3", "7", "8", "10", "11", "22", "23"}
SIGNIFICANT_SUBTYPES = {"prefetch", "shell_link", "jumplist", "recycle_bin_item"}


def _event_from_row(record: dict, ingestions: dict, evidence_ids: list[str], times: list[dict], host_map: dict) -> dict:
    rid = record["record_id"]
    ingestion_id = record["ingestion_id"]
    tool = ingestions.get(ingestion_id, {}).get("tool_id", "")
    raw_utc = record.get("primary_timestamp_utc")
    parsed = parse_iso(raw_utc)
    time_quality = record.get("time_quality") or "unknown"
    time_uncertain = parsed is None or time_quality != "exact"
    event_id = str(record.get("event_id")).strip() if record.get("event_id") not in (None, "") else ""
    if event_id.endswith(".0"):
        event_id = event_id[:-2]
    subtype = record.get("record_subtype") or ""
    evidence_status = record.get("evidence_status") or "parsed_evidence"
    significant = False
    reason = ""
    significance = "none"
    if evidence_status == "detection_result":
        significant, reason, significance = True, "detection_result_triage_lead", "high"
    elif event_id in HIGH_VALUE_EVENT_IDS:
        significant, reason, significance = True, f"high_value_event_id:{event_id}", "high"
    elif event_id in MEDIUM_VALUE_EVENT_IDS:
        significant, reason, significance = True, f"event_id:{event_id}", "medium"
    elif subtype in SIGNIFICANT_SUBTYPES:
        significant, reason, significance = True, f"artifact_subtype:{subtype}", "medium"
    attrs = parse_jsonish(record.get("attributes_json"), {})
    event = {
        "timeline_event_id": deterministic_id("T-", NS_TIMELINE, record.get("case_id", ""), ingestion_id, rid),
        "case_id": record.get("case_id"),
        "event_origin": "observed_record",
        "record_id": rid,
        "source_record_id": record.get("source_record_id"),
        "ingestion_id": ingestion_id,
        "run_id": record.get("run_id"),
        "case_job_id": record.get("case_job_id"),
        "source_tool": tool,
        "parser_id": ingestions.get(ingestion_id, {}).get("parser_id"),
        "parser_version": ingestions.get(ingestion_id, {}).get("parser_version"),
        "source_relative_path": record.get("source_relative_path"),
        "source_sha256": record.get("source_sha256"),
        "source_locator": parse_jsonish(record.get("source_locator_json"), {}),
        "evidence_ids": evidence_ids,
        "host_id": record.get("host_id"),
        "hostname": record.get("hostname"),
        "user_name": record.get("user_name"),
        "sid": record.get("sid"),
        "pid": record.get("pid"),
        "parent_pid": record.get("parent_pid"),
        "process_guid": record.get("process_guid"),
        "path_raw": record.get("path_raw"),
        "path_normalized": record.get("path_normalized"),
        "file_name": record.get("file_name"),
        "hash_sha256": record.get("hash_sha256"),
        "hash_md5": record.get("hash_md5"),
        "hash_sha1": record.get("hash_sha1"),
        "src_ip": record.get("src_ip"),
        "dst_ip": record.get("dst_ip"),
        "domain": record.get("domain"),
        "url": record.get("url"),
        "action": record.get("action"),
        "record_type": record.get("record_type"),
        "record_subtype": record.get("record_subtype"),
        "artifact_type": record.get("artifact_type"),
        "event_id": event_id or None,
        "evidence_status": evidence_status,
        "summary": record.get("summary"),
        "timestamp_raw": record.get("primary_timestamp_raw"),
        "timestamp_utc": parsed.isoformat().replace("+00:00", "Z") if parsed else None,
        "time_quality": time_quality,
        "timezone_source": record.get("timezone_source"),
        "timestamp_uncertain": bool(time_uncertain),
        "timestamps": times,
        "significant": significant,
        "significance": significance,
        "significant_reason": reason,
        "clock_conflict": False,
        "attributes_excerpt": {k: v for k, v in attrs.items() if k in ("EventRecordId", "EventRecordID", "RecordID", "RecordNumber", "EventId", "EventID", "Channel", "Level", "RuleTitle", "RuleID", "EventRecordId")} if isinstance(attrs, dict) else {},
    }
    return event


def _load_normalized(case_dir: Path, db_path: Path, case_id: str, host_map: dict):
    conn = open_ro(db_path, case_id)
    try:
        ingestions = {}
        for row in conn.execute("SELECT ingestion_id, tool_id, parser_id, parser_version, run_id, status, record_count FROM ingestions"):
            ingestions[row["ingestion_id"]] = dict(row)
        evidence_map = defaultdict(list)
        for row in conn.execute("SELECT ingestion_id, record_id, evidence_id FROM record_evidence"):
            evidence_map[(row["ingestion_id"], row["record_id"])].append(row["evidence_id"])
        times_map = defaultdict(list)
        for row in conn.execute("SELECT ingestion_id, record_id, ordinal, semantic, source_field, raw_value, utc_value, offset_minutes, timezone_name, epoch_name, precision, quality, conversion_status, assumption FROM record_times ORDER BY ingestion_id, record_id, ordinal"):
            d = dict(row)
            ing, rid = d.pop("ingestion_id"), d.pop("record_id")
            d.pop("ordinal", None)
            times_map[(ing, rid)].append(d)
        rows = conn.execute("""SELECT r.*, so.relative_path AS source_relative_path, so.sha256 AS source_sha256,
                                       so.absolute_path AS source_absolute_path
                                FROM v_latest_records r
                                LEFT JOIN source_outputs so ON so.source_output_id = r.source_output_id
                                ORDER BY r.ingestion_id, r.record_id""").fetchall()
        records = [dict(r) for r in rows]
        events = [_event_from_row(rec, ingestions, sorted(set(evidence_map.get((rec["ingestion_id"], rec["record_id"]), []))),
                                  times_map.get((rec["ingestion_id"], rec["record_id"]), []), host_map) for rec in records]
        entity_map = {}
        for rec in records:
            occ = extract_record_entities(rec, host_map, case_id)
            entity_map[(rec["ingestion_id"], rec["record_id"])] = occ
        return events, entity_map
    finally:
        conn.close()


def _detect_clock_discrepancies(events: list[dict], tolerance_seconds: float) -> list[dict]:
    groups = defaultdict(list)
    for ev in events:
        attrs = ev.get("attributes_excerpt") or {}
        evrec = None
        for key in ("EventRecordId", "EventRecordID", "RecordID", "RecordNumber", "EventRecordId"):
            if attrs.get(key) not in (None, ""):
                evrec = str(attrs.get(key))
                break
        if not evrec or not ev.get("event_id") or not ev.get("timestamp_utc") or ev.get("time_quality") != "exact":
            continue
        ev_ids = sorted(ev.get("evidence_ids") or [])
        if not ev_ids:
            continue
        natural = f"{'+'.join(ev_ids)}|{normalize_host(ev.get('hostname') or '')}|{ev.get('event_id')}|{evrec}"
        groups[natural].append(ev)
    discrepancies = []
    for natural, items in sorted(groups.items()):
        if len(items) < 2:
            continue
        parsed = [(ev, parse_iso(ev["timestamp_utc"])) for ev in items]
        parsed = [(ev, ts) for ev, ts in parsed if ts]
        if len(parsed) < 2:
            continue
        times = sorted(ts for _, ts in parsed)
        delta = (times[-1] - times[0]).total_seconds()
        if delta > tolerance_seconds:
            record_ids = sorted({ev["record_id"] for ev, _ in parsed})
            timestamps = sorted({ev["timestamp_utc"] for ev, _ in parsed})
            disc = {
                "discrepancy_id": "CLK-" + deterministic_id("", NS_TIMELINE, natural)[1:17],
                "natural_key": natural,
                "record_ids": record_ids,
                "timestamps_utc": timestamps,
                "delta_seconds": round(delta, 3),
                "tolerance_seconds": tolerance_seconds,
                "status": "unresolved_timestamp_discrepancy",
                "limitations": "Compare source semantics/timezone/precision and clock synchronization before alleging tampering (TS-006/TS-010).",
            }
            discrepancies.append(disc)
            for ev, _ in parsed:
                ev["clock_conflict"] = True
    return discrepancies


def build_timeline(root: str | Path, case_id: str, actor: str = "dfir_correlation", tolerance_seconds: float = 2.0) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    host_map = load_hosts(case_dir)
    events, entity_map = _load_normalized(case_dir, ctx["db_path"], case_id, host_map)
    discrepancies = _detect_clock_discrepancies(events, tolerance_seconds)
    conflict_ids = {rid for d in discrepancies for rid in d["record_ids"]}
    for ev in events:
        ev["clock_conflict"] = ev["record_id"] in conflict_ids
    timeline_dir = subdir_inside(case_dir, "timeline")
    db_path = timeline_dir / "timeline.sqlite3"
    jsonl_path = timeline_dir / "timeline.jsonl"
    summary_path = timeline_dir / "timeline-summary.json"
    annotations_path = timeline_dir / "annotations.jsonl"
    annotations = []
    if annotations_path.is_file():
        for line in annotations_path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip():
                try:
                    annotations.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    tmp_path = timeline_dir / f".timeline.sqlite3.tmp-{os.getpid()}"
    if tmp_path.exists():
        tmp_path.unlink()
    conn = sqlite3.connect(tmp_path)
    try:
        conn.executescript("""
        PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
        CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE timeline_events (
          timeline_event_id TEXT PRIMARY KEY, record_id TEXT NOT NULL, ingestion_id TEXT NOT NULL,
          timestamp_utc TEXT, primary_timestamp_raw TEXT, time_quality TEXT, timezone_source TEXT,
          timestamp_uncertain INTEGER NOT NULL, hostname TEXT, host_id TEXT, user_name TEXT, sid TEXT,
          record_type TEXT, record_subtype TEXT, artifact_type TEXT, evidence_status TEXT, event_id TEXT,
          source_tool TEXT, path_normalized TEXT, url TEXT, domain TEXT, summary TEXT,
          significant INTEGER NOT NULL, significance TEXT, significant_reason TEXT,
          clock_conflict INTEGER NOT NULL, json TEXT NOT NULL
        );
        CREATE INDEX timeline_ts_idx ON timeline_events(timestamp_utc);
        CREATE INDEX timeline_host_idx ON timeline_events(hostname);
        CREATE INDEX timeline_artifact_idx ON timeline_events(artifact_type);
        CREATE INDEX timeline_eventid_idx ON timeline_events(event_id);
        CREATE INDEX timeline_record_idx ON timeline_events(record_id);
        CREATE TABLE timeline_entities (
          timeline_event_id TEXT NOT NULL, entity_type TEXT NOT NULL, value_normalized TEXT NOT NULL,
          PRIMARY KEY (timeline_event_id, entity_type, value_normalized)
        );
        CREATE INDEX timeline_entities_lookup_idx ON timeline_entities(entity_type, value_normalized);
        CREATE TABLE timeline_annotations (
          annotation_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, actor TEXT NOT NULL,
          target_kind TEXT NOT NULL, target_id TEXT, timeline_event_id TEXT, record_id TEXT,
          kind TEXT NOT NULL, text TEXT NOT NULL
        );
        CREATE INDEX timeline_annotations_event_idx ON timeline_annotations(timeline_event_id);
        """)
        conn.execute("INSERT INTO metadata VALUES (?,?)", ("case_id", case_id))
        conn.execute("INSERT INTO metadata VALUES (?,?)", ("built_at", now_iso()))
        conn.execute("INSERT INTO metadata VALUES (?,?)", ("source_database", "parsed/case.sqlite3"))
        conn.execute("INSERT INTO metadata VALUES (?,?)", ("event_origin", "observed_record"))
        event_rows = []
        entity_rows = []
        for ev in events:
            ev_json = json.dumps(ev, ensure_ascii=False, sort_keys=True)
            event_rows.append((ev["timeline_event_id"], ev["record_id"], ev["ingestion_id"], ev["timestamp_utc"],
                               ev["timestamp_raw"], ev["time_quality"], ev["timezone_source"], int(ev["timestamp_uncertain"]),
                               ev.get("hostname"), ev.get("host_id"), ev.get("user_name"), ev.get("sid"), ev.get("record_type"),
                               ev.get("record_subtype"), ev.get("artifact_type"), ev.get("evidence_status"), ev.get("event_id"),
                               ev.get("source_tool"), ev.get("path_normalized"), ev.get("url"), ev.get("domain"), ev.get("summary"),
                               int(ev["significant"]), ev.get("significance"), ev.get("significant_reason"),
                               int(ev["clock_conflict"]), ev_json))
            for occ in entity_map.get((ev["ingestion_id"], ev["record_id"]), []):
                entity_rows.append((ev["timeline_event_id"], occ["entity_type"], occ["value"]))
        conn.executemany("INSERT INTO timeline_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", event_rows)
        conn.executemany("INSERT OR IGNORE INTO timeline_entities VALUES (?,?,?)", entity_rows)
        for ann in annotations:
            conn.execute("""INSERT OR REPLACE INTO timeline_annotations
                            (annotation_id, created_at, actor, target_kind, target_id, timeline_event_id, record_id, kind, text)
                            VALUES (?,?,?,?,?,?,?,?,?)""",
                         (ann.get("annotation_id"), ann.get("created_at"), ann.get("actor"), ann.get("target_kind"),
                          ann.get("target_id"), ann.get("timeline_event_id"), ann.get("record_id"), ann.get("kind", "note"), ann.get("text", "")))
        conn.commit()
    finally:
        conn.close()
    atomic_replace_db(tmp_path, db_path)
    with jsonl_path.open("w", encoding="utf-8", newline="\n") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False, sort_keys=True) + "\n")
    timed = [ev for ev in events if ev.get("timestamp_utc")]
    untimed = [ev for ev in events if not ev.get("timestamp_utc")]
    summary = {
        "schema": "windows-dfir-phase4i-timeline-summary.v1",
        "case_id": case_id,
        "generated_at": now_iso(),
        "generated_by": actor,
        "event_count": len(events),
        "timed_count": len(timed),
        "untimed_count": len(untimed),
        "significant_count": sum(1 for ev in events if ev["significant"]),
        "clock_discrepancy_count": len(discrepancies),
        "clock_discrepancies": discrepancies,
        "time_quality_counts": _count_by(events, "time_quality"),
        "event_origin": "observed_record",
        "inferred_relationships_location": "cases/<case_id>/correlation/correlation.json (separate from timeline events)",
        "timestamp_policy": "Original timestamp_raw/timezone/semantics preserved; UTC is secondary; unknown timezone remains untimed and is not assigned a UTC instant.",
        "built_from": str(ctx["db_path"]),
        "timeline_db": str(db_path),
        "timeline_jsonl": str(jsonl_path),
    }
    write_json_file(summary_path, summary)
    return summary


def _count_by(events, key):
    counts = {}
    for ev in events:
        value = str(ev.get(key))
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _open_timeline(case_dir: Path, case_id: str) -> sqlite3.Connection:
    path = case_dir / "timeline" / "timeline.sqlite3"
    if not path.is_file():
        raise Phase4IError("TIMELINE_NOT_BUILT", "Timeline not built; run timeline-build first", 3)
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    row = conn.execute("SELECT value FROM metadata WHERE key='case_id'").fetchone()
    if not row or row["value"] != case_id:
        conn.close()
        raise Phase4IError("CASE_ISOLATION_VIOLATION", "Timeline database case_id mismatch", 3)
    return conn


def query_timeline(root: str | Path, case_id: str, *, start: str | None = None, end: str | None = None,
                   host: str | None = None, artifact: str | None = None, record_type: str | None = None,
                   event_id: str | None = None, entity_type: str | None = None, entity_value: str | None = None,
                   text: str | None = None, significant_only: bool = False, include_untimed: bool = False,
                   limit: int = 100, cursor: str | None = None, order: str = "asc") -> dict:
    if not isinstance(limit, int) or limit < 1 or limit > 1000:
        raise Phase4IError("INVALID_QUERY", "Timeline query limit must be 1..1000")
    if order not in ("asc", "desc"):
        raise Phase4IError("INVALID_QUERY", "order must be asc or desc")
    if entity_value and not entity_type:
        raise Phase4IError("INVALID_QUERY", "--entity-type is required with --entity-value")
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    conn = _open_timeline(case_dir, case_id)
    try:
        where, params = [], []
        if start:
            where.append("timestamp_utc >= ?"); params.append(parse_filter_time(start).isoformat().replace("+00:00", "Z"))
        if end:
            where.append("timestamp_utc <= ?"); params.append(parse_filter_time(end).isoformat().replace("+00:00", "Z"))
        if not include_untimed and not start and not end:
            where.append("timestamp_utc IS NOT NULL")
        if host:
            where.append("lower(hostname)=?"); params.append(normalize_host(host))
        if artifact:
            where.append("lower(artifact_type)=?"); params.append(normalize_text(artifact))
        if record_type:
            where.append("lower(record_type)=?"); params.append(normalize_text(record_type))
        if event_id:
            where.append("event_id=?"); params.append(str(event_id))
        if significant_only:
            where.append("significant=1")
        if text:
            q = f"%{normalize_text(text)}%"
            where.append("(lower(coalesce(summary,'')) LIKE ? OR lower(coalesce(path_normalized,'')) LIKE ? OR lower(coalesce(url,'')) LIKE ? OR lower(coalesce(domain,'')) LIKE ?)")
            params.extend([q, q, q, q])
        if entity_type and entity_value:
            where.append("EXISTS (SELECT 1 FROM timeline_entities te WHERE te.timeline_event_id = timeline_events.timeline_event_id AND te.entity_type=? AND te.value_normalized=?)")
            params.extend([normalize_text(entity_type), normalize_text(entity_value)])
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        total = conn.execute("SELECT COUNT(*) FROM timeline_events" + where_sql, params).fetchone()[0]
        offset = 0
        if cursor:
            try:
                decoded = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode("utf-8")
                offset = int(json.loads(decoded).get("offset", 0))
            except Exception as exc:
                raise Phase4IError("INVALID_QUERY", "Invalid timeline cursor") from exc
            if offset < 0:
                raise Phase4IError("INVALID_QUERY", "Invalid timeline cursor")
        direction = "DESC" if order == "desc" else "ASC"
        sql = (f"SELECT * FROM timeline_events{where_sql} "
               f"ORDER BY (timestamp_utc IS NULL) ASC, timestamp_utc {direction}, timeline_event_id {direction} "
               f"LIMIT ? OFFSET ?")
        rows = conn.execute(sql, [*params, limit + 1, offset]).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        events = []
        for row in rows:
            ev = json.loads(row["json"])
            anns = [dict(a) for a in conn.execute("SELECT * FROM timeline_annotations WHERE timeline_event_id=? ORDER BY created_at, annotation_id", (row["timeline_event_id"],))]
            ev["annotations"] = anns
            events.append(ev)
        next_cursor = None
        if more:
            next_cursor = base64.urlsafe_b64encode(json.dumps({"offset": offset + limit}, separators=(",", ":")).encode()).decode().rstrip("=")
        return {
            "case_id": case_id, "count": len(events), "total_matching": total, "limit": limit,
            "next_cursor": next_cursor, "order": order,
            "filters": {k: v for k, v in {"start": start, "end": end, "host": host, "artifact": artifact,
                                            "record_type": record_type, "event_id": event_id, "entity_type": entity_type,
                                            "entity_value": entity_value, "text": text, "significant_only": significant_only,
                                            "include_untimed": include_untimed}.items() if v not in (None, False, "")},
            "events": events,
        }
    finally:
        conn.close()


def add_annotation(root: str | Path, case_id: str, actor: str, text: str, *, timeline_event_id: str | None = None,
                   record_id: str | None = None, kind: str = "note") -> dict:
    if not str(text or "").strip():
        raise Phase4IError("EMPTY_ANNOTATION", "Annotation text must not be empty")
    if kind not in ("note", "question", "hypothesis", "finding_reference"):
        raise Phase4IError("INVALID_ANNOTATION", "kind must be note|question|hypothesis|finding_reference")
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    conn = _open_timeline(case_dir, case_id)
    try:
        if timeline_event_id:
            row = conn.execute("SELECT timeline_event_id, record_id FROM timeline_events WHERE timeline_event_id=?", (timeline_event_id,)).fetchone()
            if not row:
                raise Phase4IError("TIMELINE_EVENT_NOT_FOUND", f"Timeline event not found: {timeline_event_id}")
            target = {"timeline_event_id": row["timeline_event_id"], "record_id": row["record_id"], "target_kind": "event", "target_id": timeline_event_id}
        elif record_id:
            rows = conn.execute("SELECT timeline_event_id, record_id FROM timeline_events WHERE record_id=?", (record_id,)).fetchall()
            if not rows:
                raise Phase4IError("TIMELINE_EVENT_NOT_FOUND", f"No timeline event for record: {record_id}")
            target = {"timeline_event_id": rows[0]["timeline_event_id"], "record_id": record_id, "target_kind": "record", "target_id": record_id}
        else:
            target = {"timeline_event_id": None, "record_id": None, "target_kind": "case", "target_id": case_id}
    finally:
        conn.close()
    ann = {"annotation_id": make_id("ANN-", 8), "created_at": now_iso(), "actor": actor,
           "target_kind": target["target_kind"], "target_id": target["target_id"],
           "timeline_event_id": target["timeline_event_id"], "record_id": target["record_id"],
           "kind": kind, "text": str(text)[:4000]}
    timeline_dir = subdir_inside(case_dir, "timeline")
    annotations_path = timeline_dir / "annotations.jsonl"
    with Phase4ILock(case_dir, actor):
        with annotations_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(ann, ensure_ascii=False, sort_keys=True) + "\n")
        db_path = timeline_dir / "timeline.sqlite3"
        if db_path.is_file():
            conn2 = sqlite3.connect(str(db_path))
            try:
                conn2.execute("""INSERT OR REPLACE INTO timeline_annotations
                                 (annotation_id, created_at, actor, target_kind, target_id, timeline_event_id, record_id, kind, text)
                                 VALUES (?,?,?,?,?,?,?,?,?)""",
                              (ann["annotation_id"], ann["created_at"], ann["actor"], ann["target_kind"], ann["target_id"],
                               ann["timeline_event_id"], ann["record_id"], ann["kind"], ann["text"]))
                conn2.commit()
            finally:
                conn2.close()
    return ann


def export_timeline(root: str | Path, case_id: str, fmt: str, *, filters: dict | None = None, limit: int = 200,
                    out_path: str | None = None) -> dict:
    if fmt not in ("csv", "json", "md"):
        raise Phase4IError("INVALID_EXPORT_FORMAT", "format must be csv|json|md")
    if not 1 <= limit <= 1000:
        raise Phase4IError("INVALID_QUERY", "Export limit must be 1..1000")
    filters = filters or {}
    result = query_timeline(root, case_id, limit=limit, **filters)
    ctx = case_context(root, case_id)
    timeline_dir = subdir_inside(ctx["case_dir"], "timeline")
    exports_dir = subdir_inside(ctx["case_dir"], "timeline/exports")
    if out_path:
        target = Path(out_path)
        try:
            resolved_parent = target.resolve(strict=False)
            resolved_parent.relative_to(exports_dir.resolve())
        except ValueError as exc:
            raise Phase4IError("OUTPUT_PATH_ESCAPE", "Export path must be inside case timeline/exports", 3) from exc
    else:
        target = exports_dir / f"timeline-{make_id('', 6)}.{fmt}"
    events = result["events"]
    if fmt == "json":
        content = json.dumps({"case_id": case_id, "filters": result["filters"], "total_matching": result["total_matching"],
                              "count": result["count"], "events": events}, ensure_ascii=False, indent=2)
    elif fmt == "csv":
        fields = ["timeline_event_id", "timestamp_utc", "timestamp_raw", "time_quality", "timestamp_uncertain",
                  "hostname", "user_name", "sid", "record_type", "record_subtype", "artifact_type", "event_id",
                  "evidence_status", "source_tool", "record_id", "ingestion_id", "evidence_ids", "path_raw", "url", "domain",
                  "summary", "significant", "significant_reason", "clock_conflict"]
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for ev in events:
            row = dict(ev)
            row["evidence_ids"] = ";".join(ev.get("evidence_ids") or [])
            w.writerow(row)
        content = buf.getvalue()
    else:
        lines = [f"# Timeline Export — {case_id}", "", f"Filters: `{json.dumps(result['filters'], sort_keys=True)}`  ",
                 f"Showing {result['count']} of {result['total_matching']} matching events (limit {limit}).", "",
                 "> Observed records only; timestamps preserve original/timezone quality. Inferred relationships are in correlation output, not this table.", "",
                 "| timeline_event_id | timestamp_utc | raw | quality | host | artifact | event_id | status | summary | record_id |",
                 "|---|---|---|---|---|---|---|---|---|---|"]
        def esc(v):
            return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
        for ev in events:
            lines.append("| " + " | ".join(esc(ev.get(k)) for k in ("timeline_event_id", "timestamp_utc", "timestamp_raw", "time_quality",
                                                                    "hostname", "artifact_type", "event_id", "evidence_status", "summary", "record_id")) + " |")
        content = "\n".join(lines) + "\n"
    target.write_text(content, encoding="utf-8", newline="\n")
    import hashlib
    return {"path": str(target), "format": fmt, "count": result["count"], "total_matching": result["total_matching"],
            "bytes": target.stat().st_size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}
