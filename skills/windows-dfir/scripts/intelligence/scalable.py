from __future__ import annotations

"""Phase 5E-A SQL-side, bounded-memory correlation engine.

The engine streams GROUP BY result sets with fetchmany(batch_size), keeps only
one group's record references in Python at a time and persists durable
checkpoints after each bounded chunk. Temporary SQLite storage is file-backed
(connection PRAGMA temp_store=FILE) for large sorts/groupings.
"""

import json
import time

from .common import bounded_limit
from .store import checkpoint, stable_id

try:  # Linux
    import resource as _resource
except Exception:  # pragma: no cover
    _resource = None

SCHEMA_VERSION = "5E.1"

ROW_COLS = ("ingestion_id", "record_id", "hostname", "record_type", "record_subtype",
            "artifact_type", "event_id", "evidence_status", "path_normalized", "path_raw",
            "hash_sha256", "pid", "timestamp_utc", "time_quality", "attributes_json",
            "evidence_roots_json", "source_tools_json", "user_name", "sid", "src_ip",
            "dst_ip", "domain", "url", "action", "summary")

JSON = "CASE WHEN json_valid(attributes_json) THEN json_extract(attributes_json,'{path}') END"
ERID = f"COALESCE({JSON.format(path='$.EventRecordId')}, {JSON.format(path='$.EventID')}, {JSON.format(path='$.Rule')}, '')"
LOGON_ID = JSON.format(path="$.LogonId")
TARGET_USER = f"COALESCE({JSON.format(path='$.TargetUserName')}, {JSON.format(path='$.SubjectUserName')}, user_name, '')"
SERVICE = f"COALESCE({JSON.format(path='$.ServiceName')}, {JSON.format(path='$.TaskName')}, {JSON.format(path='$.TargetObject')}, path_normalized, '')"

EVIDENCE_GAP_FAMILIES = [
    ("memory_dump", "Memory acquisition/analysis", ["memory"]),
    ("pcap", "Network capture", ["pcap", "network"]),
    ("disk_image", "Disk image / filesystem provenance", ["disk", "mft", "filesystem"]),
]


def _rows_to_dicts(rows):
    return [dict(r) for r in rows]


def _attrs(r):
    try:
        v = json.loads(r.get("attributes_json") or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _roots(r):
    try:
        v = json.loads(r.get("evidence_roots_json") or "[]")
        if isinstance(v, list):
            return sorted({str(x) for x in v if x})
        if isinstance(v, str):
            return sorted({x for x in v.split(",") if x})
    except Exception:
        pass
    return []


def _tools(r):
    try:
        v = json.loads(r.get("source_tools_json") or "[]")
        return sorted({str(x) for x in v if x}) if isinstance(v, list) else []
    except Exception:
        return []


def _ref(r):
    return {
        "ingestion_id": r["ingestion_id"], "record_id": r["record_id"],
        "hostname": r.get("hostname"), "timestamp_utc": r.get("timestamp_utc"),
        "evidence_roots": _roots(r), "record_type": r.get("record_type"),
        "source_tools": _tools(r),
    }


def _root_count(rows):
    s = set()
    for r in rows:
        s.update(_roots(r))
    return len(s)


def _confidence(roots, *, has_conflict=False, relationship="inference"):
    if has_conflict:
        return "low", "Conflicting evidence present; relationship remains provisional."
    if roots >= 3:
        return "very_high", f"{roots} independent evidence-root groups."
    if roots == 2:
        return "high", "2 independent evidence-root groups."
    if roots == 1:
        conf = "low" if relationship == "duplicate_detection" else "medium"
        return conf, "Single evidence-root group; related records are not independent corroboration."
    return "low", "No independent evidence root available."


def _insert_item(intel, table, id_col, item, record_refs=None, host_override=None):
    """Insert one derived item and its composite record map for selective refresh."""
    intel.execute(f"INSERT OR REPLACE INTO {table} ({id_col},payload_json) VALUES(?,?)",
                  (item[id_col], json.dumps(item, sort_keys=True)))
    refs = record_refs if record_refs is not None else item.get("record_refs", [])
    for ref in refs:
        intel.execute(
            "INSERT OR IGNORE INTO correlation_refs(item_table,item_id,ingestion_id,record_id,hostname) VALUES(?,?,?,?,?)",
            (table, item[id_col], ref["ingestion_id"], ref["record_id"],
             str(host_override or ref.get("hostname") or "").lower()))


def _add_group(intel, kind, rows, roots, confidence, rationale, extra=None, rule_id=None):
    sorted_rows = sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))
    payload = {
        "group_id": stable_id("CG-", {"kind": kind, "refs": [[r["ingestion_id"], r["record_id"]] for r in sorted_rows]}),
        "kind": kind, "confidence": confidence, "confidence_rationale": rationale,
        "independent_evidence_roots": roots, "causation_claimed": False,
        "record_refs": [_ref(r) for r in sorted_rows],
    }
    if rule_id:
        payload["rule_id"] = rule_id
    if extra:
        payload.update(extra)
    _insert_item(intel, "correlation_groups", "group_id", payload)
    return payload


def _add_relationship(intel, typ, key, rows, roots, confidence, rationale, **extra):
    payload = {
        "relationship_id": stable_id("REL-", {"kind": typ, "key": key}),
        "relationship_type": typ, "status": extra.pop("status", "inference"),
        "causation_claimed": False, "confidence": confidence,
        "confidence_rationale": rationale, "independent_evidence_roots": roots,
        "dedupe_key": key, "record_refs": [_ref(r) for r in
                                           sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))],
    }
    payload.update(extra)
    _insert_item(intel, "relationships", "relationship_id", payload)
    return payload


def _add_contradiction(intel, typ, key, rows, detail, host=None, confidence="medium"):
    sorted_rows = sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))
    refs = [_ref(r) for r in sorted_rows]
    host_val = host or (sorted({(r.get("hostname") or "").lower() for r in sorted_rows if r.get("hostname")}) or [None])[0]
    payload = {
        "contradiction_id": stable_id("CON-", {"type": typ, "key": key,
                                               "refs": [[r["ingestion_id"], r["record_id"]] for r in sorted_rows]}),
        "contradiction_type": typ, "key": key, "host": host_val, "detail": detail,
        "confidence": confidence, "confidence_label": confidence,
        "confidence_rationale": "Deterministic normalization conflict; resolve with source review before promotion.",
        "negative_proof": False, "causation_claimed": False,
        "record_refs": refs, "records": refs,
    }
    _insert_item(intel, "contradictions", "contradiction_id", payload)
    return payload


def _add_gap(intel, payload):
    _insert_item(intel, "evidence_gaps", "gap_id", payload, record_refs=None)
    # Gap record refs are optional and not used for host-scoped invalidation.
    try:
        for ref in payload.get("record_refs", []):
            intel.execute(
                "INSERT OR IGNORE INTO correlation_refs(item_table,item_id,ingestion_id,record_id,hostname) VALUES(?,?,?,?,?)",
                ("evidence_gaps", payload["gap_id"], ref["ingestion_id"], ref["record_id"],
                 str(ref.get("hostname") or "").lower()))
    except Exception:
        pass


class _Budget:
    def __init__(self, max_seconds=None, memory_budget_mb=None, cancel_event=None, max_group_records=None):
        self.started = time.monotonic()
        self.max_seconds = max_seconds
        self.memory_budget_mb = memory_budget_mb
        self.cancel_event = cancel_event
        self.max_group_records = max_group_records
        self.group_limits = []

    def stop_reason(self):
        if self.cancel_event is not None and self.cancel_event.is_set():
            return "cancelled"
        if self.max_seconds is not None and (time.monotonic() - self.started) >= float(self.max_seconds):
            return "time_budget_exceeded"
        if self.memory_budget_mb is not None and _resource is not None:
            rss = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss / 1024.0
            if rss >= float(self.memory_budget_mb):
                return "memory_budget_exceeded"
        return None


def _host_where(hosts, col="lower(hostname)"):
    if not hosts:
        return "", []
    vals = sorted({str(h).lower() for h in hosts if h})
    if not vals:
        return "", []
    return f" AND {col} IN ({','.join('?' for _ in vals)})", vals


def _reflect_hosts(intel, hosts):
    if not hosts:
        return
    vals = sorted({str(h).lower() for h in hosts if h})
    ph = ",".join("?" for _ in vals)
    for table, idcol in (("correlation_groups", "group_id"), ("relationships", "relationship_id"),
                         ("contradictions", "contradiction_id"), ("evidence_gaps", "gap_id")):
        intel.execute(f"DELETE FROM {table} WHERE {idcol} IN (SELECT DISTINCT item_id FROM correlation_refs WHERE item_table=? AND hostname IN ({ph}))",
                      [table] + vals)
    intel.execute(f"DELETE FROM correlation_refs WHERE hostname IN ({ph})", vals)
    intel.commit()


def _having_ok(expr, rows):
    e = " ".join(str(expr).lower().split())
    n = len(rows)
    if e in ("count(*)>=1", "count(*)>=2", "count(*)>1"):
        return n >= 2 if (">=2" in e or ">1" in e) else n >= 1
    if e in ("count(distinct record_id)>=2", "count(distinct record_id)>1"):
        return len({r["record_id"] for r in rows}) >= 2
    if e == "count(distinct timestamp_utc)>1":
        return len({r["timestamp_utc"] for r in rows}) > 1
    if e == "count(distinct lower(hash_sha256))>1":
        return len({(r.get("hash_sha256") or "").lower() for r in rows}) > 1
    if e == "count(distinct path_normalized)>1":
        return len({r.get("path_normalized") for r in rows}) > 1
    return True


def _iter_grouped(intel, key_exprs, where, params, having, batch_size, *, host_clause="", host_params=None, budget=None):
    """Yield (key_tuple, rows, count) in one ordered streaming pass.

    Sorting is done once in SQLite using file-backed temporary storage; only the
    current group's rows are held in Python memory.  If budget.max_group_records
    is reached, the group is bounded and the limit is recorded for explicit
    incomplete-processing status (never silently discarded).
    """
    nk = len(key_exprs)
    keys_sql = ", ".join(f"{e} AS k{i}" for i, e in enumerate(key_exprs))
    order_sql = ", ".join(key_exprs)
    sql = (f"SELECT {keys_sql}, {','.join(ROW_COLS)} FROM indexed_records "
           f"WHERE {where}{host_clause} ORDER BY {order_sql}, timestamp_utc, ingestion_id, record_id")
    cursor = intel.execute(sql, list(params) + list(host_params or []))
    current_key = None
    current_rows = []
    omitted = 0
    max_group = getattr(budget, "max_group_records", None) if budget is not None else None

    def emit(key, rows, omitted_count=0):
        if not _having_ok(having, rows):
            return None
        if omitted_count:
            key_obj = [str(x) for x in key]
            if budget is not None:
                budget.group_limits.append({"key": key_obj, "retained": len(rows),
                                             "omitted": omitted_count,
                                             "total_seen": len(rows) + omitted_count})
        return key, rows, len(rows) + omitted_count

    while True:
        batch = cursor.fetchmany(batch_size)
        if not batch:
            break
        for row in batch:
            key = tuple(row[i] for i in range(nk))
            rec = {c: row[nk + i] for i, c in enumerate(ROW_COLS)}
            if current_key is None:
                current_key = key; current_rows = [rec]; omitted = 0
            elif key == current_key:
                if max_group is not None and len(current_rows) >= int(max_group):
                    omitted += 1
                else:
                    current_rows.append(rec)
            else:
                out = emit(current_key, current_rows, omitted)
                if out is not None:
                    yield out
                current_key = key; current_rows = [rec]; omitted = 0
    if current_key is not None:
        out = emit(current_key, current_rows, omitted)
        if out is not None:
            yield out


def _stage_duplicate(intel, batch_size, host_clause, host_params, start_offset, budget, max_groups):
    where = "(record_type='detection' OR evidence_status='detection_result')"
    keys = ["lower(COALESCE(hostname,''))", "COALESCE(event_id,'')", ERID]
    processed = 0
    skipped = 0
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(*)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        if len({(r["ingestion_id"], r["record_id"]) for r in rows}) >= 2:
            roots = _root_count(rows)
            conf, rat = _confidence(roots, relationship="duplicate_detection")
            if roots <= 1:
                conf, rat = "low", "Duplicate detections are backed by the same underlying evidence root; not independent corroboration."
            _add_group(intel, "duplicate_detection", rows, roots, conf, rat,
                       {"dedupe_key": {"host": key[0], "event_id": key[1], "event_record_id": key[2]},
                        "note": "Duplicate detections are retained as one evidence-root group."}, rule_id="5E-CR-001")
        processed += 1
    return processed, skipped + processed


def _stage_path_hash(intel, batch_size, host_clause, host_params, start_offset, budget, max_groups):
    where = "path_normalized IS NOT NULL AND hash_sha256 IS NOT NULL AND record_type IN ('process','file','browser_download')"
    keys = ["lower(COALESCE(hostname,''))", "path_normalized", "lower(hash_sha256)"]
    processed = skipped = 0
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(DISTINCT record_id)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        roots = _root_count(rows)
        if roots >= 2:
            conf, rat = _confidence(roots)
            _add_group(intel, "path_hash_corroboration", rows, roots, conf, rat,
                       {"dedupe_key": {"host": key[0], "path": key[1], "sha256": key[2]}}, rule_id="5E-CR-002")
            _add_relationship(intel, "path_hash_corroboration", key, rows, roots, conf, rat,
                              status="inference", independent_evidence_roots=roots)
        processed += 1
    return processed, skipped + processed


def _stage_contradictions(intel, batch_size, host_clause, host_params, start_offset, budget, max_groups):
    # Timestamp conflicts (same host, event_id, EventRecordId, distinct exact timestamps).
    where_t = f"timestamp_utc IS NOT NULL AND event_id IS NOT NULL AND {ERID} IS NOT NULL AND {ERID} != ''"
    keys_t = ["lower(COALESCE(hostname,''))", "COALESCE(event_id,'')", ERID]
    processed = skipped = 0
    for key, rows, cnt in _iter_grouped(intel, keys_t, where_t, [], "COUNT(DISTINCT timestamp_utc)>1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        times = sorted({r["timestamp_utc"] for r in rows if r.get("timestamp_utc")})
        _add_contradiction(intel, "timestamp_conflict", ":".join(str(x or "") for x in key), rows,
                           f"Same event identity has conflicting exact timestamps: {times}", host=key[0])
        processed += 1
    # Hash conflicts.
    where_h = "path_normalized IS NOT NULL AND hash_sha256 IS NOT NULL AND hash_sha256 != ''"
    keys_h = ["lower(COALESCE(hostname,''))", "path_normalized"]
    for key, rows, cnt in _iter_grouped(intel, keys_h, where_h, [], "COUNT(DISTINCT lower(hash_sha256))>1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        hashes = sorted({(r.get("hash_sha256") or "").lower() for r in rows})
        _add_contradiction(intel, "hash_conflict", ":".join(str(x or "") for x in key), rows,
                           f"Same host/path has conflicting SHA256 values: {hashes}", host=key[0])
        processed += 1
    # PID reuse.
    where_p = "pid IS NOT NULL AND path_normalized IS NOT NULL AND record_type='process'"
    keys_p = ["lower(COALESCE(hostname,''))", "pid"]
    for key, rows, cnt in _iter_grouped(intel, keys_p, where_p, [], "COUNT(DISTINCT path_normalized)>1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        paths = sorted({r["path_normalized"] for r in rows if r.get("path_normalized")})
        _add_contradiction(intel, "pid_reuse", f"{key[0]}:pid={key[1]}", rows,
                           f"PID {key[1]} on host {key[0]} references multiple paths: {paths}", host=key[0])
        _add_relationship(intel, "pid_reuse_observation", key, rows, _root_count(rows), "low",
                          "PID reuse observed on same host; PID alone is not a durable process identity.",
                          status="inference", independent_evidence_roots=_root_count(rows))
        processed += 1
    return processed, skipped + processed


def _stage_advanced(intel, batch_size, host_clause, host_params, start_offset, budget, max_groups):
    processed = skipped = 0
    # 1) Process execution artifact groups across multiple artifact families.
    where = "path_normalized IS NOT NULL AND record_type IN ('process','file')"
    keys = ["lower(COALESCE(hostname,''))", "path_normalized", "COALESCE(lower(hash_sha256),'')"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(DISTINCT record_id)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        arts = sorted({(r.get("artifact_type") or r.get("record_subtype") or "").lower() for r in rows})
        presence_only = set(arts).issubset({"amcache", "shimcache", "windows_amcache", "windows_shimcache",
                                            "application_compatibility", "amcache_parser", "shimcache_parser"}) and bool(arts)
        roots = _root_count(rows)
        if presence_only:
            conf, rat = "low", "Amcache/Shimcache presence alone is not definitive proof of execution."
        else:
            conf, rat = _confidence(roots)
            if conf == "very_high":
                conf = "high"
        _add_group(intel, "process_artifact_corroboration", rows, roots, conf, rat,
                   {"artifact_types": arts, "presence_only_artifacts": presence_only,
                    "limitation": "Presence artifacts (Amcache/Shimcache) are not proof of execution."},
                   rule_id="5E-CR-006")
        _add_relationship(intel, "process_artifact_corroboration", key, rows, roots, conf, rat,
                          artifact_types=arts, presence_only_artifacts=presence_only)
        processed += 1
    # 2) Persistence mechanism groups.
    where = ("((record_type='persistence') OR (record_type='registry' AND ("
             "record_subtype LIKE '%service%' OR record_subtype LIKE '%run%' OR record_subtype LIKE '%task%' "
             "OR record_subtype LIKE '%winlogon%' OR record_subtype LIKE '%ifeo%' OR record_subtype LIKE '%appinit%' "
             "OR record_subtype LIKE '%com%' OR path_normalized LIKE '%\\\\run%' OR path_normalized LIKE '%winlogon%' "
             "OR path_normalized LIKE '%image file execution options%' OR path_normalized LIKE '%appinit%' "
             "OR path_normalized LIKE '%currentversion\\\\run%')) OR event_id IN ('7045','4698','4699','4702','5001') "
             "OR record_subtype LIKE '%schedule%' OR record_subtype LIKE '%startup%' OR record_subtype LIKE '%wmi%' "
             "OR record_subtype LIKE '%service%' OR record_subtype LIKE '%persistence%') "
             f"AND ({SERVICE} != '' OR path_normalized IS NOT NULL OR event_id IS NOT NULL)")
    keys = ["lower(COALESCE(hostname,''))", SERVICE, "COALESCE(record_subtype,'')"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(*)>=1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        arts = sorted({(r.get("artifact_type") or r.get("record_subtype") or r.get("record_type") or "").lower() for r in rows})
        activation = any((r.get("event_id") or "") in {"7045", "4698", "4699", "4702", "5001"} or
                         r.get("record_type") in {"process", "detection"} or r.get("evidence_status") == "detection_result"
                         for r in rows)
        roots = _root_count(rows)
        conf, rat = _confidence(roots, relationship="persistence")
        if not activation:
            conf = "low" if roots <= 1 else conf
            rat = "Persistence configuration observed; activation/execution not established by configuration alone."
        elif roots < 2:
            conf, rat = "medium", "Persistence configuration plus activation observation from one evidence source."
        _add_group(intel, "persistence_mechanism_group", rows, roots, conf, rat,
                   {"entity": key[1], "artifact_types": arts, "activation_observed": activation,
                    "limitations": ["Configuration presence is not proof of execution or malicious intent."]},
                   rule_id="5E-CR-007")
        if len(rows) >= 2 or activation:
            _add_relationship(intel, "persistence_activation_link" if activation else "persistence_mechanism_group",
                              key, rows, roots, conf, rat, activation_observed=activation, artifact_types=arts)
        processed += 1
    # 3) File activity sequences.
    where = ("path_normalized IS NOT NULL AND (record_type IN ('file','filesystem') OR record_subtype LIKE '%mft%' "
             "OR record_subtype LIKE '%usn%' OR record_subtype LIKE '%recycle%' OR record_subtype LIKE '%lnk%' "
             "OR record_subtype LIKE '%jump%' OR record_subtype LIKE '%shellbag%')")
    keys = ["lower(COALESCE(hostname,''))", "path_normalized"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(DISTINCT record_id)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        roots = _root_count(rows)
        conf, rat = _confidence(roots)
        actions = sorted({(r.get("action") or "").lower() for r in rows if r.get("action")})
        _add_group(intel, "file_activity_sequence", rows, roots, conf, rat,
                   {"path": key[1], "actions": actions,
                    "limitation": "Temporal ordering is observational; timestamp proximity does not establish causation."},
                   rule_id="5E-CR-008")
        _add_relationship(intel, "file_activity_sequence", key, rows, roots, conf, rat,
                          actions=actions, timestamps=sorted({r.get("timestamp_utc") for r in rows if r.get("timestamp_utc")}))
        processed += 1
    # 4) Authentication session groups.
    where = ("(event_id IN ('4624','4625','4626','4627','4634','4647','4648','4672','4768','4769','4771','4776','4778','4779','1149') "
             "OR record_subtype LIKE '%logon%' OR record_subtype LIKE '%auth%' OR record_subtype LIKE '%rdp%') "
             f"AND ({LOGON_ID} IS NOT NULL AND {LOGON_ID} != '')")
    keys = ["lower(COALESCE(hostname,''))", f"lower(COALESCE({TARGET_USER},''))", f"COALESCE({LOGON_ID},'')"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(DISTINCT record_id)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        roots = _root_count(rows)
        conf, rat = _confidence(roots)
        event_ids = sorted({str(r.get("event_id")) for r in rows if r.get("event_id")})
        _add_group(intel, "authentication_session", rows, roots, conf, rat,
                   {"account": key[1], "logon_id": key[2], "event_ids": event_ids,
                    "limitation": "Authentication events may reflect service accounts or routine activity; no automatic compromise conclusion."},
                   rule_id="5E-CR-009")
        _add_relationship(intel, "authentication_session", key, rows, roots, conf, rat, event_ids=event_ids)
        processed += 1
    # 5) Network endpoint relationships.
    where = ("(record_type='network' OR record_subtype LIKE '%network%' OR artifact_type LIKE '%network%' "
             "OR dst_ip IS NOT NULL OR domain IS NOT NULL) AND (COALESCE(domain,dst_ip,src_ip) IS NOT NULL)")
    keys = ["lower(COALESCE(hostname,''))", "COALESCE(lower(domain),dst_ip,src_ip)",
            "COALESCE(process_guid, CAST(pid AS TEXT), path_normalized, '')"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(*)>=1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        roots = _root_count(rows)
        conf, rat = _confidence(roots, relationship="network")
        if roots <= 1:
            conf = "low"
            rat = "Network endpoint relationship from a single evidence source; shared infrastructure/NAT/DHCP caveats apply."
        _add_group(intel, "network_endpoint_relationship", rows, roots, conf, rat,
                   {"endpoint": key[1], "process_key": key[2],
                    "limitation": "A network connection is not proof of command-and-control; shared IP/domain infrastructure is common."},
                   rule_id="5E-CR-010")
        if len(rows) >= 2 or (key[2] and key[1]):
            _add_relationship(intel, "network_endpoint_relationship", key, rows, roots, conf, rat,
                              endpoint=key[1], process_key=key[2])
        processed += 1
    # 6) Memory/compromise assessment groups.
    where = ("(artifact_type LIKE '%memory%' OR record_type IN ('memory','compromise') OR record_subtype LIKE '%malfind%' "
             "OR record_subtype LIKE '%inject%' OR record_subtype LIKE '%hollow%' OR record_subtype LIKE '%yara%' "
             "OR lower(summary) LIKE '%malfind%' OR lower(summary) LIKE '%inject%' OR lower(summary) LIKE '%hollow%' "
             "OR lower(summary) LIKE '%yara%' OR lower(summary) LIKE '%suspicious%')")
    keys = ["lower(COALESCE(hostname,''))", "COALESCE(CAST(pid AS TEXT), process_guid, path_normalized, '')", "COALESCE(event_id,'')"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(*)>=1", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        roots = _root_count(rows)
        conf, rat = _confidence(roots, relationship="memory")
        if roots <= 1:
            conf = "low"
            rat = "Single memory framework/evidence root; suspicious indicators require corroboration and false-positive review."
        _add_group(intel, "memory_compromise_assessment", rows, roots, conf, rat,
                   {"process_key": key[1], "limitation": "Memory anomalies can be legitimate; no automatic malware attribution."},
                   rule_id="5E-CR-011")
        _add_relationship(intel, "memory_process_association", key, rows, roots, conf, rat, process_key=key[1])
        processed += 1
    # 7) Browser download -> process/file link.
    where = ("(record_type='browser_download' OR record_subtype LIKE '%download%' OR record_type IN ('process','file')) "
             "AND (path_normalized IS NOT NULL OR hash_sha256 IS NOT NULL)")
    keys = ["lower(COALESCE(hostname,''))", "COALESCE(path_normalized, lower(hash_sha256))"]
    for key, rows, cnt in _iter_grouped(intel, keys, where, [], "COUNT(DISTINCT record_id)>=2", batch_size,
                                         host_clause=host_clause, host_params=host_params, budget=budget):
        if skipped < start_offset:
            skipped += 1
            continue
        if max_groups is not None and processed >= max_groups:
            break
        if budget.stop_reason():
            break
        has_dl = any(r.get("record_type") == "browser_download" or "download" in (r.get("record_subtype") or "").lower() for r in rows)
        has_exec = any(r.get("record_type") in ("process", "file") for r in rows)
        if not (has_dl and has_exec):
            continue
        roots = _root_count(rows)
        conf, rat = _confidence(roots)
        _add_group(intel, "browser_download_link", rows, roots, conf, rat,
                   {"path_or_hash": key[1],
                    "limitation": "Download presence is not proof of execution; ordering is observational."},
                   rule_id="5E-CR-012")
        _add_relationship(intel, "browser_download_link", key, rows, roots, conf, rat)
        processed += 1
    return processed, skipped + processed


def _stage_gaps(intel):
    # Recompute global gaps from aggregate presence queries (bounded memory).
    intel.execute("DELETE FROM evidence_gaps")
    present = set()
    for row in intel.execute("SELECT DISTINCT record_type FROM indexed_records"):
        present.add((row[0] or "").lower())
    for row in intel.execute("SELECT DISTINCT artifact_type FROM indexed_records"):
        present.add((row[0] or "").lower())
    for row in intel.execute("SELECT DISTINCT record_subtype FROM indexed_records"):
        present.add((row[0] or "").lower())
    for family, label, matches in EVIDENCE_GAP_FAMILIES:
        if not any(m in t for t in present for m in matches):
            _add_gap(intel, {
                "gap_id": stable_id("GAP-", {"family": family}), "gap_type": "missing_evidence_family",
                "family": family, "label": label, "negative_proof": False, "confidence": "low",
                "rationale": "No normalized records for this evidence family; absence of records is not proof the activity did not occur.",
                "rule_id": "5E-CR-014",
            })
    missing_ts_count = intel.execute("SELECT COUNT(*) FROM indexed_records WHERE timestamp_utc IS NULL").fetchone()[0]
    if int(missing_ts_count) > 0:
        refs = []
        for r in intel.execute(f"SELECT {','.join(ROW_COLS)} FROM indexed_records WHERE timestamp_utc IS NULL LIMIT 1000"):
            refs.append(_ref(dict(r)))
        _add_gap(intel, {
            "gap_id": stable_id("GAP-", {"family": "missing_timestamp", "count": int(missing_ts_count)}),
            "gap_type": "missing_timestamp", "family": "timeline", "negative_proof": False,
            "confidence": "low", "record_refs": refs, "record_count": int(missing_ts_count),
            "rationale": "Records without normalized UTC retain raw timestamp and unknown time quality; ordering uncertainty remains.",
            "rule_id": "5E-CR-014",
        })


STAGES = [
    ("duplicate_detection", _stage_duplicate),
    ("path_hash_corroboration", _stage_path_hash),
    ("contradictions", _stage_contradictions),
    ("advanced_rules", _stage_advanced),
]


def build(intel, batch_size=50, max_batches=None, resume=False, *, affected_hosts=None,
          memory_budget_mb=None, max_seconds=None, cancel_event=None, incremental=False,
          max_group_records=None):
    batch_size = bounded_limit(batch_size)
    cp = intel.execute("SELECT * FROM checkpoints WHERE operation='correlate'").fetchone()
    if affected_hosts is None and incremental:
        try:
            raw = intel.execute("SELECT value FROM meta WHERE key='pending_correlation_hosts'").fetchone()
            affected_hosts = json.loads(raw[0]) if raw else []
        except Exception:
            affected_hosts = []
    if affected_hosts is not None and len(affected_hosts) == 0 and incremental:
        # No pending hosts: ensure gaps are current and return idempotent.
        _stage_gaps(intel)
        checkpoint(intel, "correlate", "complete", None, None,
                   int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                   int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                   {"batch_size": batch_size, "engine": "sql_streaming", "incremental": True,
                    "affected_hosts": [], "stages_completed": [s[0] for s in STAGES] + ["gaps"]})
        intel.execute("DELETE FROM meta WHERE key='pending_correlation_hosts'")
        intel.commit()
        return {"status": "complete", "processed": 0, "total": 0, "counts": _counts(intel),
                "checkpoint": {"operation": "correlate", "status": "complete", "incremental": True},
                "resumed": False, "idempotent": True, "engine": "sql_streaming", "incremental": True}

    host_clause, host_params = _host_where(affected_hosts)
    if affected_hosts is not None and affected_hosts:
        _reflect_hosts(intel, affected_hosts)
    elif not (resume and cp and cp["status"] == "partial"):
        for table in ("correlation_groups", "relationships", "contradictions", "evidence_gaps"):
            intel.execute(f"DELETE FROM {table}")
        if affected_hosts is None:
            intel.execute("DELETE FROM correlation_refs")
        intel.commit()

    details = {}
    start_stage = 0
    start_offset = 0
    if resume and cp is not None and cp["status"] == "partial":
        try:
            details = json.loads(cp["details_json"] or "{}")
        except Exception:
            details = {}
        stage_name = details.get("stage")
        for i, (name, _fn) in enumerate(STAGES):
            if name == stage_name:
                start_stage = i
                start_offset = int(details.get("offset", 0))
                break
        if details.get("gaps_pending"):
            start_stage = len(STAGES)

    budget = _Budget(max_seconds=max_seconds, memory_budget_mb=memory_budget_mb,
                     cancel_event=cancel_event, max_group_records=max_group_records)
    batches_used = 0
    processed_total = 0
    stage_result = {}
    current_stage = None
    current_offset = start_offset
    stop_reason = None

    for idx in range(start_stage, len(STAGES)):
        name, fn = STAGES[idx]
        current_stage = name
        remaining = None
        if max_batches is not None:
            remaining = int(max_batches) - batches_used
            if remaining <= 0:
                stop_reason = "batch_budget_exhausted"
                break
        processed, next_offset = fn(intel, batch_size, host_clause, host_params,
                                    start_offset if idx == start_stage else 0, budget, remaining)
        batches_used += processed
        processed_total += processed
        stage_result[name] = processed
        current_offset = next_offset
        start_offset = 0
        stop_reason = budget.stop_reason()
        if stop_reason in {"cancelled", "time_budget_exceeded", "memory_budget_exceeded"}:
            break
        if max_batches is not None and batches_used >= int(max_batches):
            # Determine whether this stage actually completed by peeking the next group is
            # expensive; mark partial conservatively and advance only once stage returns.
            # If the stage processed fewer groups than requested, it completed.
            if processed >= remaining:
                stop_reason = "batch_budget_exhausted"
                break
        intel.commit()

    partial_stages = [s[0] for s in STAGES[:start_stage]]
    if stop_reason is None and max_batches is not None and processed_total == 0:
        # Preserve bounded-work semantics for empty result sets: a requested batch
        # budget still yields a resumable partial checkpoint instead of silently
        # completing work the caller asked to slice.
        stop_reason = "batch_budget_exhausted"
        current_stage = STAGES[0][0]
        current_offset = 0
    if stop_reason:
        # Save partial checkpoint at the next stage offset.
        # If the stage finished exactly at budget boundary, next_offset may equal its count;
        # resuming re-scans that stage idempotently (INSERT OR REPLACE keeps stable IDs).
        checkpoint(intel, "correlate", "partial", None, None, processed_total,
                   int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                   {"batch_size": batch_size, "engine": "sql_streaming", "stage": current_stage,
                    "offset": current_offset, "stages_completed": partial_stages,
                    "affected_hosts": sorted(affected_hosts or []), "incremental": bool(incremental),
                    "stop_reason": stop_reason})
        intel.commit()
        return {"status": "partial", "processed": processed_total,
                "total": int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                "checkpoint": {"operation": "correlate", "status": "partial", "stage": current_stage,
                               "offset": current_offset, "stop_reason": stop_reason},
                "resumed": bool(resume), "engine": "sql_streaming", "incremental": bool(incremental),
                "stop_reason": stop_reason, "stage_counts": stage_result}

    # Gaps are always global (cheap aggregate queries) so affected-host incremental runs
    # cannot leave stale missing-family gaps.
    _stage_gaps(intel)
    if budget.group_limits:
        stop_reason = "group_limit_reached"
        checkpoint(intel, "correlate", "partial", None, None, processed_total,
                   int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                   {"batch_size": batch_size, "engine": "sql_streaming",
                    "stage": current_stage or STAGES[-1][0], "offset": 0,
                    "stages_completed": [s[0] for s in STAGES],
                    "affected_hosts": sorted(affected_hosts or []), "incremental": bool(incremental),
                    "stop_reason": stop_reason, "incomplete_groups": budget.group_limits[:100]})
        intel.commit()
        return {"status": "partial", "processed": processed_total,
                "total": int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                "checkpoint": {"operation": "correlate", "status": "partial",
                               "stage": current_stage or STAGES[-1][0], "offset": 0,
                               "stop_reason": stop_reason},
                "resumed": bool(resume), "engine": "sql_streaming", "incremental": bool(incremental),
                "stop_reason": stop_reason, "incomplete_groups": budget.group_limits[:100],
                "stage_counts": stage_result}
    total = int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0])
    checkpoint(intel, "correlate", "complete", None, None, total, total,
               {"batch_size": batch_size, "engine": "sql_streaming", "stages_completed": [s[0] for s in STAGES] + ["gaps"],
                "affected_hosts": sorted(affected_hosts or []), "incremental": bool(incremental),
                "source_file_mutated": False})
    if affected_hosts is not None or incremental:
        intel.execute("DELETE FROM meta WHERE key='pending_correlation_hosts'")
    intel.commit()
    return {"status": "complete", "processed": processed_total, "total": total,
            "counts": _counts(intel),
            "checkpoint": {"operation": "correlate", "status": "complete",
                           "engine": "sql_streaming", "stages_completed": [s[0] for s in STAGES] + ["gaps"]},
            "resumed": bool(resume), "engine": "sql_streaming", "incremental": bool(incremental),
            "affected_hosts": sorted(affected_hosts or []), "stage_counts": stage_result}


def _counts(intel):
    out = {}
    for k, table in (("groups", "correlation_groups"), ("relationships", "relationships"),
                     ("contradictions", "contradictions"), ("evidence_gaps", "evidence_gaps")):
        out[k] = int(intel.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    return out
