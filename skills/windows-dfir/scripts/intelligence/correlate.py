from __future__ import annotations

import json

from .common import bounded_limit, norm
from .store import stable_id

EVIDENCE_GAP_FAMILIES = [
    ("memory_dump", "Memory acquisition/analysis", ["memory"]),
    ("pcap", "Network capture", ["pcap", "network"]),
    ("disk_image", "Disk image / filesystem provenance", ["disk", "mft", "filesystem"]),
]


def _load_rows(intel):
    cols = ("ingestion_id", "record_id", "hostname", "record_type", "record_subtype", "artifact_type",
            "event_id", "evidence_status", "path_normalized", "path_raw", "hash_sha256", "pid",
            "timestamp_utc", "attributes_json", "evidence_roots_json")
    sql = "SELECT " + ",".join(cols) + " FROM indexed_records ORDER BY timestamp_utc, ingestion_id, record_id"
    return [dict(r) for r in intel.execute(sql).fetchall()]


def _attrs(r):
    try:
        v = json.loads(r.get("attributes_json") or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _roots(r):
    if "roots_cache" in r:
        return r["roots_cache"]
    try:
        val = json.loads(r.get("evidence_roots_json") or "[]")
        if isinstance(val, list):
            roots = sorted(set(str(x) for x in val if x))
        elif isinstance(val, str):
            roots = sorted(set(x for x in val.split(",") if x))
        else:
            roots = []
    except Exception:
        roots = []
    r["roots_cache"] = roots
    return roots


def _ref(r):
    return {"ingestion_id": r["ingestion_id"], "record_id": r["record_id"], "hostname": r["hostname"],
            "timestamp_utc": r["timestamp_utc"], "evidence_roots": _roots(r), "record_type": r["record_type"]}


def evidence_root_count(rows):
    roots = set()
    for r in rows:
        roots.update(_roots(r))
    return len(roots)


def _confidence(independent_roots, *, has_conflict=False, relationship="inference"):
    if has_conflict:
        return "low", "Conflicting evidence present; relationship remains provisional."
    if independent_roots >= 2:
        return "high", f"{independent_roots} independent evidence-root corroboration groups."
    if independent_roots == 1:
        return "medium" if relationship != "duplicate_detection" else "low", "Single evidence-root group; related records are not independent corroboration."
    return "low", "No independent evidence root available."


def _add_group(groups, kind, rows, independent_roots, confidence, rationale, extra=None):
    payload = {
        "group_id": stable_id("CG-", {"kind": kind, "refs": [[r["ingestion_id"], r["record_id"]] for r in rows]}),
        "kind": kind,
        "confidence": confidence,
        "confidence_rationale": rationale,
        "independent_evidence_roots": independent_roots,
        "causation_claimed": False,
        "record_refs": [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))],
    }
    if extra:
        payload.update(extra)
    groups.append(payload)


def _add_contradiction(contradictions, typ, key, rows, detail, host=None):
    host_val = host or (sorted({(r.get("hostname") or "").lower() for r in rows if r.get("hostname")}) or [None])[0]
    payload = {
        "contradiction_id": stable_id("CON-", {"type": typ, "key": key, "refs": [[r["ingestion_id"], r["record_id"]] for r in rows]}),
        "contradiction_type": typ,
        "key": key,
        "host": host_val,
        "detail": detail,
        "confidence": "medium",
        "confidence_label": "medium",
        "confidence_rationale": "Deterministic normalization conflict; resolve with source review before promotion.",
        "negative_proof": False,
        "causation_claimed": False,
        "record_refs": [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))],
        "records": [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))],
    }
    contradictions.append(payload)


def build(intel, batch_size=50, max_batches=None, resume=False, *, affected_hosts=None,
          memory_budget_mb=None, max_seconds=None, cancel_event=None, incremental=False,
          max_group_records=None):
    """Phase 5E-A: SQL-side streaming correlation with durable stage checkpoints."""
    from .scalable import build as _scalable_build
    return _scalable_build(intel, batch_size=batch_size, max_batches=max_batches, resume=resume,
                           affected_hosts=affected_hosts, memory_budget_mb=memory_budget_mb,
                           max_seconds=max_seconds, cancel_event=cancel_event, incremental=incremental,
                           max_group_records=max_group_records)


def _legacy_build(intel, batch_size=50, max_batches=None, resume=False):
    batch_size = bounded_limit(batch_size)
    rows_all = _load_rows(intel)
    total = len(rows_all)
    start_idx = 0
    processed = 0
    cp = intel.execute("SELECT * FROM checkpoints WHERE operation='correlate'").fetchone()
    if resume and cp and cp["status"] == "partial":
        start_idx = int(cp["processed"])
    elif resume and cp and cp["status"] == "complete":
        return _finalize(intel, status="complete", processed=0, total=total, checkpoint=None, resumed=True)

    used = 0
    idx = start_idx
    # Process rows in deterministic slices; rebuild assessments incrementally only on final batch.
    while idx < total and (max_batches is None or used < max_batches):
        idx = min(total, idx + batch_size)
        processed += min(batch_size, total - (idx - batch_size))
        used += 1

    status = "complete" if idx >= total else "partial"
    if status == "partial":
        from .store import checkpoint
        # Store processed row offset relative to full deterministic ordering.
        checkpoint(intel, "correlate", "partial", None, None, idx, total, {"batch_size": batch_size})
        intel.commit()
        return {"status": "partial", "processed": idx, "total": total, "checkpoint": {"operation": "correlate", "offset": idx}, "resumed": bool(resume)}

    # Build full deterministic assessment on the final batch.
    groups, relationships, contradictions, gaps = _assess(rows_all)
    intel.execute("DELETE FROM correlation_groups")
    intel.execute("DELETE FROM relationships")
    intel.execute("DELETE FROM contradictions")
    intel.execute("DELETE FROM evidence_gaps")
    for g in groups:
        intel.execute("INSERT OR REPLACE INTO correlation_groups VALUES(?,?)", (g["group_id"], json.dumps(g, sort_keys=True)))
    for r in relationships:
        intel.execute("INSERT OR REPLACE INTO relationships VALUES(?,?)", (r["relationship_id"], json.dumps(r, sort_keys=True)))
    for c in contradictions:
        intel.execute("INSERT OR REPLACE INTO contradictions VALUES(?,?)", (c["contradiction_id"], json.dumps(c, sort_keys=True)))
    for g in gaps:
        intel.execute("INSERT OR REPLACE INTO evidence_gaps VALUES(?,?)", (g["gap_id"], json.dumps(g, sort_keys=True)))
    from .store import checkpoint
    checkpoint(intel, "correlate", "complete", None, None, total, total, {"batch_size": batch_size})
    intel.commit()
    return {"status": "complete", "processed": total - start_idx, "total": total,
            "counts": {"groups": len(groups), "relationships": len(relationships),
                       "contradictions": len(contradictions), "evidence_gaps": len(gaps)},
            "checkpoint": {"operation": "correlate", "offset": total}, "resumed": bool(resume)}


def _finalize(intel, status, processed, total, checkpoint, resumed=False):
    counts = {}
    for k, table in (("groups","correlation_groups"),("relationships","relationships"),("contradictions","contradictions"),("evidence_gaps","evidence_gaps")):
        counts[k] = int(intel.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    return {"status": status, "processed": processed, "total": total, "counts": counts,
            "checkpoint": checkpoint, "resumed": resumed, "idempotent": True}


def _assess(rows):
    groups: list[dict] = []
    relationships: list[dict] = []
    contradictions: list[dict] = []
    gaps: list[dict] = []

    # Correlation group 1: duplicate detections by (host,event_id,EventRecordId) with distinct ingestion ids.
    det_buckets = {}
    for r in rows:
        if r["record_type"] == "detection" or r["evidence_status"] == "detection_result":
            a = _attrs(r)
            rule_id = a.get("EventRecordId") or a.get("EventID") or a.get("Rule") or ""
            key = ((r.get("hostname") or "").lower(), str(r.get("event_id") or a.get("EventID") or ""), str(rule_id))
            det_buckets.setdefault(key, []).append(r)
    for key, bucket in sorted(det_buckets.items()):
        if len({(r["ingestion_id"], r["record_id"]) for r in bucket}) >= 2:
            roots = evidence_root_count(bucket)
            conf, rat = _confidence(roots, relationship="duplicate_detection")
            if roots <= 1:
                conf, rat = "low", "Duplicate detections are backed by the same underlying evidence root; not independent corroboration."
            _add_group(groups, "duplicate_detection", bucket, roots, conf, rat,
                       {"dedupe_key": {"host": key[0], "event_id": key[1], "event_record_id": key[2]},
                        "note": "Duplicate detections are retained as one evidence-root group."})

    # Correlation group 2: path/hash execution-file corroboration across independent roots, host-isolated.
    path_buckets = {}
    for r in rows:
        p = norm(r.get("path_normalized") or r.get("path_raw"))
        h = (r.get("hash_sha256") or "").lower() or None
        if p and h and r["record_type"] in ("process", "file", "browser_download"):
            path_buckets.setdefault(((r.get("hostname") or "").lower(), p, h), []).append(r)
    for key, bucket in sorted(path_buckets.items()):
        if len({r["record_id"] for r in bucket}) >= 2:
            roots = evidence_root_count(bucket)
            if roots >= 2:
                conf, rat = _confidence(roots)
                _add_group(groups, "path_hash_corroboration", bucket, roots, conf, rat,
                           {"dedupe_key": {"host": key[0], "path": key[1], "sha256": key[2]}})
                out = {
                    "relationship_id": stable_id("REL-", {"kind":"path_hash_corroboration","key":key}),
                    "relationship_type": "path_hash_corroboration",
                    "status": "inference",
                    "causation_claimed": False,
                    "confidence": conf,
                    "confidence_rationale": rat,
                    "independent_evidence_roots": roots,
                    "dedupe_key": {"host": key[0], "path": key[1], "sha256": key[2]},
                    "record_refs": [_ref(r) for r in bucket],
                }
                relationships.append(out)

    # Contradiction: timestamp conflict for same host + event_id + EventRecordId but exact times differ > clock tolerance.
    time_buckets = {}
    for r in rows:
        if not r.get("timestamp_utc"):
            continue
        a = _attrs(r)
        erid = a.get("EventRecordId")
        if erid and r.get("event_id"):
            time_buckets.setdefault(((r.get("hostname") or "").lower(), str(r.get("event_id")), str(erid)), []).append(r)
    for key, bucket in sorted(time_buckets.items()):
        times = sorted({r["timestamp_utc"] for r in bucket})
        if len(times) > 1:
            _add_contradiction(contradictions, "timestamp_conflict", ":".join(key), bucket,
                               f"Same event identity has conflicting exact timestamps: {times}")

    # Contradiction: hash conflict for same host+path with differing non-empty hashes.
    hash_buckets = {}
    for r in rows:
        p = norm(r.get("path_normalized") or r.get("path_raw"))
        h = (r.get("hash_sha256") or "").lower()
        if p and h:
            hash_buckets.setdefault(((r.get("hostname") or "").lower(), p), []).append(r)
    for key, bucket in sorted(hash_buckets.items()):
        hashes = sorted({(r.get("hash_sha256") or "").lower() for r in bucket})
        if len(hashes) > 1:
            _add_contradiction(contradictions, "hash_conflict", ":".join(key), bucket,
                               f"Same host/path has conflicting SHA256 values: {hashes}")

    # Contradiction: PID reuse on the same host with different normalized paths (never cross-host).
    pid_buckets = {}
    for r in rows:
        if r.get("pid") is not None and r.get("path_normalized") and r["record_type"] == "process":
            pid_buckets.setdefault(((r.get("hostname") or "").lower(), int(r["pid"])), []).append(r)
    for key, bucket in sorted(pid_buckets.items()):
        paths = sorted({norm(r["path_normalized"]) for r in bucket})
        if len(paths) > 1:
            _add_contradiction(contradictions, "pid_reuse", f"{key[0]}:pid={key[1]}", bucket,
                               f"PID {key[1]} on host {key[0]} references multiple paths: {paths}", host=key[0])
            # Relationship only same-host, same-PID, non-causal, low confidence.
            relationships.append({
                "relationship_id": stable_id("REL-", {"kind":"pid_reuse_observation","key":key}),
                "relationship_type": "pid_reuse_observation", "status": "inference",
                "causation_claimed": False, "confidence": "low",
                "confidence_rationale": "PID reuse observed on same host; PID alone is not a durable process identity.",
                "independent_evidence_roots": evidence_root_count(bucket),
                "dedupe_key": {"host": key[0], "pid": key[1]}, "record_refs": [_ref(r) for r in bucket],
            })

    # Evidence gaps: missing evidence families are explicit gaps, not negative proof.
    present = set()
    for r in rows:
        present.add((r.get("record_type") or "").lower())
        present.add((r.get("artifact_type") or "").lower())
        present.add((r.get("record_subtype") or "").lower())
    absent = []
    for family, label, matches in EVIDENCE_GAP_FAMILIES:
        if not any(m in t for t in present for m in matches):
            absent.append(family)
            gaps.append({
                "gap_id": stable_id("GAP-", {"family": family}),
                "gap_type": "missing_evidence_family", "family": family, "label": label,
                "negative_proof": False, "confidence": "low",
                "rationale": "No normalized records for this evidence family; absence of records is not proof the activity did not occur.",
            })
    # Missing timestamps become uncertainty gaps, not negative inference.
    untimed = [r for r in rows if not r.get("timestamp_utc")]
    if untimed:
        gaps.append({
            "gap_id": stable_id("GAP-", {"family":"missing_timestamp","refs":[[r["ingestion_id"],r["record_id"]] for r in untimed]}),
            "gap_type": "missing_timestamp", "family": "timeline",
            "negative_proof": False, "confidence": "low",
            "record_refs": [_ref(r) for r in untimed],
            "rationale": "Records without normalized UTC retain raw timestamp and unknown time quality; ordering uncertainty remains.",
        })

    # Remove any duplicate groups/relationships by stable id; deterministic sorting.
    uniq = {}
    for g in groups:
        uniq[g["group_id"]] = g
    groups = [uniq[k] for k in sorted(uniq)]
    uniq = {}
    for r in relationships:
        uniq[r["relationship_id"]] = r
    relationships = [uniq[k] for k in sorted(uniq)]
    uniq = {}
    for c in contradictions:
        uniq[c["contradiction_id"]] = c
    contradictions = [uniq[k] for k in sorted(uniq)]
    uniq = {}
    for g in gaps:
        uniq[g["gap_id"]] = g
    gaps = [uniq[k] for k in sorted(uniq)]
    return groups, relationships, contradictions, gaps


def load_assessment(intel, limit=1000):
    limit = bounded_limit(limit)
    def load(table, col):
        rows = intel.execute(f"SELECT payload_json FROM {table} ORDER BY {col} LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r[0]))
            except Exception:
                pass
        return out
    groups = load("correlation_groups", "group_id")
    relationships = load("relationships", "relationship_id")
    contradictions = load("contradictions", "contradiction_id")
    gaps = load("evidence_gaps", "gap_id")
    status = intel.execute("SELECT status FROM checkpoints WHERE operation='correlate'").fetchone()
    return {"assessment_status": status[0] if status else "not_run", "correlation_groups": groups,
            "relationships": relationships, "contradictions": contradictions, "evidence_gaps": gaps,
            "confidence_labels": sorted({g.get("confidence") for g in groups + contradictions if g.get("confidence")}),
            "limits": {"causation_claimed": False, "provenance": "All items reference composite (ingestion_id,record_id) and evidence roots."}}
