#!/usr/bin/env python3
"""Phase 4I large synthetic dataset performance and bounded-query check."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from normalization.sqlite_store import connect, migrate  # noqa: E402

CASE_ID = "20260101-perf4i"
CLI = ROOT / "scripts" / "correlation" / "dfir_correlate.py"
TOTAL = 20000


def cli(root, args, timeout=300):
    t0 = time.perf_counter()
    p = subprocess.run([sys.executable, str(CLI), "--root", str(root), "--actor", "phase4i-perf", *args],
                       capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    elapsed = time.perf_counter() - t0
    try:
        payload = json.loads(p.stdout)
    except Exception:
        payload = {"ok": False, "raw": p.stdout[-1000:], "err": p.stderr[-1000:]}
    return p.returncode, payload, elapsed


def build(root: Path):
    case_dir = root / "cases" / CASE_ID
    for sub in ("evidence", "hosts", "parsed", "custody"):
        (case_dir / sub).mkdir(parents=True, exist_ok=True)
    (case_dir / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID, "title": "Synthetic Phase 4I performance case",
                                                    "scope": "synthetic only", "authorization_basis": "constructed synthetic benchmark",
                                                    "status": "open"}), encoding="utf-8")
    for i, (hid, hname, ip) in enumerate([("H-001", "PERF-A", "10.0.0.1"), ("H-002", "PERF-B", "10.0.0.2")], 1):
        (case_dir / "hosts" / f"{hid}.json").write_text(json.dumps({"case_id": CASE_ID, "host_id": hid, "hostname": hname, "ip": ip}), encoding="utf-8")
    specs = [
        ("E-001", "large.evtx", "evtx", "H-001", "1" * 64, "evtxecmd", "windows_event_log", "event", 6000),
        ("E-002", "prefetch.pf", "file", "H-001", "2" * 64, "pecmd", "windows_prefetch", "process", 4000),
        ("E-003", "MFT.bin", "file", "H-002", "3" * 64, "mftecmd", "ntfs_mft", "file", 4000),
        ("E-004", "capture.pcapng", "pcap", "H-002", "4" * 64, "tshark", "network", "network", 3000),
        ("E-005", "History", "browser_profile", "H-001", "5" * 64, "hindsight", "browser_history", "browser", 3000),
    ]
    for eid, name, etype, host, sha, *_ in specs:
        (case_dir / "evidence" / f"{eid}.json").write_text(json.dumps({"case_id": CASE_ID, "evidence_id": eid, "name": name, "evidence_type": etype, "host_id": host, "sha256": sha, "size_bytes": 1000, "integrity_status": "ok"}), encoding="utf-8")
    db = case_dir / "parsed" / "case.sqlite3"
    conn = connect(db)
    migrate(conn, db)
    cols = ["ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "case_job_id", "record_type", "record_subtype",
            "artifact_type", "event_id", "evidence_status", "source_output_id", "source_index", "source_locator_json",
            "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "timezone_source", "host_id", "hostname", "user_name",
            "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized", "file_name", "extension", "hash_md5", "hash_sha1",
            "hash_sha256", "hash_ssdeep", "src_ip", "src_port", "dst_ip", "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json"]
    idx = 0
    for s_i, (eid, name, etype, host, sha, tool, family, rtype, count) in enumerate(specs, 1):
        ing_id = f"I-20260101-00000{s_i}-aaaaaa"
        run_id = f"R-20260101-00000{s_i}-aaaaaa"
        so_id = f"SO-{s_i}"
        conn.execute("""INSERT INTO ingestions (ingestion_id, case_id, run_id, case_job_id, tool_id, tool_version, parser_id, parser_version,
                        normalized_schema_version, status, started_at, ended_at, record_count, rejected_count, warning_count, duplicate_count,
                        source_file_count, report_path, records_jsonl_path, rejected_jsonl_path, source_manifest_path, supersedes_ingestion_id, metadata_json)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (ing_id, CASE_ID, run_id, f"J-{s_i:03d}", tool, "fixture-1.0", tool + "_v1", "2.0", "2.0", "succeeded",
                      "2026-01-01T00:00:00Z", "2026-01-01T00:00:02Z", count, 0, 0, 0, 1, "r", "r", "r", "m", None, "{}"))
        conn.execute("""INSERT INTO source_outputs (source_output_id, ingestion_id, run_id, relative_path, absolute_path, sha256, size_bytes,
                        output_kind, format, parser_role, pre_parse_sha256, post_parse_sha256, status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (so_id, ing_id, run_id, tool + ".csv", str(case_dir / "output" / (tool + ".csv")), sha, 1000, "output", "csv", "data", sha, sha, "ok"))
        rows, ev_rows, time_rows = [], [], []
        for i in range(count):
            idx += 1
            rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{CASE_ID}:{idx}"))
            ts = f"2026-01-01T{(idx // 3600) % 24:02d}:{(idx // 60) % 60:02d}:{idx % 60:02d}.000000Z"
            hostname = "PERF-A" if (i % 2 == 0) else "PERF-B"
            host_id = "H-001" if (i % 2 == 0) else "H-002"
            user = f"user{i % 50}"
            path = f"c:\\temp\\file{i % 500}.exe"
            domain = f"host{i % 200}.example.test" if family == "network" or family == "browser_history" else None
            event_id = str(4624 + (i % 5)) if family == "windows_event_log" else None
            rows.append((ing_id, rid, str(uuid.uuid5(uuid.NAMESPACE_URL, "src:" + rid)), CASE_ID, run_id, f"J-{s_i:03d}", rtype,
                         "perf_record", family, event_id, "parsed_evidence", so_id, i + 1, json.dumps({"kind": "csv_row", "row": i + 2}),
                         ts, ts, "exact", "UTC", host_id, hostname, user, f"S-1-5-21-1-{1000 + i % 50}", i % 1000, None, None,
                         path, path, f"file{i % 500}.exe", ".exe", None, None, "b" * 64 if family in ("windows_prefetch", "ntfs_mft") else None,
                         None, "203.0.113.1" if family == "network" else None, None, None, None, domain,
                         None, None, f"synthetic {family} record {idx}", json.dumps({"EventRecordId": str(idx), "SubjectUserName": user}), "[]"))
            ev_rows.append((ing_id, rid, eid, "source"))
            time_rows.append((ing_id, rid, 0, "event_recorded", "Time", ts, ts, 0, "UTC", None, "subsecond", "exact", "converted", None))
            if len(rows) >= 2000:
                conn.executemany(f"INSERT INTO records ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows)
                conn.executemany("INSERT INTO record_evidence (ingestion_id, record_id, evidence_id, role) VALUES (?,?,?,?)", ev_rows)
                conn.executemany("INSERT INTO record_times (ingestion_id, record_id, ordinal, semantic, source_field, raw_value, utc_value, offset_minutes, timezone_name, epoch_name, precision, quality, conversion_status, assumption) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", time_rows)
                rows, ev_rows, time_rows = [], [], []
        if rows:
            conn.executemany(f"INSERT INTO records ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", rows)
            conn.executemany("INSERT INTO record_evidence (ingestion_id, record_id, evidence_id, role) VALUES (?,?,?,?)", ev_rows)
            conn.executemany("INSERT INTO record_times (ingestion_id, record_id, ordinal, semantic, source_field, raw_value, utc_value, offset_minutes, timezone_name, epoch_name, precision, quality, conversion_status, assumption) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", time_rows)
    conn.commit()
    conn.close()


def main():
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    results = {}
    with tempfile.TemporaryDirectory(prefix="dfir-phase4i-perf-") as temp:
        root = Path(temp)
        t0 = time.perf_counter()
        build(root)
        results["fixture_build_seconds"] = round(time.perf_counter() - t0, 3)
        results["record_count"] = TOTAL
        rc, p, elapsed = cli(root, ["timeline-build", "--case-id", CASE_ID])
        results["timeline_build"] = {"returncode": rc, "ok": bool(p.get("ok")), "seconds": round(elapsed, 3), "summary": {k: p.get("result", {}).get(k) for k in ("event_count", "timed_count", "untimed_count", "significant_count", "clock_discrepancy_count")}}
        rc, q, elapsed = cli(root, ["timeline-query", "--case-id", CASE_ID, "--limit", "100"])
        results["timeline_query_limit_100"] = {"returncode": rc, "ok": bool(q.get("ok")), "seconds": round(elapsed, 3), "count": q.get("result", {}).get("count"), "total_matching": q.get("result", {}).get("total_matching"), "next_cursor": bool(q.get("result", {}).get("next_cursor"))}
        rc, qe, elapsed = cli(root, ["timeline-query", "--case-id", CASE_ID, "--entity-type", "user", "--entity-value", "user1", "--limit", "100"])
        results["timeline_entity_query_limit_100"] = {"returncode": rc, "ok": bool(qe.get("ok")), "seconds": round(elapsed, 3), "count": qe.get("result", {}).get("count"), "total_matching": qe.get("result", {}).get("total_matching")}
        rc, bad, _ = cli(root, ["timeline-query", "--case-id", CASE_ID, "--limit", "1001"])
        results["query_over_limit_rejected"] = rc != 0 and bad.get("error", {}).get("code") == "INVALID_QUERY"
        rc, c, elapsed = cli(root, ["correlate", "--case-id", CASE_ID], timeout=300)
        results["correlation_build"] = {"returncode": rc, "ok": bool(c.get("ok")), "seconds": round(elapsed, 3), "summary": {k: c.get("result", {}).get(k) for k in ("record_count", "entity_count", "relationship_count", "host_pivot_count", "entity_correlation_count", "temporal_associations")}}
        rc, exp, elapsed = cli(root, ["timeline-export", "--case-id", CASE_ID, "--format", "csv", "--limit", "100"])
        results["timeline_export_limit_100"] = {"returncode": rc, "ok": bool(exp.get("ok")), "seconds": round(elapsed, 3), "count": exp.get("result", {}).get("count")}
        results["passed"] = bool(results["timeline_build"]["ok"] and results["timeline_build"]["summary"]["event_count"] == TOTAL and results["timeline_query_limit_100"]["ok"] and results["timeline_query_limit_100"]["count"] == 100 and results["query_over_limit_rejected"] and results["correlation_build"]["ok"] and results["timeline_build"]["seconds"] < 120 and results["correlation_build"]["seconds"] < 180)
        if out_path:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0 if results["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
