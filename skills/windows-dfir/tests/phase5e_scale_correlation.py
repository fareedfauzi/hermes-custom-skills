#!/usr/bin/env python3
"""Phase 5E-H 5M correlation-scale benchmark (pre-indexed synthetic sidecar; full 5M FTS indexing not executed)."""
from __future__ import annotations
import argparse, hashlib, json, resource, shutil, sqlite3, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from intelligence.store import connect_intel, checkpoint, utc_now  # noqa: E402
from intelligence.correlate import build as correlate_build  # noqa: E402

AUDIT = Path("/root/dfir-audit")


def rss():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--records", type=int, default=5000000); ap.add_argument("--batch", type=int, default=50000)
    args = ap.parse_args(); n = args.records
    tmp = Path(f"/root/dfir-audit/.bench5e-scale-{n}")
    shutil.rmtree(tmp, ignore_errors=True); tmp.mkdir(parents=True)
    cid = f"scale5e-{n}"; case = tmp / "cases" / cid
    (case / "parsed").mkdir(parents=True); (case / "evidence").mkdir(parents=True)
    (case / "case.json").write_text(json.dumps({"case_id": cid, "title": "Phase 5E scale correlation only"}))
    sqlite3.connect(case / "parsed" / "case.sqlite3").close()
    intel_db = case / "intelligence" / "intelligence.sqlite3"
    conn = connect_intel(intel_db)
    # Build synthetic indexed_records in bulk (no FTS/entity records: this measures streaming correlation + DB scale only).
    cols = ("ingestion_id", "record_id", "source_record_id", "record_type", "record_subtype", "artifact_type", "event_id",
            "evidence_status", "timestamp_utc", "timestamp_raw", "time_quality", "timezone_source", "host_id", "hostname",
            "user_name", "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized", "hash_sha256", "src_ip",
            "dst_ip", "domain", "url", "action", "summary", "attributes_json", "evidence_ids_json", "evidence_roots_json",
            "source_tools_json", "search_text")
    sql = f"INSERT INTO indexed_records({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})"
    t0 = time.perf_counter(); base_epoch = 1790000000; rows_done = 0
    for start in range(0, n, args.batch):
        batch = []
        for i in range(start, min(n, start + args.batch)):
            host = f"host-{'abc'[i % 3]}"
            ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(base_epoch + i)) + ".000000Z"
            rtype = "process" if i % 5 == 0 else ("file" if i % 5 == 1 else ("detection" if i % 10 == 2 else "event"))
            subtype = {"process": "process_create", "file": "filesystem_entry", "detection": "rule_hit", "event": "windows_event"}[rtype]
            artifact = {"process": "security_4688", "file": "ntfs_mft", "detection": "windows_event_log", "event": "windows_event_log"}[rtype]
            path = h = None
            if rtype in ("process", "file"):
                grp = i // 500
                if i % 500 in (0, 1):
                    path = rf"c:\work\shared_{grp}.exe"; h = hashlib.sha256(f"s:{grp}".encode()).hexdigest()
                else:
                    path = rf"c:\work\dir{i // 100}\item_{i}.exe"; h = hashlib.sha256(f"h:{i}".encode()).hexdigest()
            attrs = json.dumps({"EventRecordId": str(i), "Rule": "RuleX"} if rtype == "detection" else {"Index": i})
            row = (f"I-{i // 25000:06d}", str(uuid.uuid5(uuid.NAMESPACE_URL, f"scale5e:{cid}:{i}")), f"SRC-{i}", rtype, subtype,
                   artifact, "4688" if rtype in ("detection", "process") else "4624", "detection_result" if rtype == "detection" else "parsed_evidence",
                   ts, ts, "exact", "UTC", f"H-{(i % 3) + 1}", host, f"user{i % 50}", f"S-1-5-21-{i % 50}",
                   1000 + (i % 1000) if rtype == "process" else None, None, 500 if rtype == "process" else None, path,
                   path, h, None, f"198.51.100.{(i % 200) + 1}" if i % 13 == 0 else None,
                   f"example{i % 100}.test" if i % 13 == 0 else None, None, "create" if i % 2 else "observe",
                   f"scale event marker_{i} path item_{i}", attrs, json.dumps(["E-001"]), json.dumps([f"{(i % 5) + 1}" * 64]), json.dumps(["evtxecmd"]),
                   f"scale event marker_{i} path item_{i} user{i % 50}")
            batch.append(row)
        conn.executemany(sql, batch); conn.commit(); rows_done += len(batch)
    insert_s = round(time.perf_counter() - t0, 2)
    # Mark index complete metadata (not claiming FTS/entity index performed).
    conn.execute("INSERT INTO meta(key,value) VALUES('source_fingerprint','scale-benchmark') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    conn.commit()
    t_corr = time.perf_counter()
    res = correlate_build(conn, batch_size=500)
    corr_s = round(time.perf_counter() - t_corr, 2)
    size = intel_db.stat().st_size
    out = {"schema": "windows-dfir.phase5e-scale-correlation-benchmark.v1", "records": n, "case_id": cid,
           "execution_class": "synthetic_preindexed_correlation_scale_only_no_fts_no_entities",
           "preindex_bulk_seconds": insert_s, "preindex_seconds": insert_s, "correlation_seconds": corr_s,
           "correlation_result": res, "rss_peak_mb": rss(), "intelligence_db_mb": round(size / 1048576, 1),
           "total_intelligence_db_bytes": size, "disk_free_mb_after": round(shutil.disk_usage(tmp).free / 1048576, 1),
           "limits": ["Full 5M FTS/entity indexing not executed; this measures SQL-streaming correlation at 5M indexed records.",
                      "No FTS search/timeline/entity latency measured in this scale-only run (those were measured at 100K/1M)."]}
    (AUDIT / f"phase5e-scale-correlation-{n}.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({k: out[k] for k in ("records", "preindex_seconds", "correlation_seconds", "rss_peak_mb", "intelligence_db_mb")}))
    conn.close(); shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
