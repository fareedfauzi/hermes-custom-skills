#!/usr/bin/env python3
"""Phase 5E-H synthetic benchmark: SQL-streaming intelligence, scalable correlation, incremental refresh."""
from __future__ import annotations

import argparse, hashlib, json, os, resource, shutil, sqlite3, statistics, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from intelligence.api import IntelligenceAPI  # noqa: E402

AUDIT = Path("/root/dfir-audit")
SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE ingestions(ingestion_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, run_id TEXT NOT NULL,
  tool_id TEXT NOT NULL, parser_id TEXT NOT NULL, ended_at TEXT NOT NULL,
  supersedes_ingestion_id TEXT, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE source_outputs(source_output_id TEXT PRIMARY KEY, ingestion_id TEXT NOT NULL,
  sha256 TEXT NOT NULL, relative_path TEXT NOT NULL);
CREATE TABLE records(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, source_record_id TEXT NOT NULL,
  case_id TEXT NOT NULL, run_id TEXT NOT NULL, record_type TEXT NOT NULL,
  record_subtype TEXT NOT NULL DEFAULT '', artifact_type TEXT NOT NULL DEFAULT '', event_id TEXT,
  evidence_status TEXT NOT NULL, source_output_id TEXT NOT NULL, source_locator_json TEXT NOT NULL,
  primary_timestamp_utc TEXT, primary_timestamp_raw TEXT, time_quality TEXT, timezone_source TEXT,
  host_id TEXT, hostname TEXT, user_name TEXT, sid TEXT, pid INTEGER, process_guid TEXT,
  parent_pid INTEGER, path_raw TEXT, path_normalized TEXT, file_name TEXT, extension TEXT,
  hash_md5 TEXT, hash_sha1 TEXT, hash_sha256 TEXT, hash_ssdeep TEXT, src_ip TEXT, src_port INTEGER,
  dst_ip TEXT, dst_port INTEGER, domain TEXT, url TEXT, action TEXT, summary TEXT,
  attributes_json TEXT NOT NULL DEFAULT '{}', warnings_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(ingestion_id, record_id));
CREATE TABLE record_evidence(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'source', PRIMARY KEY(ingestion_id,record_id,evidence_id,role));
CREATE TABLE record_entities(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
  entity_type TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', value_raw TEXT, value_normalized TEXT,
  PRIMARY KEY(ingestion_id,record_id,ordinal));
CREATE VIEW v_latest_records AS SELECT r.* FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
 WHERE i.ingestion_id=(SELECT i2.ingestion_id FROM ingestions i2 WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id
 ORDER BY i2.ended_at DESC,i2.ingestion_id DESC LIMIT 1);
"""
COLS = ["ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "record_type", "record_subtype",
        "artifact_type", "event_id", "evidence_status", "source_output_id", "source_locator_json",
        "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "timezone_source", "host_id",
        "hostname", "user_name", "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized",
        "file_name", "extension", "hash_md5", "hash_sha1", "hash_sha256", "hash_ssdeep", "src_ip", "src_port",
        "dst_ip", "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json"]


def rss_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)


def cpu_s():
    r = resource.getrusage(resource.RUSAGE_SELF)
    return round(r.ru_utime + r.ru_stime, 2)


def pct(values, p):
    if not values:
        return None
    vals = sorted(values); k = min(len(vals) - 1, max(0, int(round((p / 100.0) * (len(vals) - 1)))))
    return round(vals[k] * 1000.0, 3)


def build_source(case_dir: Path, cid: str, n: int, ingestions_count: int = 200):
    (case_dir / "parsed").mkdir(parents=True)
    (case_dir / "evidence").mkdir(parents=True)
    (case_dir / "case.json").write_text(json.dumps({"case_id": cid, "title": "Phase 5E benchmark"}))
    for i in range(1, 6):
        eid = f"E-{i:03d}"
        (case_dir / "evidence" / f"{eid}.json").write_text(json.dumps({
            "case_id": cid, "evidence_id": eid, "evidence_type": ["evtx", "prefetch", "mft", "memory", "pcap"][i - 1],
            "sha256": f"{i}" * 64, "host_id": f"H-{(i % 3) + 1}", "name": f"{eid}.bin"}))
    db = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
    db.executescript(SCHEMA)
    per = max(1, n // ingestions_count)
    ing_rows, out_rows = [], []
    for k in range(ingestions_count):
        iid = f"I-{k:06d}"; rid = f"R-{k:06d}"
        ing_rows.append((iid, cid, rid, "evtxecmd" if k % 2 == 0 else "pecmd", "bench_v1", "2026-12-17T00:00:00Z", None, "{}"))
        out_rows.append(("SO-" + iid, iid, hashlib.sha256(iid.encode()).hexdigest(), f"{iid}.jsonl"))
    db.executemany("INSERT INTO ingestions VALUES(?,?,?,?,?,?,?,?)", ing_rows)
    db.executemany("INSERT INTO source_outputs VALUES(?,?,?,?)", out_rows)
    base_epoch = 1790000000
    batch = []; evbatch = []
    for i in range(n):
        k = min(ingestions_count - 1, i // per) if n else 0
        iid = f"I-{k:06d}"; rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"bench5e:{cid}:{i}"))
        eid = f"E-{(k % 5) + 1:03d}"; host = f"HOST-{'ABC'[i % 3]}"
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(base_epoch + i)) + ".000000Z"
        rtype = "process" if i % 5 == 0 else ("file" if i % 5 == 1 else ("detection" if i % 10 == 2 else "event"))
        subtype = {"process": "prefetch" if i % 2 else "process_create", "file": "filesystem_entry",
                   "detection": "rule_hit", "event": "windows_event"}[rtype]
        artifact = {"process": "windows_prefetch", "file": "ntfs_mft", "detection": "windows_event_log", "event": "windows_event_log"}[rtype]
        path = h = None
        if rtype in ("process", "file"):
            grp = i // 500
            if i % 500 in (0, 1):
                path = rf"C:\Work\shared_{grp}.exe"; h = hashlib.sha256(f"shared:{grp}".encode()).hexdigest()
            else:
                path = rf"C:\Work\dir{i // 100}\item_{i}.exe"; h = hashlib.sha256(f"h:{i}".encode()).hexdigest()
        ev = "detection_result" if rtype == "detection" else "parsed_evidence"
        row = [iid, rid, f"SRC-{i}", cid, f"R-{k:06d}", rtype, subtype, artifact,
               "4688" if rtype in ("detection", "process") else ("4624" if rtype == "event" else None), ev,
               "SO-" + iid, json.dumps({"kind": "jsonl_line", "line": i % 1000}), ts, ts, "exact", "UTC",
               f"H-{(i % 3) + 1}", host, f"user{i % 50}", f"S-1-5-21-{i % 50}", 1000 + (i % 1000) if rtype == "process" else None,
               None, 500 if rtype == "process" else None, path, path.replace("/", "\\").lower() if path else None,
               Path(path).name if path else None, ".exe" if path else None, None, None, h, None,
               f"10.0.{i % 255}.1" if i % 11 == 0 else None, None, f"198.51.100.{(i % 200) + 1}" if i % 13 == 0 else None,
               443 if i % 13 == 0 else None, f"example{i % 100}.test" if i % 13 == 0 else None,
               f"http://example{i % 100}.test/x" if i % 17 == 0 else None, "create" if i % 2 else "observe",
               f"benchmark event marker_{i} path item_{i} user{i % 50}",
               json.dumps({"EventRecordId": f"{i}", "Rule": "BenchRule"} if rtype == "detection" else {"Index": i}), "[]"]
        batch.append(row)
        if len(batch) >= 5000:
            db.executemany(f"INSERT INTO records ({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})", batch)
            db.executemany("INSERT INTO record_evidence VALUES(?,?,?,?)", [(r[0], r[1], f"E-{(int(r[0][2:]) % 5) + 1:03d}", "source") for r in batch])
            batch = []
    if batch:
        db.executemany(f"INSERT INTO records ({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})", batch)
        db.executemany("INSERT INTO record_evidence VALUES(?,?,?,?)", [(r[0], r[1], f"E-{(int(r[0][2:]) % 5) + 1:03d}", "source") for r in batch])
    db.commit(); db.close()


def append_records(case_dir: Path, cid: str, start_i: int, count: int):
    db = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
    iid = "I-Z999999"
    db.execute("INSERT OR IGNORE INTO ingestions VALUES(?,?,?,?,?,?,?,?)", (iid, cid, "R-INC", "evtxecmd", "bench_v1", "2026-12-17T23:59:00Z", None, "{}"))
    db.execute("INSERT OR IGNORE INTO source_outputs VALUES(?,?,?,?)", ("SO-" + iid, iid, hashlib.sha256(iid.encode()).hexdigest(), "inc.jsonl"))
    rows = []
    base_epoch = 1790000000 + start_i
    for j in range(count):
        i = start_i + j; ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(base_epoch + j)) + ".000000Z"
        rows.append([iid, str(uuid.uuid5(uuid.NAMESPACE_URL, f"bench5e:{cid}:inc:{i}")), f"SRC-INC-{i}", cid, "R-INC",
                     "event", "windows_event", "windows_event_log", "4624", "parsed_evidence", "SO-" + iid,
                     json.dumps({"kind": "jsonl_line", "line": j}), ts, ts, "exact", "UTC", "H-1", "HOST-A",
                     f"user{i % 50}", f"S-1-5-21-{i % 50}", None, None, None, None, None, None, None, None, None, None,
                     None, None, None, None, None, None, None, "observe", f"incremental marker_{i}", json.dumps({"Appended": True}), "[]"])
    db.executemany(f"INSERT INTO records ({','.join(COLS)}) VALUES ({','.join('?' for _ in COLS)})", rows)
    db.executemany("INSERT INTO record_evidence VALUES(?,?,?,?)", [(iid, r[1], "E-001", "source") for r in rows])
    db.commit(); db.close()


def timed(fn):
    t0 = time.perf_counter(); out = fn(); return out, round(time.perf_counter() - t0, 3)


def run_case(root: Path, n: int, resume_records: int = 10000):
    cid = f"bench5e-{n}"; case_dir = root / "cases" / cid
    con = sqlite3.connect(":memory:"); opts = [r[0] for r in con.execute("PRAGMA compile_options")]; con.close()
    res = {"schema": "windows-dfir.phase5e-benchmark.v1", "records": n, "case_id": cid,
           "python": sys.version.split()[0], "sqlite_version": sqlite3.sqlite_version,
           "sqlite_compile_options_fts5": any("FTS5" in o for o in opts), "engine": "sql_streaming"}
    _, res["source_build_seconds"] = timed(lambda: build_source(case_dir, cid, n))
    res["source_db_bytes"] = (case_dir / "parsed" / "case.sqlite3").stat().st_size
    api = IntelligenceAPI(root, cid)
    out, res["index_seconds"] = timed(lambda: api.index(batch_size=200))
    res["index_result"] = {k: out.get(k) for k in ("status", "indexed_records", "total_records", "indexed_total", "search_backend", "incremental")}
    res["search_backend"] = out.get("search_backend")
    res["rss_peak_mb_after_index"] = rss_mb()
    res["cpu_seconds_after_index"] = cpu_s()
    res["records_per_second_index"] = round(n / res["index_seconds"], 1) if res["index_seconds"] else None
    search_lat, host_lat, entity_lat, timeline_lat, exact_lat = [], [], [], [], []
    for j in range(10):
        t0 = time.perf_counter(); api.search(text=f"marker_{j * (n // 20 or 1)}", limit=50); search_lat.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); api.search(host="HOST-A", limit=100); host_lat.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); api.entities(entity_type="user", value=f"user{j}", limit=100); entity_lat.append(time.perf_counter() - t0)
        start = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(1790000000 + j * 1000)) + "Z"
        end = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(1790000000 + j * 1000 + 50000)) + "Z"
        t0 = time.perf_counter(); api.timeline(host="HOST-A", start=start, end=end, limit=100); timeline_lat.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); api.search(text=f"item_{j * (n // 20 or 1)}.exe", limit=20); exact_lat.append(time.perf_counter() - t0)
    def qstats(vals):
        return {"n": len(vals), "p50_ms": pct(vals, 50), "p95_ms": pct(vals, 95), "p99_ms": pct(vals, 99),
                "max_ms": round(max(vals) * 1000, 3), "mean_ms": round(statistics.mean(vals) * 1000, 3)}
    res["latency"] = {"full_text_search": qstats(search_lat), "host_filter_search": qstats(host_lat),
                      "entity_query": qstats(entity_lat), "timeline_window": qstats(timeline_lat), "exact_text_search": qstats(exact_lat)}
    p1 = api.search(host="HOST-A", limit=100); p2 = api.search(host="HOST-A", limit=100)
    same = json.dumps(p1, sort_keys=True) == json.dumps(p2, sort_keys=True)
    cur = p1.get("next_cursor"); keys = [(r["ingestion_id"], r["record_id"]) for r in p1["records"]]; ok_order = keys == sorted(keys); steps = 0
    while cur and steps < 5:
        pg = api.search(host="HOST-A", limit=100, cursor=cur); nk = [(r["ingestion_id"], r["record_id"]) for r in pg["records"]]
        ok_order = ok_order and not set(keys).intersection(nk) and nk == sorted(nk); keys += nk; cur = pg.get("next_cursor"); steps += 1
    res["determinism"] = {"repeat_identical": same, "keyset_order_monotonic_no_overlap": ok_order, "pages_checked": steps + 1}
    out, res["correlation_seconds"] = timed(lambda: api.correlate(batch_size=500))
    res["correlation_result"] = out
    res["rss_peak_mb_after_correlation"] = rss_mb(); res["cpu_seconds_after_correlation"] = cpu_s()
    # checkpoint/resume measurement on a bounded mid-run if complete slowly? record result only.
    append_records(case_dir, cid, n, 1000)
    out, res["incremental_index_seconds"] = timed(lambda: api.index(batch_size=200))
    res["incremental_index_result"] = {k: out.get(k) for k in ("status", "indexed_records", "total_records", "incremental")}
    pending = api._meta("pending_correlation_hosts")
    out, res["incremental_correlation_seconds"] = timed(lambda: api.correlate(batch_size=500, incremental=True))
    res["incremental_correlation_result"] = {"status": out.get("status"), "processed": out.get("processed"), "incremental": out.get("incremental"), "affected_hosts": out.get("affected_hosts")}
    res["pending_hosts_before_incremental_correlation"] = pending
    out, res["idempotent_index_seconds"] = timed(lambda: api.index(batch_size=200))
    res["idempotent_result"] = {k: out.get(k) for k in ("status", "indexed_records", "idempotent")}
    size = lambda p: p.stat().st_size if p.exists() else 0
    source = case_dir / "parsed" / "case.sqlite3"; intel = case_dir / "intelligence" / "intelligence.sqlite3"
    res["sizes_bytes"] = {"source_db": size(source), "intelligence_db": size(intel),
                          "intelligence_wal": size(intel.with_name(intel.name + "-wal")),
                          "intelligence_shm": size(intel.with_name(intel.name + "-shm")),
                          "total": size(source) + size(intel) + size(intel.with_name(intel.name + "-wal"))}
    res["rss_peak_mb_final"] = rss_mb(); res["cpu_seconds_final"] = cpu_s()
    res["disk_free_mb_after"] = round(shutil.disk_usage(root).free / 1048576, 1)
    api.close()
    # resume benchmark on a smaller separate case
    rcid = f"bench5e-resume-{resume_records}"; rdir = root / "cases" / rcid
    build_source(rdir, rcid, resume_records, ingestions_count=20)
    rapi = IntelligenceAPI(root, rcid)
    first, res["resume_first_slice_seconds"] = timed(lambda: rapi.index(batch_size=100, max_batches=2))
    second, res["resume_finish_seconds"] = timed(lambda: rapi.index(batch_size=100, resume=True))
    cpart, res["resume_correlation_partial_seconds"] = timed(lambda: rapi.correlate(batch_size=50, max_batches=1))
    cres, res["resume_correlation_finish_seconds"] = timed(lambda: rapi.correlate(batch_size=200, resume=True))
    res["resume"] = {"records": resume_records, "first_status": first["status"], "first_indexed": first["indexed_records"],
                     "finish_status": second["status"], "total": second["total_records"],
                     "recovered_from_checkpoint": bool(second.get("resumed")),
                     "correlation_partial_status": cpart.get("status"), "correlation_finish_status": cres.get("status")}
    rapi.close()
    return res


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--records", type=int, default=100000); ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    tmp = Path(f"/root/dfir-audit/.bench5e-tmp-{args.records}")
    if tmp.exists(): shutil.rmtree(tmp)
    tmp.mkdir(parents=True)
    t0 = time.perf_counter()
    try:
        res = run_case(tmp, args.records)
    finally:
        if not args.keep: shutil.rmtree(tmp, ignore_errors=True)
    res["wall_seconds"] = round(time.perf_counter() - t0, 1)
    out = AUDIT / f"phase5e-benchmark-{args.records}.json"
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps({"records": args.records, "wall_seconds": res["wall_seconds"], "index_seconds": res["index_seconds"],
                      "correlation_seconds": res["correlation_seconds"], "incremental_index_seconds": res["incremental_index_seconds"],
                      "incremental_correlation_seconds": res["incremental_correlation_seconds"],
                      "rss_peak_mb_final": res["rss_peak_mb_final"], "cpu_seconds_final": res["cpu_seconds_final"],
                      "intelligence_db_mb": round(res["sizes_bytes"]["intelligence_db"] / 1048576, 1), "out": str(out)}, indent=2))


if __name__ == "__main__":
    main()
