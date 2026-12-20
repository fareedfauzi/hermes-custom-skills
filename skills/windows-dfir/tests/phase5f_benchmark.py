#!/usr/bin/env python3
"""Phase 5F focused benchmark: normal vs bulk indexing at 100K records."""
from __future__ import annotations
import argparse, importlib.util, json, shutil, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from intelligence.api import IntelligenceAPI  # noqa: E402

spec = importlib.util.spec_from_file_location("phase5e_bench", ROOT / "tests" / "phase5e_benchmark.py")
p5e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p5e)


def rss_mb():
    import resource
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 1)


def run(root: Path, cid: str, n: int, bulk: bool, batch_size: int):
    case_dir = root / "cases" / cid
    shutil.rmtree(case_dir, ignore_errors=True)
    res = {"case_id": cid, "records": n, "bulk": bulk, "batch_size": batch_size,
           "execution_class": "newly_executed_local_synthetic"}
    _, res["source_build_seconds"] = p5e.timed(lambda: p5e.build_source(case_dir, cid, n))
    res["source_db_bytes"] = (case_dir / "parsed" / "case.sqlite3").stat().st_size
    api = IntelligenceAPI(root, cid)
    t0 = time.perf_counter()
    out = api.index(batch_size=batch_size, resume=True, bulk=bulk)
    res["index_seconds"] = round(time.perf_counter() - t0, 3)
    res["index_result"] = {k: out.get(k) for k in ("status", "indexed_records", "total_records", "indexed_total", "search_backend", "bulk")}
    res["records_per_second"] = round(n / res["index_seconds"], 1) if res["index_seconds"] else None
    res["rss_peak_mb"] = rss_mb()
    res["intelligence_db_bytes"] = sum(p.stat().st_size for p in (case_dir / "intelligence").glob("intelligence.sqlite3*"))
    # Search correctness spot checks.
    searches = [api.search(text="marker_100", limit=20), api.search(host="HOST-A", limit=50),
                api.search(text="item_100.exe", limit=20)]
    res["search_counts"] = [s.get("count") for s in searches]
    res["indexed_records_db"] = int(api._conn().execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0])
    res["entities_db"] = int(api._conn().execute("SELECT COUNT(*) FROM entities").fetchone()[0])
    res["fts_rows"] = int(api._conn().execute("SELECT COUNT(*) FROM records_fts").fetchone()[0]) if out.get("search_backend") == "fts5" else None
    res["source_record_hashes"] = int(api._conn().execute("SELECT COUNT(*) FROM source_record_hashes").fetchone()[0])
    api.close()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=int, default=100000)
    ap.add_argument("--out", default="/root/dfir-audit/phase5f-benchmark-100000.json")
    ap.add_argument("--scratch", default="/root/dfir-audit/.bench5f-tmp")
    args = ap.parse_args()
    root = Path(args.scratch)
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    normal = run(root, f"bench5f-normal-{args.records}", args.records, False, 200)
    bulk = run(root, f"bench5f-bulk-{args.records}", args.records, True, 500)
    result = {
        "schema": "windows-dfir.phase5f-benchmark.v1", "records": args.records,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "normal": normal, "bulk": bulk,
        "comparison": {
            "index_speedup_ratio": round(normal["index_seconds"] / bulk["index_seconds"], 3) if bulk["index_seconds"] else None,
            "index_time_reduction_percent": round((1 - bulk["index_seconds"] / normal["index_seconds"]) * 100, 2) if normal["index_seconds"] else None,
            "search_counts_equal": normal["search_counts"] == bulk["search_counts"],
            "record_counts_equal": normal["indexed_records_db"] == bulk["indexed_records_db"] and bulk["indexed_records_db"] == args.records,
            "entities_equal": normal["entities_db"] == bulk["entities_db"],
            "fts_rows_equal": normal["fts_rows"] == bulk["fts_rows"],
            "hash_rows_equal": normal["source_record_hashes"] == bulk["source_record_hashes"],
            "rss_delta_mb": round(bulk["rss_peak_mb"] - normal["rss_peak_mb"], 1),
        },
        "limits": ["100K focused synthetic benchmark only; full 5M FTS/indexing and 10M remain deferred backlog (not re-run per Phase 5F instructions)."],
    }
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"out": args.out, "normal_s": normal["index_seconds"], "bulk_s": bulk["index_seconds"],
                      "speedup": result["comparison"]["index_speedup_ratio"], "equal": result["comparison"]["search_counts_equal"] and result["comparison"]["record_counts_equal"]}, indent=2))
    shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
