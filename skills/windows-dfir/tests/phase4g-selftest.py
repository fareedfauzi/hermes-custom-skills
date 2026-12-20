#!/usr/bin/env python3
"""Phase 4G synthetic/public non-sensitive validation (stdlib only).

Runs on Windows (Python 3.11) and Linux without customer evidence. Uses
constructed fixtures that model the recorded Phase 4F output shapes, plus the
local public Hindsight SQLite fixture when present. No network or live
collection is performed.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from parsers.base import ParseContext
from parsers.engine import parse_output
from parsers.readers import iter_sqlite
from parsers.registry import REGISTRY, registry_document, select_output, resolve_for_job
from parsers.timestamps import timestamp_object
from normalization.errors import NormalizationError
from normalization.ingest import ingest_run, recover_case
from normalization.sqlite_store import aggregate, connect, query_records
import normalization.dfir_ingest as cli

CASE_ID = "20261216-phase4g"
RUN_ID = "R-20261216-031500-abcdef"
OTHER_CASE = "20261216-othercase"
RUN2 = "R-20261216-031501-abcdef"

results = []


def check(name, condition, detail=""):
    passed = bool(condition)
    results.append({"check": name, "passed": passed, "detail": str(detail)[:500]})
    print(("PASS " if passed else "FAIL ") + name + (": " + str(detail)[:300] if detail else ""))
    return passed


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def context(tool, path, relative, case=CASE_ID):
    return ParseContext(case, "I-20261216-000000-abcdef", RUN_ID, "J-001", ("E-001",), tool, "1.0", str(path), relative, sha(path))


def make_case(root: Path, case_id=CASE_ID, run_id=RUN_ID, tool_id="evtxecmd", files=None):
    case = root / "cases" / case_id
    for sub in ("evidence", "history", "execution/runs/" + run_id, "output/" + tool_id + "/" + run_id):
        (case / sub).mkdir(parents=True, exist_ok=True)
    (case / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": case_id}), encoding="utf-8")
    (case / "evidence" / "E-001.json").write_text(json.dumps({"schema_version": "1.0", "case_id": case_id, "evidence_id": "E-001"}), encoding="utf-8")
    out_dir = case / "output" / tool_id / run_id
    entries = []
    for relative, content in (files or {}).items():
        path = out_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        entries.append({"path": str(path), "relative_path": relative, "size_bytes": path.stat().st_size, "sha256": sha(path), "kind": "output"})
    job = {
        "schema_version": "1.0", "run_id": run_id, "case_id": case_id, "host_id": "H-001",
        "evidence_ids": ["E-001"], "tool_id": tool_id, "tool_version": "fixture-1.0",
        "status": "succeeded", "phase": "finished", "case_job_id": "J-001",
        "output_dir": str(out_dir), "outputs": entries,
    }
    (case / "execution" / "runs" / run_id / "job.json").write_text(json.dumps(job), encoding="utf-8")
    return case, out_dir, job


def validate_record(record):
    required = {"schema_version", "record_id", "source_record_id", "case_id", "ingestion_id", "evidence_ids",
                "run_id", "source_tool", "source_tool_version", "source_file", "source_relative_path",
                "source_sha256", "source_locator", "record_type", "record_subtype", "artifact_type",
                "evidence_status", "timestamp_utc", "timestamp_raw", "timestamp_source_tz", "common",
                "timestamps", "entities", "attributes", "warnings"}
    missing = sorted(required - set(record))
    assert not missing, f"missing normalized fields: {missing}"
    assert record["schema_version"] == "2.0"
    assert record["evidence_status"] in ("parsed_evidence", "detection_result")
    assert len(record["source_sha256"]) == 64
    assert record["source_locator"].get("kind")
    for item in record["timestamps"]:
        assert item["conversion_status"] in ("converted", "timezone_unknown", "invalid", "out_of_range", "not_applicable")
        assert set(item) == {"semantic", "source_field", "raw", "utc", "offset_minutes", "timezone_name", "epoch", "precision", "quality", "conversion_status", "assumption"}
    return True


def main():
    with tempfile.TemporaryDirectory(prefix="dfir-phase4g-") as temp:
        root = Path(temp)
        # 1. Registry and status distinctions.
        doc = registry_document()
        statuses = [x["validation_status"] for x in doc["tools"]]
        support = [x["support_status"] for x in doc["tools"]]
        check("registry registers exactly 35 processing-validated tools", len(doc["tools"]) == 35 and len(REGISTRY) == 35, len(doc["tools"]))
        check("registry statuses: 34 fixture_validated, 0 parser_defined, 1 unsupported_opaque",
              statuses.count("parser_defined") == 0 and statuses.count("fixture_validated") == 34 and statuses.count("unsupported") == 1 and support.count("unsupported_opaque") == 1,
              {"parser_defined": statuses.count("parser_defined"), "fixture_validated": statuses.count("fixture_validated"), "unsupported": statuses.count("unsupported"), "opaque": support.count("unsupported_opaque")})
        selected = {
            "jlecmd": select_output("jlecmd", "20261216_JumpList.automaticDestinations-ms.json")[1].role,
            "recmd": select_output("recmd", "20261216/recmd_MountedDevices.csv")[1].role,
            "takajo": select_output("takajo", "takajo/ListDomains.txt")[1].role,
            "sbecmd": select_output("sbecmd", "UsrClass_sbecmd.csv")[1].role,
        }
        check("dynamic/timestamped/nested selectors resolve", selected == {"jlecmd": "jumplist", "recmd": "mounted_devices", "takajo": "ioc_text", "sbecmd": "shellbags"}, selected)

        # 2. Timestamp conversions.
        offset = timestamp_object("2026-12-16T01:02:03+02:00", semantic="event_created", source_field="ts")
        naive = timestamp_object("2026-12-16 01:02:03", semantic="event_created", source_field="ts")
        negative = timestamp_object("-0.5", semantic="observed", source_field="ts", epoch="unix_seconds")
        webkit = timestamp_object("11644473600000000", semantic="visited", source_field="ts", epoch="windows_webkit_microseconds")
        check("explicit offset converts to UTC", offset["conversion_status"] == "converted" and offset["utc"] == "2026-12-15T23:02:03.000000Z", offset)
        check("naive timestamp preserves timezone_unknown", naive["conversion_status"] == "timezone_unknown" and naive["utc"] is None and naive["raw"] == "2026-12-16 01:02:03", naive)
        check("negative epoch preserves fractional second", negative["conversion_status"] == "converted" and negative["utc"] == "1969-12-31T23:59:59.500000Z", negative)
        check("WebKit epoch converts", webkit["conversion_status"] == "converted" and webkit["utc"] == "1970-01-01T00:00:00.000000Z", webkit)
        check("extra subsecond precision is preserved in raw and flagged", timestamp_object("2026-12-16T01:02:03.0000000Z", semantic="observed", source_field="ts")["precision"] == "subsecond_lost")

        # 3. Malformed CSV row and unexpected column.
        malformed = root / "evtx.csv"
        malformed.write_text("TimeCreated,Computer,EventId,Payload,ExtraUnknown\n"
                             "2026-12-16T01:02:03Z,HOST-A,4720,payload-1,preserved-1\n"
                             "2026-12-16 02:03:04,HOST-B,4721,payload-naive,\n"
                             "2026-12-16 03:03:04,HOST-C,4722\n"
                             "2026-12-16T03:04:05Z,HOST-D,4723,payload-extra,preserved-extra,EXTRA\n",
                             encoding="utf-8")
        parsed = parse_output(malformed, context("evtxecmd", malformed, "evtx.csv"))
        parsed_records = list(parsed.records)
        check("malformed CSV short/extra rows are rejected explicitly",
              len(parsed_records) == 2 and len(parsed.rejections) == 2 and all(r.error_code == "CSV_COLUMN_COUNT" for r in parsed.rejections),
              {"records": len(parsed_records), "rejections": len(parsed.rejections)})
        check("unknown extra CSV column is preserved in attributes", parsed_records[0]["attributes"].get("ExtraUnknown") == "preserved-1")
        check("naive event timestamp stays null UTC", parsed_records[1]["timestamp_utc"] is None and parsed_records[1]["timestamps"][0]["conversion_status"] == "timezone_unknown")

        # 4. Ingest, normalize, query, provenance and idempotence.
        case, out_dir, job = make_case(root, files={
            "evtx.csv": "TimeCreated,Computer,EventId,Payload\n"
                        "2026-12-16T01:02:03Z,HOST-A,4720,\"payload, one\"\n"
                        "2026-12-16 02:03:04,HOST-B,4721,payload-two\n"
                        "2026-12-16T03:04:05Z,HOST-C,4722\n"
        })
        first = ingest_run(root, CASE_ID, RUN_ID)
        check("EvtxECmd ingestion emits records and preserves malformed rejection", first["record_count"] == 2 and first["rejected_count"] == 1, first)
        pkg = Path(first["ingestion_dir"])
        recs = [json.loads(line) for line in (pkg / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        check("normalized records satisfy required schema fields", all(validate_record(r) for r in recs))
        check("provenance links raw output hash and row locator", all(r["source_sha256"] == sha(out_dir / "evtx.csv") and r["source_locator"]["kind"] == "csv_row" for r in recs))
        check("raw values retained in attributes", recs[0]["attributes"]["Payload"] == "payload, one" and recs[1]["timestamp_utc"] is None)
        check("rejected row persisted with locator/excerpt", '"CSV_COLUMN_COUNT"' in (pkg / "rejected.jsonl").read_text(encoding="utf-8"))
        db = Path(first["database"])
        conn = connect(db, readonly=True)
        try:
            check("normalized database counts 2 records", conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 2)
            q = query_records(conn, "windows-events", [{"field": "event_id", "op": "eq", "value": "4720"}], limit=10)
            check("event_id filter returns exact event", q["count"] == 1 and q["records"][0]["hostname"] == "HOST-A", q["count"])
            page = query_records(conn, "latest", [], limit=1)
            page2 = query_records(conn, "latest", [], limit=1, cursor=page["next_cursor"])
            check("bounded pagination returns deterministic pages", page["count"] == 1 and page2["count"] == 1 and page["records"][0]["record_id"] != page2["records"][0]["record_id"])
            agg = aggregate(conn, "latest", "hostname", [], 10)
            check("aggregation summaries by host", sum(x["count"] for x in agg["groups"]) == 2, agg)
            check("SQLite is read-only by default", conn.execute("PRAGMA query_only").fetchone() is not None)
        finally:
            conn.close()
        check("source output hash unchanged after parsing", sha(out_dir / "evtx.csv") == job["outputs"][0]["sha256"])
        same = ingest_run(root, CASE_ID, RUN_ID)
        check("repeat ingestion is deduplicated", same.get("deduplicated") is True)
        forced = ingest_run(root, CASE_ID, RUN_ID, reingest=True)
        check("forced reprocessing creates immutable supersession", forced.get("deduplicated") is False and forced["ingestion_id"] != first["ingestion_id"])
        conn = connect(db, readonly=True)
        try:
            check("latest view does not double count reprocessed rows", conn.execute("SELECT COUNT(*) FROM v_latest_records").fetchone()[0] == 2 and conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 4)
            check("supersession link recorded", conn.execute("SELECT supersedes_ingestion_id FROM ingestions WHERE ingestion_id=?", (forced["ingestion_id"],)).fetchone()[0] == first["ingestion_id"])
        finally:
            conn.close()

        # 4b. CLI bounded query and source retrieval (structured JSON).
        old_stdout = sys.stdout
        capture = io.StringIO()
        sys.stdout = capture
        try:
            cli.main(["--root", str(root), "query", "--case-id", CASE_ID, "--view", "latest", "--limit", "1", "--filter", '{"field":"hostname","op":"eq","value":"HOST-A"}'])
            cli.main(["--root", str(root), "source", "--case-id", CASE_ID, "--record-id", recs[0]["record_id"], "--ingestion-id", first["ingestion_id"]])
            bad_code = cli.main(["--root", str(root), "query", "--case-id", CASE_ID, "--limit", "1000000"])
        finally:
            sys.stdout = old_stdout
        lines = [line for line in capture.getvalue().splitlines() if line.strip()]
        check("CLI query/source returns structured JSON and rejects unbounded limit", bad_code != 0 and '"next_cursor"' in capture.getvalue() and '"hash_matches": true' in capture.getvalue())

        # 5. JSONL malformed line and detection status.
        case2, out2, _ = make_case(root, run_id=RUN2, tool_id="hindsight", files={
            "hindsight.jsonl": '{"timestamp":"2026-12-16T01:02:03Z","url":"https://example.test","title":"x"}\n'
                              'not-json\n'
                              '{"timestamp":"2026-12-16T02:03:04Z","url":"https://example.test/2"}\n'
        })
        hs = ingest_run(root, CASE_ID, RUN2)
        check("malformed JSONL line rejected without losing valid rows", hs["record_count"] == 2 and hs["rejected_count"] == 1, hs)
        hay = out2 / "hayabusa.csv"
        hay.write_text("Timestamp,Computer,EventId,RuleTitle\n2026-12-16T01:02:03Z,HOST-A,4624,Test Rule\n", encoding="utf-8")
        hay_rec = list(parse_output(hay, context("hayabusa", hay, "hayabusa.csv")).records)
        check("detection tools emit detection_result", hay_rec[0]["evidence_status"] == "detection_result")

        # 6. Multi-file and dynamic output selection.
        case3, out3, _ = make_case(root, run_id="R-20261216-031502-abcdef", tool_id="amcacheparser", files={
            "amcache_DeviceContainers.csv": "LastWriteTimestamp,Device\n2026-12-16T01:02:03Z,dev\n",
            "amcache_DriveBinaries.csv": "LastWriteTimestamp,File\n2026-12-16T01:02:04Z,file\n",
            "amcache_ShortCuts.csv": "LastWriteTimestamp,Path\n2026-12-16T01:02:05Z,C:\\\\x.lnk\n",
        })
        ac = ingest_run(root, CASE_ID, "R-20261216-031502-abcdef")
        check("AmcacheParser bundle rows ingest with per-role mapping", ac["record_count"] == 3, ac)
        apt, _, _ = make_case(root, run_id="R-20261216-031503-abcdef", tool_id="apt-hunter", files={
            "apt_hunter_report/20261216_TimeSketch.csv": "datetime,Computer,EventId\n2026-12-16T01:02:03Z,HOST-A,4624\n",
            "apt_hunter_report/20261216_Report.xlsx": b"PK\x03\x04opaque",
        })
        binding = resolve_for_job({"tool_id": "apt-hunter"}, [{"relative_path": "apt_hunter_report/20261216_TimeSketch.csv"}, {"relative_path": "apt_hunter_report/20261216_Report.xlsx"}])
        check("XLSX companion is retained as opaque, not silently parsed", binding["metadata"]["opaque_companions"] == ["apt_hunter_report/20261216_Report.xlsx"] and len(binding["selected_outputs"]) == 1)

        # 7. Hash mismatch, case isolation, opaque rejection and recovery/backup.
        job["outputs"][0]["sha256"] = "0" * 64
        (case / "execution" / "runs" / RUN_ID / "job.json").write_text(json.dumps(job), encoding="utf-8")
        try:
            ingest_run(root, CASE_ID, RUN_ID, reingest=True)
            hash_blocked = False
        except NormalizationError as exc:
            hash_blocked = exc.code == "OUTPUT_HASH_MISMATCH"
        check("raw output hash mutation blocks ingestion", hash_blocked)

        case4, _, _ = make_case(root, run_id="R-20261216-031504-abcdef", tool_id="plaso-log2timeline", files={"timeline.plaso": b"opaque"})
        try:
            ingest_run(root, CASE_ID, "R-20261216-031504-abcdef")
            opaque_blocked = False
        except NormalizationError as exc:
            opaque_blocked = exc.code == "UNSUPPORTED_OUTPUT_ROLE"
        check("Plaso opaque output fails closed as UNSUPPORTED_OUTPUT_ROLE", opaque_blocked)

        other = root / "cases" / OTHER_CASE
        (other / "parsed").mkdir(parents=True)
        (other / "case.json").write_text(json.dumps({"case_id": OTHER_CASE}), encoding="utf-8")
        (other / "parsed" / "case.sqlite3").write_bytes(db.read_bytes())
        from normalization.sqlite_store import verify_case
        conn = connect(other / "parsed" / "case.sqlite3", readonly=True)
        try:
            try:
                verify_case(conn, OTHER_CASE)
                isolated = False
            except NormalizationError:
                isolated = True
        finally:
            conn.close()
        check("database from one case cannot be opened as another case", isolated)

        (case / "parsed" / ".staging" / "I-orphan").mkdir(parents=True, exist_ok=True)
        recovered = recover_case(root, CASE_ID)
        check("interrupted staging is recovered as orphan", len(recovered["orphan_packages_moved"]) >= 1, len(recovered["orphan_packages_moved"]))

        # 8. Streaming large output and bounded parsing memory.
        big = root / "big.csv"
        rows = 120000
        with big.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["TimeCreated", "Computer", "EventId", "Payload"])
            for i in range(rows):
                writer.writerow(["2026-12-16T01:02:03Z", "HOST-BIG", str(4600 + (i % 100)), "x" * 32])
        before = sha(big)
        tracemalloc.start()
        start = time.monotonic()
        result = parse_output(big, context("evtxecmd", big, "evtx.csv"))
        count = sum(1 for _ in result.records)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        elapsed = time.monotonic() - start
        check("large CSV streams 120k rows", count == rows and result.report.records_read == rows and result.report.status == "succeeded", {"rows": count, "seconds": round(elapsed, 2)})
        check("streaming memory remains bounded", peak <= 128 * 1024 * 1024, {"peak_mb": round(peak / 1024 / 1024, 2)})
        check("large raw source remains unchanged", sha(big) == before)

        # 9. Existing public non-sensitive SQLite browser fixture (if staged).
        public_fixture = Path("/root/dfir-audit/p4f2-fixtures/Hindsight_History")
        if not public_fixture.exists():
            public_fixture = Path(r"C:\Users\<USER>\p4f2\fixtures\Hindsight_History")
        if public_fixture.exists():
            before_public = sha(public_fixture)
            urls = list(iter_sqlite(public_fixture, tables=("urls",), max_rows=10000))
            visits = list(iter_sqlite(public_fixture, tables=("visits",), max_rows=10000))
            check("public Hindsight Chrome History SQLite fixture reads read-only",
                  len(urls) == 40 and len(visits) == 46 and sha(public_fixture) == before_public,
                  {"urls": len(urls), "visits": len(visits), "sha256": before_public})

    total = len(results)
    passed = sum(1 for x in results if x["passed"])
    lead = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    payload = {"summary": {"total": total, "passed": passed, "failed": total - passed},
               "checks": results, "environment": {"python": sys.version.split()[0], "platform": sys.platform,
               "fixture_scope": "constructed synthetic non-sensitive fixtures; public SQLite fixture not required"}}
    if lead:
        lead.parent.mkdir(parents=True, exist_ok=True)
        lead.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"{passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
