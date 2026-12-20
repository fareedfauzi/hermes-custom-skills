#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

from normalization.errors import NormalizationError
from normalization.ingest import ingest_run, recover_case
from normalization.sqlite_store import aggregate, connect, query_records

CASE_ID = "20261216-phase4g"
RUN_ID = "R-20261216-030000-abcdef"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Registry:
    @staticmethod
    def resolve_for_job(job, outputs):
        primary = next(x for x in outputs if x["relative_path"] == "events.jsonl")

        def parse(source):
            with source.path.open("r", encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, 1):
                    item = json.loads(line)
                    if item.get("bad"):
                        yield {"rejection": {"error_code": "TEST_BAD_ROW", "error_message": "synthetic rejection",
                                             "source_locator": {"kind": "jsonl_line", "line": line_number}, "raw": item}}
                        continue
                    yield {
                        "source_locator": {"kind": "jsonl_line", "line": line_number},
                        "source_record_index": line_number,
                        "record_type": "event", "record_subtype": "windows_event", "artifact_type": "windows_event_log",
                        "timestamp_utc": item["time"], "timestamp_raw": item["time"], "hostname": item["host"],
                        "summary": item["message"], "attributes": {"event_id": item["event_id"], "payload": item},
                        "timestamps": [{"semantic": "event_time", "source_field": "time", "raw": item["time"],
                                        "utc": item["time"], "quality": "exact", "conversion_status": "converted"}],
                        "entities": [{"entity_type": "hostname", "role": "subject", "value_raw": item["host"],
                                      "value_normalized": item["host"].casefold()}],
                    }

        return {"parser_id": "test-events", "parser_version": "1.0", "parse": parse,
                "selected_outputs": [{**primary, "role": "primary_jsonl", "format": "jsonl"}],
                "metadata": {"limitations": ["synthetic selftest"]}}


class CrashRegistry:
    @staticmethod
    def resolve_for_job(job, outputs):
        primary = next(x for x in outputs if x["relative_path"] == "events.jsonl")
        def parse(source):
            raise RuntimeError("parser crash")
            yield
        return {"parser_id": "crash", "parser_version": "1.0", "parse": parse, "selected_outputs": [primary]}


class MutatingRegistry:
    @staticmethod
    def resolve_for_job(job, outputs):
        primary = next(x for x in outputs if x["relative_path"] == "events.jsonl")
        def parse(source):
            yield {"source_locator": {"kind": "jsonl_line", "line": 1}, "record_type": "event"}
            with source.path.open("a", encoding="utf-8") as handle:
                handle.write('{"changed":true}\n')
        return {"parser_id": "mutating", "parser_version": "1.0", "parse": parse, "selected_outputs": [primary]}


class NormalizationSelfTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="dfir-normalization-")
        self.root = Path(self.tmp.name)
        case = self.root / "cases" / CASE_ID
        (case / "evidence").mkdir(parents=True)
        (case / "history").mkdir()
        (case / "execution" / "runs" / RUN_ID).mkdir(parents=True)
        output = case / "output" / "test_tool" / RUN_ID
        output.mkdir(parents=True)
        (case / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID}), encoding="utf-8")
        (case / "evidence" / "E-001.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID,
             "evidence_id": "E-001"}), encoding="utf-8")
        self.source = output / "events.jsonl"
        rows = [
            {"time": "2026-12-16T01:00:00.000Z", "host": "HOST-A", "event_id": 1, "message": "one"},
            {"bad": True},
            {"time": "2026-12-16T02:00:00.000Z", "host": "HOST-B", "event_id": 2, "message": "two"},
        ]
        self.source.write_text("".join(json.dumps(x) + "\n" for x in rows), encoding="utf-8")
        job = {
            "schema_version": "1.0", "run_id": RUN_ID, "case_id": CASE_ID, "host_id": "H-001",
            "evidence_ids": ["E-001"], "tool_id": "test_tool", "tool_version": "1.2.3",
            "status": "succeeded", "phase": "finished", "case_job_id": "J-001",
            "output_dir": str(output), "outputs": [{"path": str(self.source), "relative_path": "events.jsonl",
                "size_bytes": self.source.stat().st_size, "sha256": sha(self.source), "kind": "output"}],
        }
        (case / "execution" / "runs" / RUN_ID / "job.json").write_text(json.dumps(job), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_ingest_query_reprocess_and_immutability(self):
        first = ingest_run(self.root, CASE_ID, RUN_ID, registry=Registry)
        self.assertEqual(first["record_count"], 2)
        self.assertEqual(first["rejected_count"], 1)
        self.assertEqual(first["status"], "succeeded")
        package = Path(first["ingestion_dir"])
        for name in ("ingestion.json", "records.jsonl", "rejected.jsonl", "parse-report.json", "source-manifest.json"):
            self.assertTrue((package / name).is_file(), name)

        db = Path(first["database"])
        conn = connect(db, readonly=True)
        try:
            result = query_records(conn, "timeline", [{"field": "hostname", "op": "prefix", "value": "HOST"}], limit=1)
            self.assertEqual(result["count"], 1)
            self.assertIsNotNone(result["next_cursor"])
            second_page = query_records(conn, "timeline", [], limit=1, cursor=result["next_cursor"])
            self.assertEqual(second_page["count"], 1)
            groups = aggregate(conn, "latest", "hostname", [], 10)
            self.assertEqual(sum(x["count"] for x in groups["groups"]), 2)
        finally:
            conn.close()

        same = ingest_run(self.root, CASE_ID, RUN_ID, registry=Registry)
        self.assertTrue(same["deduplicated"])
        forced = ingest_run(self.root, CASE_ID, RUN_ID, registry=Registry, reingest=True)
        self.assertNotEqual(first["ingestion_id"], forced["ingestion_id"])

        raw = sqlite3.connect(db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                raw.execute("UPDATE ingestions SET status='partial' WHERE ingestion_id=?", (first["ingestion_id"],))
        finally:
            raw.close()

        conn = connect(db, readonly=True)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM records").fetchone()[0], 4)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM v_latest_records").fetchone()[0], 2)
            self.assertEqual(conn.execute("SELECT supersedes_ingestion_id FROM ingestions WHERE ingestion_id=?", (forced["ingestion_id"],)).fetchone()[0], first["ingestion_id"])
        finally:
            conn.close()

    def test_hash_mismatch_rejected_before_parse(self):
        self.source.write_text(self.source.read_text(encoding="utf-8") + "tamper\n", encoding="utf-8")
        with self.assertRaises(NormalizationError) as caught:
            ingest_run(self.root, CASE_ID, RUN_ID, registry=Registry)
        self.assertEqual(caught.exception.code, "OUTPUT_HASH_MISMATCH")

    def test_parser_crash_rolls_back_and_recovery_moves_staging(self):
        with self.assertRaises(NormalizationError) as caught:
            ingest_run(self.root, CASE_ID, RUN_ID, registry=CrashRegistry)
        self.assertEqual(caught.exception.code, "PARSING_FAILED")
        db = self.root / "cases" / CASE_ID / "parsed" / "case.sqlite3"
        conn = connect(db, readonly=True)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ingestions").fetchone()[0], 0)
        finally:
            conn.close()
        recovered = recover_case(self.root, CASE_ID)
        self.assertGreaterEqual(len(recovered["orphan_packages_moved"]), 1)

    def test_source_changed_during_parse_rolls_back(self):
        with self.assertRaises(NormalizationError) as caught:
            ingest_run(self.root, CASE_ID, RUN_ID, registry=MutatingRegistry)
        self.assertEqual(caught.exception.code, "SOURCE_CHANGED_DURING_PARSE")
        db = self.root / "cases" / CASE_ID / "parsed" / "case.sqlite3"
        conn = connect(db, readonly=True)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ingestions").fetchone()[0], 0)
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        finally:
            conn.close()

    def test_case_isolation(self):
        ingest_run(self.root, CASE_ID, RUN_ID, registry=Registry)
        other = self.root / "cases" / "20261216-other"
        (other / "parsed").mkdir(parents=True)
        (other / "case.json").write_text(json.dumps({"case_id": "20261216-other"}), encoding="utf-8")
        (other / "parsed" / "case.sqlite3").write_bytes((self.root / "cases" / CASE_ID / "parsed" / "case.sqlite3").read_bytes())
        from normalization.sqlite_store import verify_case
        conn = connect(other / "parsed" / "case.sqlite3", readonly=True)
        try:
            with self.assertRaises(NormalizationError):
                verify_case(conn, "20261216-other")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
