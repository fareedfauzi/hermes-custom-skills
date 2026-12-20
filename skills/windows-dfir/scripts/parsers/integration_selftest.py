#!/usr/bin/env python3
"""End-to-end parser registry -> normalization ingestion tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from normalization.errors import NormalizationError
from normalization.ingest import ingest_run
from parsers import registry as parser_registry

CASE_ID = "20261216-parser-integration"
EVTX_RUN = "R-20261216-040000-a1b2c3"
TSHARK_RUN = "R-20261216-040100-d4e5f6"
PLASO_RUN = "R-20261216-040200-aabbcc"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ParserNormalizationIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dfir-parser-integration-")
        self.root = Path(self.temp.name)
        self.case = self.root / "cases" / CASE_ID
        (self.case / "evidence").mkdir(parents=True)
        (self.case / "history").mkdir()
        (self.case / "execution" / "runs").mkdir(parents=True)
        (self.case / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID}), encoding="utf-8")
        (self.case / "evidence" / "E-001.json").write_text(
            json.dumps({"schema_version": "1.0", "case_id": CASE_ID, "evidence_id": "E-001"}), encoding="utf-8"
        )

    def tearDown(self):
        self.temp.cleanup()

    def _write_job(self, run_id: str, tool_id: str, tool_version: str, files: dict[str, tuple[bytes, str]], case_job_id: str):
        output_dir = self.case / "output" / tool_id / run_id
        output_dir.mkdir(parents=True)
        outputs = []
        for relative, (content, kind) in files.items():
            path = output_dir.joinpath(*Path(relative).parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            outputs.append({
                "path": str(path),
                "relative_path": relative,
                "size_bytes": path.stat().st_size,
                "sha256": sha256(path),
                "kind": kind,
            })
        job = {
            "schema_version": "1.0",
            "run_id": run_id,
            "case_id": CASE_ID,
            "host_id": "H-001",
            "evidence_ids": ["E-001"],
            "tool_id": tool_id,
            "tool_version": tool_version,
            "status": "succeeded",
            "phase": "finished",
            "case_job_id": case_job_id,
            "output_dir": str(output_dir),
            "outputs": outputs,
        }
        run_dir = self.case / "execution" / "runs" / run_id
        run_dir.mkdir()
        (run_dir / "job.json").write_text(json.dumps(job), encoding="utf-8")

    def test_evtxecmd_and_tshark_ingest_with_actual_registry(self):
        evtx_csv = (
            "TimeCreatedUtc,Computer,EventId,MapDescription,Payload\n"
            "2026-12-16T01:02:03Z,HOST-A,4720,User Account Created,fixture payload\n"
        ).encode("utf-8")
        self._write_job(
            EVTX_RUN,
            "evtxecmd",
            "1.5.0.0",
            {
                "evtx.csv": (evtx_csv, "output"),
                "_execution_stdout.log": (b"EvtxECmd completed\n", "execution_log"),
                "_execution_stderr.log": (b"", "execution_log"),
            },
            "J-001",
        )
        tshark_csv = (
            "frame.number,frame.time_epoch,ip.src,ip.dst,tcp.srcport,tcp.dstport,udp.srcport,udp.dstport,dns.qry.name\n"
            '"1","1790000000.123456000","192.0.2.10","192.0.2.53",,,"53000","53","example.test"\n'
            '"2","1790000001.000000000","192.0.2.11","192.0.2.53",,,"53001","53","bad.test","extra"\n'
        ).encode("utf-8")
        self._write_job(
            TSHARK_RUN,
            "tshark",
            "4.6.3",
            {
                "_execution_stdout.log": (tshark_csv, "execution_log"),
                "_execution_stderr.log": (b"", "execution_log"),
            },
            "J-002",
        )

        evtx_result = ingest_run(self.root, CASE_ID, EVTX_RUN, registry=parser_registry)
        tshark_result = ingest_run(self.root, CASE_ID, TSHARK_RUN, registry=parser_registry)
        self.assertEqual((1, 0, "succeeded"), (evtx_result["record_count"], evtx_result["rejected_count"], evtx_result["status"]))
        self.assertEqual((1, 1, "succeeded"), (tshark_result["record_count"], tshark_result["rejected_count"], tshark_result["status"]))

        connection = sqlite3.connect(evtx_result["database"])
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                "SELECT record_subtype,hostname,src_ip,dst_ip,domain,primary_timestamp_utc FROM records ORDER BY record_subtype"
            ).fetchall()
            self.assertEqual(2, len(rows))
            by_subtype = {row["record_subtype"]: dict(row) for row in rows}
            self.assertEqual("HOST-A", by_subtype["windows_event"]["hostname"])
            self.assertEqual("2026-12-16T01:02:03.000000Z", by_subtype["windows_event"]["primary_timestamp_utc"])
            self.assertEqual("192.0.2.10", by_subtype["packet_observation"]["src_ip"])
            self.assertEqual("192.0.2.53", by_subtype["packet_observation"]["dst_ip"])
            self.assertEqual("example.test", by_subtype["packet_observation"]["domain"])
            self.assertIsNotNone(by_subtype["packet_observation"]["primary_timestamp_utc"])
            source_roles = connection.execute("SELECT relative_path,format,parser_role,status FROM source_outputs ORDER BY relative_path").fetchall()
            self.assertEqual(
                [("_execution_stdout.log", "csv", "primary_stdout", "succeeded"), ("evtx.csv", "csv", "events", "succeeded")],
                [tuple(row) for row in source_roles],
            )
            rejection = connection.execute("SELECT error_code,source_locator_json FROM rejections").fetchone()
            self.assertEqual("CSV_COLUMN_COUNT", rejection["error_code"])
            self.assertIn('"row":3', rejection["source_locator_json"])
        finally:
            connection.close()

    def test_opaque_plaso_fails_with_unsupported_output_role(self):
        self._write_job(
            PLASO_RUN,
            "plaso-log2timeline",
            "20180818",
            {"timeline.plaso": (b"SQLite format 3\x00opaque fixture", "output")},
            "J-003",
        )
        with self.assertRaises(NormalizationError) as caught:
            ingest_run(self.root, CASE_ID, PLASO_RUN, registry=parser_registry)
        self.assertEqual("UNSUPPORTED_OUTPUT_ROLE", caught.exception.code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
