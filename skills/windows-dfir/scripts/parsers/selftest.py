#!/usr/bin/env python3
"""Parser-local deterministic fixture and registry tests (stdlib only)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from parsers.base import ParseContext
from parsers.engine import parse_output
from parsers.readers import iter_delimited, iter_jsonl, iter_xml, iter_sqlite
from normalization.errors import NormalizationError
from parsers.registry import REGISTRY, registry_document, resolve_for_job, select_output
from parsers.timestamps import timestamp_object


def context(tool: str, path: Path, relative: str) -> ParseContext:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return ParseContext("20261216-parser-test", "I-20261216-000000-test00", "R-20261216-000000-test00", "J-001", ("E-001",), tool, "fixture", str(path), relative, digest)


class RegistryTests(unittest.TestCase):
    def test_exact_35_tools_and_opaque_distinction(self):
        self.assertEqual(35, len(REGISTRY))
        self.assertEqual("unsupported_opaque", REGISTRY["rla"].support_status)
        self.assertEqual("fixture_validated", REGISTRY["plaso-log2timeline"].validation_status)
        self.assertEqual("fixture_validated", REGISTRY["tshark"].validation_status)
        self.assertEqual("fixture_validated", REGISTRY["evtxecmd"].validation_status)
        self.assertEqual("unsupported", REGISTRY["rla"].validation_status)
        self.assertEqual(35, registry_document()["processing_validated_tool_count"])

    def test_dynamic_selectors(self):
        self.assertEqual("jumplist", select_output("jlecmd", "20261215165228_JumpList.automaticDestinations-ms.json")[1].role)
        self.assertEqual("mounted_devices", select_output("recmd", "20261215165218/recmd_MountedDevices.csv")[1].role)
        self.assertEqual("ioc_text", select_output("takajo", "takajo/ListDomains.txt")[1].role)

    def test_opaque_registry_bindings_fail_cleanly(self):
        for tool_id in ("rla", "plaso-log2timeline"):
            with self.subTest(tool_id=tool_id), self.assertRaises(NormalizationError) as caught:
                resolve_for_job({"tool_id": tool_id}, [])
            self.assertEqual("UNSUPPORTED_OUTPUT_ROLE", caught.exception.code)


class ReaderTests(unittest.TestCase):
    def test_csv_jsonl_rejections_xml_and_sqlite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            csv_path = root / "x.csv"
            csv_path.write_text("a,b\n1,2\n", encoding="utf-8")
            self.assertEqual({"a": "1", "b": "2"}, list(iter_delimited(csv_path))[0][1])
            jsonl = root / "x.jsonl"
            jsonl.write_text('{"a":1}\nnot-json\n', encoding="utf-8")
            rows = list(iter_jsonl(jsonl))
            self.assertEqual(2, len(rows))
            self.assertEqual("JSONL_DECODE", rows[1][1].code)
            xml = root / "x.xml"
            xml.write_text("<root><event><a>1</a></event></root>", encoding="utf-8")
            self.assertEqual("1", list(iter_xml(xml, record_tags=("event",)))[0][1]["a"])
            db = root / "x.db"
            con = sqlite3.connect(db)
            con.execute("create table events(value text)")
            con.execute("insert into events values ('ok')")
            con.commit(); con.close()
            self.assertEqual("ok", list(iter_sqlite(db, tables=("events",)))[0][1]["value"])


class ParserFixtureTests(unittest.TestCase):
    FIXTURES = {
        "hashdeep": ("_execution_stdout.log", "%%%% HASHDEEP-1.0\n%%%% size,sha256,filename\n12," + "a"*64 + ",C:\\\\a.bin\n", "file", "hash"),
        "ssdeep": ("_execution_stdout.log", 'ssdeep,1.1--blocksize:hash:hash,filename\n\n6:abc:def,"C:\\\\a.bin"\n', "file", "fuzzy_hash"),
        "trid": ("_execution_stdout.log", " 33.3% (.PNG) Portable Network Graphics (16000/1)\n", "file", "file_type_candidate"),
        "exiftool": ("_execution_stdout.log", '[{"SourceFile":"C:/a.png","System:FileModifyDate":"2026:12:16 00:49:23+08:00"}]', "file", "metadata"),
        "7-zip": ("_execution_stdout.log", "--\nPath = C:\\\\a.zip\nType = zip\nPhysical Size = 10\n\n----------\nPath = inside.txt\nSize = 2\nModified = 2026-12-16 00:49:22\n", "archive", "archive"),
        "strings": ("_execution_stdout.log", "alpha\nalpha\n", "document", "string"),
        "pdfid": ("_execution_stdout.log", "PDFiD 0.2.10 a.pdf\n PDF Header: %PDF-1.4\n obj 5\n", "document", "pdf_indicator"),
        "ripgrep": ("_execution_stdout.log", "2:marker text\n", "document", "text_match"),
        "tshark": ("_execution_stdout.log", 'frame.number,frame.time_epoch,ip.src,ip.dst,tcp.srcport,tcp.dstport,udp.srcport,udp.dstport,dns.qry.name\n"1","1790000000.123456000","192.0.2.10","192.0.2.53",,,"53000","53","example.test"\n', "network", "packet_observation"),
    }

    def test_observed_fixture_family_is_deterministic(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for tool, (relative, content, record_type, subtype) in self.FIXTURES.items():
                with self.subTest(tool=tool):
                    path = root / f"{tool}.out"
                    path.write_text(content, encoding="utf-8")
                    ctx = context(tool, path, relative)
                    first_result = parse_output(path, ctx)
                    first = list(first_result.records)
                    second = list(parse_output(path, ctx).records)
                    self.assertGreaterEqual(len(first), 1)
                    self.assertEqual(first, second)
                    self.assertEqual(record_type, first[0]["record_type"])
                    self.assertEqual(subtype, first[0]["record_subtype"])
                    self.assertEqual(ctx.source_sha256, first[0]["source_sha256"])
                    self.assertTrue(first[0]["attributes"])
                    self.assertEqual("succeeded", first_result.report.status)

    def test_parser_defined_csv_and_jsonl(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            csv_path = root / "evtx.csv"
            csv_path.write_text("TimeCreated,Computer,EventId,Payload\n2026-12-16 01:02:03,HOST,4720,data\n", encoding="utf-8")
            evtx = list(parse_output(csv_path, context("evtxecmd", csv_path, "evtx.csv")).records)[0]
            self.assertEqual("timezone_unknown", evtx["timestamps"][0]["conversion_status"])
            self.assertIsNone(evtx["timestamp_utc"])
            jsonl = root / "hindsight.jsonl"
            jsonl.write_text('{"timestamp":"2026-12-16T01:02:03Z","url":"https://example.test"}\n', encoding="utf-8")
            browser = list(parse_output(jsonl, context("hindsight", jsonl, "hindsight.jsonl")).records)[0]
            self.assertEqual("2026-12-16T01:02:03.000000Z", browser["timestamp_utc"])

    def test_opaque_roles_are_explicitly_unsupported(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "timeline.plaso"
            path.write_bytes(b"not parsed")
            result = parse_output(path, context("plaso-log2timeline", path, "timeline.plaso"))
            self.assertEqual([], list(result.records))
            self.assertEqual("unsupported", result.report.status)
            self.assertEqual("UNSUPPORTED_OUTPUT_ROLE", result.report.error_code)


class TimestampTests(unittest.TestCase):
    def test_unknown_timezone_preserved(self):
        value = timestamp_object("2026-12-16 01:02:03", semantic="observed", source_field="ts")
        self.assertEqual("timezone_unknown", value["conversion_status"])
        self.assertIsNone(value["utc"])
        self.assertEqual("2026-12-16 01:02:03", value["raw"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
