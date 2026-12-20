#!/usr/bin/env python3
"""Phase 4G static validation: registry, schemas, SQLite/query guards, pointers."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from parsers import registry as parser_registry
from normalization import sqlite_store

errors: list[str] = []


def need(condition, message: str) -> None:
    if not condition:
        errors.append(message)


EXPECTED_TOOLS = {
    "7-zip", "amcacheparser", "appcompatcacheparser", "apt-hunter", "chainsaw",
    "evtxecmd", "exiftool", "hashdeep", "hayabusa", "hindsight", "jlecmd", "lecmd",
    "mftecmd", "pdfid", "pecmd", "plaso-log2timeline", "rbcmd", "recmd", "regripper",
    "ripgrep", "rla", "sbecmd", "ssdeep", "strings", "takajo", "trid", "tshark", "zircolite",
    "memprocfs", "sqlecmd", "juntei", "volatility-3", "srumecmd", "wxtcmd", "oledump",
}
OPAQUE_TOOLS = {"rla"}
UNVALIDATED_ADAPTER_TOOLS = set()
SCHEMA_JSON = (
    "parser-registry.schema.json",
    "parse-report.schema.json",
    "parse-rejection.schema.json",
    "normalized-record.schema.json",
    "ingestion-record.schema.json",
)
CARD_BY_TOOL = {
    "hashdeep": "15-File-Analysis-and-Data-Recovery/hashdeep.md",
    "ssdeep": "15-File-Analysis-and-Data-Recovery/ssdeep.md",
    "trid": "15-File-Analysis-and-Data-Recovery/TrID.md",
    "exiftool": "14-Email-and-Document-Forensics/ExifTool.md",
    "7-zip": "17-Utilities-and-Dependencies/7-Zip.md",
    "strings": "03-Memory-Analysis/Strings.md",
    "pdfid": "14-Email-and-Document-Forensics/PDFiD.md",
    "ripgrep": "17-Utilities-and-Dependencies/ripgrep.md",
    "tshark": "12-Network-Forensics/TShark.md",
    "evtxecmd": "05-Windows-Event-Log-Analysis/EvtxECmd.md",
    "hayabusa": "05-Windows-Event-Log-Analysis/Hayabusa.md",
    "chainsaw": "05-Windows-Event-Log-Analysis/Chainsaw.md",
    "apt-hunter": "05-Windows-Event-Log-Analysis/APT-Hunter.md",
    "recmd": "04-Windows-Forensic-Artifact-Analysis/RECmd.md",
    "regripper": "04-Windows-Forensic-Artifact-Analysis/RegRipper.md",
    "rla": "04-Windows-Forensic-Artifact-Analysis/RLA.md",
    "mftecmd": "04-Windows-Forensic-Artifact-Analysis/MFTECmd.md",
    "rbcmd": "04-Windows-Forensic-Artifact-Analysis/RBCmd.md",
    "pecmd": "04-Windows-Forensic-Artifact-Analysis/PECmd.md",
    "amcacheparser": "04-Windows-Forensic-Artifact-Analysis/AmcacheParser.md",
    "appcompatcacheparser": "04-Windows-Forensic-Artifact-Analysis/AppCompatCacheParser.md",
    "jlecmd": "04-Windows-Forensic-Artifact-Analysis/JLECmd.md",
    "lecmd": "04-Windows-Forensic-Artifact-Analysis/LECmd.md",
    "sbecmd": "04-Windows-Forensic-Artifact-Analysis/SBECmd.md",
    "hindsight": "04-Windows-Forensic-Artifact-Analysis/Hindsight.md",
    "plaso-log2timeline": "07-Forensic-Timeline-Analysis/Plaso-log2timeline.md",
    "takajo": "05-Windows-Event-Log-Analysis/Takajo.md",
    "zircolite": "05-Windows-Event-Log-Analysis/Zircolite.md",
    "memprocfs": "03-Memory-Analysis/MemProcFS.md",
    "sqlecmd": "04-Windows-Forensic-Artifact-Analysis/SQLECmd.md",
    "juntei": "04-Windows-Forensic-Artifact-Analysis/Juntei.md",
    "volatility-3": "03-Memory-Analysis/Volatility-3.md",
    "srumecmd": "04-Windows-Forensic-Artifact-Analysis/SrumECmd.md",
    "wxtcmd": "04-Windows-Forensic-Artifact-Analysis/WxTCmd.md",
    "oledump": "14-Email-and-Document-Forensics/oledump.md",
}

# --- Required files -------------------------------------------------------
required_files = [
    "references/normalization.md",
    "scripts/parsers/README.md", "scripts/parsers/registry.py", "scripts/parsers/engine.py",
    "scripts/parsers/base.py", "scripts/parsers/readers.py", "scripts/parsers/timestamps.py",
    "scripts/parsers/selftest.py", "scripts/parsers/integration_selftest.py",
    "scripts/normalization/README.md", "scripts/normalization/dfir_ingest.py",
    "scripts/normalization/ingest.py", "scripts/normalization/sqlite_store.py",
    "scripts/normalization/selftest.py", "scripts/normalization/migrations/001_initial.sql",
    "schemas/normalized-db.md", "schemas/contracts.md",
    "references/architecture.md", "references/implementation-status.md",
    "references/execution-framework.md", "tests/README.md",
    "tests/phase4g_normalization_validation.py", "tests/phase4g-selftest.py",
] + [f"schemas/{name}" for name in SCHEMA_JSON]
for relative in required_files:
    need((ROOT / relative).is_file(), f"missing required file: {relative}")

# --- Registry count/status ------------------------------------------------
registry = parser_registry.REGISTRY
document = parser_registry.registry_document()
need(len(registry) == 35, f"registry must have 35 tools, found {len(registry)}")
need(set(registry) == EXPECTED_TOOLS, f"registry tool set mismatch: {sorted(set(registry) ^ EXPECTED_TOOLS)}")
need(document.get("schema_version") == "1.0", "registry document schema_version != 1.0")
need(document.get("processing_validated_tool_count") == 35, "registry document tool count != 35")
need(len(document.get("tools", [])) == 35, "registry document tools != 35")

validation_statuses = Counter(item["validation_status"] for item in document["tools"])
support_statuses = Counter(item["support_status"] for item in document["tools"])
need(validation_statuses["parser_defined"] == 0, f"expected 0 parser_defined, found {validation_statuses['parser_defined']}")
need(validation_statuses["fixture_validated"] == 34, f"expected 34 fixture_validated, found {validation_statuses['fixture_validated']}")
need(validation_statuses["unsupported"] == 1, f"expected 1 unsupported validation status, found {validation_statuses['unsupported']}")
need(support_statuses["supported"] == 34, f"expected 34 supported, found {support_statuses['supported']}")
need(support_statuses["unsupported_opaque"] == 1, f"expected 1 unsupported_opaque, found {support_statuses['unsupported_opaque']}")
need({tid for tid, item in registry.items() if item.support_status == "unsupported_opaque"} == OPAQUE_TOOLS,
     "unsupported_opaque set must be exactly rla")
for tool_id, item in registry.items():
    need(bool(item.parser_id) and bool(item.parser_version), f"{tool_id}: missing parser id/version")
    need(bool(item.selectors), f"{tool_id}: no output selectors")
    if tool_id in OPAQUE_TOOLS:
        need(item.validation_status == "unsupported", f"{tool_id}: opaque validation_status must be unsupported")
        need(any(s.opaque for s in item.selectors), f"{tool_id}: opaque selector missing")
        need(not item.mappings, f"{tool_id}: opaque tool must not claim field mappings")
    else:
        need(item.validation_status == "fixture_validated", f"{tool_id}: validation_status must be fixture_validated after Phase 4G.1")
        need(bool(item.mappings), f"{tool_id}: missing field mappings")

# --- No manual-only or adapter-only tools registered ---------------------
manual = json.loads((ROOT / "scripts/execution/manual_only_tools.json").read_text(encoding="utf-8"))
manual_ids = {item["tool_id"] for item in manual["tools"]}
need(manual.get("tool_count") == 27 and len(manual_ids) == 27, "manual-only tool count mismatch")
need(set(registry).isdisjoint(manual_ids), f"manual-only tools registered: {sorted(set(registry) & manual_ids)}")

catalog = json.loads((ROOT / "scripts/execution/tool_catalog.json").read_text(encoding="utf-8"))
need(catalog.get("tool_count") == 108, "tool catalog tool_count != 108")
catalog_by_id = {item["tool_id"]: item for item in catalog["tools"]}
need(set(registry) <= set(catalog_by_id), "registry references unknown catalog tool")
processing_validated = {
    tool_id for tool_id, item in catalog_by_id.items()
    if item.get("execution_status") == "PROCESSING_VALIDATED"
}
need(processing_validated == set(registry), "registry must equal catalog PROCESSING_VALIDATED tool set")
adapter_only = {
    tool_id for tool_id, item in catalog_by_id.items()
    if item.get("adapter_available") and item.get("execution_status") != "PROCESSING_VALIDATED"
}
need(adapter_only == UNVALIDATED_ADAPTER_TOOLS,
     f"adapter-defined-not-validated set mismatch: {sorted(adapter_only)}")
need(set(registry).isdisjoint(adapter_only), f"adapter-only tools registered: {sorted(set(registry) & adapter_only)}")
for tool_id in registry:
    item = catalog_by_id[tool_id]
    need(item.get("manual_only") is False, f"{tool_id}: registered tool is marked manual_only")
    need(item.get("adapter_available") is True, f"{tool_id}: registered tool has no adapter")

# --- Schema presence and JSON shape --------------------------------------
schemas = {}
for name in SCHEMA_JSON:
    path = ROOT / "schemas" / name
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"schema invalid JSON {name}: {exc}")
        continue
    need(isinstance(data, dict), f"schema {name} is not an object")
    need(str(data.get("$schema", "")).startswith("https://json-schema.org/draft/"), f"schema {name} missing draft $schema")
    need(data.get("type") == "object", f"schema {name} type must be object")
    schemas[name] = data

parser_schema = schemas.get("parser-registry.schema.json", {})
if parser_schema:
    need(parser_schema["properties"]["processing_validated_tool_count"].get("const") == 35,
         "parser-registry schema count const != 35")
    props = parser_schema["properties"]["tools"]["items"]["properties"]
    need(set(props["validation_status"]["enum"]) == {"parser_defined", "fixture_validated", "unsupported"},
         "parser-registry validation_status enum mismatch")
    need(set(props["support_status"]["enum"]) == {"supported", "unsupported_opaque"},
         "parser-registry support_status enum mismatch")
    item_required = set(parser_schema["properties"]["tools"]["items"]["required"])
    item_allowed = set(props)
    selector_schema = parser_schema["$defs"]["selector"]
    selector_required = set(selector_schema["required"])
    selector_allowed = set(selector_schema["properties"])
    for item in document["tools"]:
        need(item_required <= set(item), f"registry doc {item['tool_id']} missing schema fields")
        need(set(item) <= item_allowed, f"registry doc {item['tool_id']} has extra fields")
        need(item["validation_status"] in props["validation_status"]["enum"], f"{item['tool_id']}: invalid validation_status")
        need(item["support_status"] in props["support_status"]["enum"], f"{item['tool_id']}: invalid support_status")
        for selector in item["selectors"]:
            need(selector_required <= set(selector), f"{item['tool_id']}: selector missing schema fields")
            need(set(selector) <= selector_allowed, f"{item['tool_id']}: selector has extra fields")

if "parse-report.schema.json" in schemas:
    report = schemas["parse-report.schema.json"]
    need("validation_status" in report.get("required", []), "parse-report schema missing validation_status")
    need(set(report["properties"]["status"]["enum"]) == {"succeeded", "partial", "failed", "unsupported"},
         "parse-report status enum mismatch")
if "normalized-record.schema.json" in schemas:
    record = schemas["normalized-record.schema.json"]
    need("evidence_status" in record.get("required", []), "normalized-record schema missing evidence_status")
    need(set(record["properties"]["evidence_status"]["enum"]) == {"parsed_evidence", "detection_result"},
         "normalized-record evidence_status enum mismatch")
if "ingestion-record.schema.json" in schemas:
    ingestion = schemas["ingestion-record.schema.json"]
    need("ingestion_id" in ingestion.get("required", []), "ingestion-record schema missing ingestion_id")
if "parse-rejection.schema.json" in schemas:
    rejection = schemas["parse-rejection.schema.json"]
    need("error_code" in rejection.get("required", []), "parse-rejection schema missing error_code")

normalized_db = (ROOT / "schemas/normalized-db.md").read_text(encoding="utf-8")
need("SQLite" in normalized_db, "normalized-db.md missing SQLite decision")
need("DuckDB is intentionally unsupported" in normalized_db, "normalized-db.md missing DuckDB unsupported statement")
need("1,000" in normalized_db and "500" in normalized_db, "normalized-db.md missing query/aggregation caps")

# --- SQLite-only, query caps, no arbitrary SQL ---------------------------
dfir_ingest_src = (ROOT / "scripts/normalization/dfir_ingest.py").read_text(encoding="utf-8")
sqlite_src = (ROOT / "scripts/normalization/sqlite_store.py").read_text(encoding="utf-8")
ingest_src = (ROOT / "scripts/normalization/ingest.py").read_text(encoding="utf-8")
for path in sorted((ROOT / "scripts/normalization").glob("*.py")):
    text = path.read_text(encoding="utf-8").lower()
    need("import duckdb" not in text and "duckdb.connect" not in text, f"{path.name}: DuckDB dependency present")
need("import sqlite3" in sqlite_src and "sqlite3.connect" in sqlite_src, "sqlite_store.py does not use stdlib sqlite3")
need("SQLite only; DuckDB unsupported" in dfir_ingest_src, "dfir_ingest.py must declare SQLite only / DuckDB unsupported")
need("PRAGMA foreign_keys=ON" in sqlite_src and "PRAGMA synchronous=FULL" in sqlite_src,
     "sqlite_store.py missing required PRAGMAs")

need("if limit < 1 or limit > 1000:" in sqlite_src, "query page limit cap 1000 missing")
need("limit < 1 or limit > 500" in sqlite_src, "aggregation limit cap 500 missing")
need("1 <= len(value) <= 100" in sqlite_src, "in-filter value cap 100 missing")
need("1 <= number <= 8192" in dfir_ingest_src, "source excerpt cap 8192 missing")
need("if field not in FILTER_FIELDS" in sqlite_src, "query filter allowlist check missing")
need("if sort not in SORT_FIELDS" in sqlite_src, "sort allowlist check missing")
need('where.append(f"{field} {sql_op} ?")' in sqlite_src, "parameterized operator query missing")
need("','.join('?' for _ in value)" in sqlite_src, "parameterized IN query missing")
need('if field not in FILTER_FIELDS or op != "eq":' in sqlite_src, "aggregation eq-only filter guard missing")
need('columns = ",".join(RECORD_COLUMNS)' in sqlite_src, "query column allowlist not used in SQL")
need('sql = f"SELECT {columns} FROM {QUERY_VIEWS[view]}"' in sqlite_src, "query view allowlist not used in SQL")
need('sql = f"SELECT {group_by} AS value, COUNT(*) AS count FROM {QUERY_VIEWS[view]}"' in sqlite_src,
     "aggregation view allowlist not used in SQL")
for token in ("--sql", "--statement", "execute(args.sql", "execute(args.query", "executescript(args"):
    need(token not in dfir_ingest_src, f"arbitrary SQL surface found in CLI: {token}")
need("ATTACH" not in sqlite_src.upper(), "cross-database ATTACH SQL present")
need(set(sqlite_store.QUERY_VIEWS) == {
    "latest", "timeline", "windows-events", "detections", "filesystem",
    "registry", "execution", "browser", "network", "iocs",
}, "QUERY_VIEWS allowlist mismatch")
need({"event_id", "hostname", "primary_timestamp_utc", "record_id"} <= set(sqlite_store.FILTER_FIELDS),
     "FILTER_FIELDS missing expected normalized fields")
need("limit must be 1..1000" in sqlite_src, "query limit error message missing")

# --- Tool card parser status lines ---------------------------------------
EXPECTED_CARD_LINES = {
    "fixture_validated": "**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).",
    "unsupported_opaque": "**Phase 4G parser status:** `UNSUPPORTED_OPAQUE` (registry: `unsupported_opaque`; 34 fixture validated; RLA hives intentionally opaque).",
}
for tool_id, relative in CARD_BY_TOOL.items():
    path = ROOT / "references/tools" / relative
    need(path.is_file(), f"missing tool card: {relative}")
    if not path.is_file():
        continue
    text = path.read_text(encoding="utf-8")
    key = "unsupported_opaque" if registry[tool_id].support_status == "unsupported_opaque" else "fixture_validated"
    expected = EXPECTED_CARD_LINES[key]
    if tool_id == "zircolite":
        expected = "**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C against retained Windows output)."
    if tool_id in {"memprocfs", "sqlecmd", "juntei"}:
        expected = "**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.1 against retained Windows benign fixture output)."
    if tool_id == "plaso-log2timeline":
        expected = "**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; psort JSONL derived output validated in Phase 5C.1 against retained Windows output; raw `.plaso` storage remains opaque)."
    if tool_id in {"volatility-3", "srumecmd", "wxtcmd", "oledump"}:
        expected = "**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.2 against retained Windows benign fixture output)."
    need(text.count("**Phase 4G parser status:**") == 1, f"{relative}: must have exactly one Phase 4G parser status line")
    need(expected in text, f"{relative}: Phase 4G parser status line does not match registry")
status_cards = [
    path for path in (ROOT / "references/tools").rglob("*.md")
    if "**Phase 4G parser status:**" in path.read_text(encoding="utf-8", errors="replace")
]
need(len(status_cards) == 35, f"expected 35 cards with Phase 4G parser status line, found {len(status_cards)}")

# --- Documentation integration pointers ----------------------------------
pointer_expectations = {
    "SKILL.md": ["references/normalization.md", "references/implementation-status.md", "Phase 4G", "parser_defined", "unsupported_opaque", "fixture_validated"],
    "scripts/README.md": ["parsers/README.md", "normalization/README.md", "references/normalization.md", "schemas/normalized-db.md"],
    "scripts/parsers/README.md": ["registry.py", "references/normalization.md", "parser_defined", "unsupported_opaque", "fixture_validated", "phase4g_normalization_validation.py"],
    "scripts/normalization/README.md": ["references/normalization.md", "schemas/normalized-db.md", "phase4g_normalization_validation.py", "SQLite", "DuckDB", "1,000", "500", "arbitrary SQL"],
    "schemas/contracts.md": ["## 3. Output parsing and normalization (implemented Phase 4G", "references/normalization.md", "parser_defined", "unsupported_opaque", "fixture_validated", "SQLite", "DuckDB", "1,000", "500", "arbitrary SQL"],
    "references/architecture.md": ["Phase 4G", "parsers/", "normalization/", "references/normalization.md", "SQLite", "DuckDB"],
    "references/implementation-status.md": ["Phase 4G", "parser_defined", "unsupported_opaque", "fixture_validated", "references/normalization.md", "phase4g_normalization_validation.py", "SQLite", "DuckDB"],
    "references/execution-framework.md": ["references/normalization.md", "parser_defined", "unsupported_opaque", "fixture_validated"],
    "tests/README.md": ["phase4g_normalization_validation.py", "phase4g-selftest.py", "scripts/parsers/selftest.py", "scripts/parsers/integration_selftest.py", "scripts/normalization/selftest.py"],
    "references/normalization.md": ["schemas/contracts.md", "schemas/normalized-db.md", "scripts/parsers/registry.py", "scripts/parsers/engine.py", "scripts/normalization/dfir_ingest.py", "scripts/normalization/sqlite_store.py", "tests/phase4g_normalization_validation.py", "tests/README.md", "references/output-parsing-normalization.md", "parser_defined", "unsupported_opaque", "fixture_validated", "SQLite", "DuckDB", "1,000", "500", "1..8,192", "arbitrary SQL"],
    "references/tools/README.md": ["Phase 4G", "parser_defined", "unsupported_opaque", "fixture_validated"],
}
for relative, needles in pointer_expectations.items():
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"missing integration document: {relative}")
        continue
    text = path.read_text(encoding="utf-8")
    for needle in needles:
        need(needle in text, f"{relative}: missing integration pointer/status {needle!r}")

print(
    "registry_tools={} parser_defined={} unsupported_validation={} unsupported_opaque={} fixture_validated={} "
    "cards={} schemas={} pointers={}".format(
        len(registry), validation_statuses["parser_defined"], validation_statuses["unsupported"],
        support_statuses["unsupported_opaque"], validation_statuses["fixture_validated"],
        len(status_cards), len(schemas), len(pointer_expectations),
    )
)
if errors:
    print("\n".join("FAIL: " + error for error in errors))
    sys.exit(1)
print("PASS: Phase 4G normalization static validation")
