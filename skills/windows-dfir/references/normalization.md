# Parsing and Normalization (Phase 4G)

Use this reference when planning or reviewing conversion of completed Windows tool outputs into normalized records and a per-case SQLite query store. Implementation status remains authoritative in `references/implementation-status.md`; contracts remain in `schemas/contracts.md` §3.

## Implemented scope

- **Parser engine (`scripts/parsers/`)**: explicit `registry.py` (35 processing-validated tools after Phase 5C.2; 34 fixture-validated, 1 opaque RLA), streaming readers/strategies (`engine.py`, `readers.py`, `timestamps.py`, `base.py`), deterministic IDs, parse reports and row rejections. See `scripts/parsers/README.md`.
- **Normalization store (`scripts/normalization/`)**: standard-library per-case SQLite ingestion/query layer (`dfir_ingest.py`, `ingest.py`, `sqlite_store.py`, `util.py`, `models.py`, `migrations/001_initial.sql`) plus Hermes-side SSH transport `dfir_remote_ingest.py` (exercised against Windows in Phase 4G.1). See `scripts/normalization/README.md`.
- **Schemas**: `schemas/parser-registry.schema.json`, `schemas/parse-report.schema.json`, `schemas/parse-rejection.schema.json`, `schemas/normalized-record.schema.json`, `schemas/ingestion-record.schema.json`; storage/CLI model in `schemas/normalized-db.md`.
- **Validation**: `tests/phase4g_normalization_validation.py` (offline static checks), `tests/phase4g-selftest.py`, `scripts/parsers/selftest.py`, `scripts/parsers/integration_selftest.py`, `scripts/normalization/selftest.py`; Phase 4G.1 Windows retained-output validation results in `/root/dfir-audit/phase4g1-windows-validation.json` and `/root/dfir-audit/phase4g1-remote-integration-checks.json`. Constructed selftests alone are not fixture validation.
- **Related phases**: Phase 4H playbooks/workflow and Phase 4I correlation/timeline/findings/reports consume this store; see `references/correlation.md`, `references/reporting.md`, `references/playbook-index.md`.

## Registry status (source of truth: `scripts/parsers/registry.py`)

| Status | Count | Meaning |
|---|---:|---|
| `FIXTURE_VALIDATED` | 34 | Explicit parser/selector/mapping validated against retained Windows raw outputs (Phase 4G.1 original 25; Phase 5C Zircolite; Phase 5C.1 MemProcFS/SQLECmd/Juntei/Plaso psort; Phase 5C.2 Volatility 3/SrumECmd/WxTCmd/OLEDump). |
| `PARSER_DEFINED` | 0 | No supported tool remains at definition-only status after Phase 4G.1. |
| `UNSUPPORTED_OPAQUE` | 1 | `rla`: provenance registered, binary hive rows intentionally unsupported (`support_status=unsupported_opaque`). Plaso .plaso storage remains opaque while psort JSONL is normalized. |

The corresponding registry fields are `validation_status=fixture_validated` (34), `validation_status=unsupported` with `support_status=unsupported_opaque` (1), and `validation_status=parser_defined` (0). The 35 registry tools must equal the processing-validated tool set only: manual-only tools and adapter-defined-only tools are never registered. `fixture_validated` requires actual retained Windows output validation; local constructed selftests remain non-authoritative. RLA recovered hives become derived artifacts for RECmd/RegRipper; Plaso storage remains raw/opaque and is exported via `psort` (`stage=psort`, `psort_events.jsonl`) before normalization. Zircolite's JSON bundle is retained opaque while `detections.csv` is normalized. Phase 5C.2 adds `volatility3_json_v1` (generic plugin JSON, 9 retained fixture files), `srumecmd_csv_v1` (6,811 rows across 7 tables), `wxtcmd_csv_bundle_v1` (62 Activity + 169 PackageIDs rows), and `oledump_json_v1` (`json_items`, 10 stream rows).

## Ingestion flow and invariants

1. **Start from a finished registered execution job.** The CLI accepts only `case_id` and `run_id`; it resolves `cases/<case_id>/execution/runs/<run_id>/job.json`, requires `phase=finished`/succeeded (unless explicitly allowed), a non-null `case_job_id`, and evidence records belonging to that case. There is no arbitrary source-path, tool-name, parser-override or hash argument.
2. **Verify raw outputs before and after parsing.** Every selected job output is checked against registered size/SHA256, streamed, then re-hashed; a mismatch stops ingestion (`OUTPUT_HASH_MISMATCH`, `SOURCE_CHANGED_DURING_PARSE`) and rolls back. Original evidence and raw outputs are never written.
3. **Select by registered role, not extension.** Each tool registration declares output selectors (path glob, format, role, required/optional, allow-empty, opaque). Execution logs are excluded except for stdout-primary tools (`_execution_stdout.log` is the forensic result there). Opaque companions are retained as provenance only.
4. **Preserve values and rejections.** Parsing streams with bounded rejections; malformed rows keep locator and raw excerpt, never silently dropping or coercing values. Unknown columns remain in `attributes`. Timestamps preserve raw value, source field, precision, timezone source and conversion status; unknown timezone leaves UTC null (`timezone_unknown`). Integers outside SQLite's signed 64-bit range (e.g. 64-bit unsigned Volatility VAD offsets/parents) must be preserved as exact text plus `value_json`, never clamped or allowed to fail ingestion. Parsers never emit `confirmed_finding`; detection hits use `detection_result`.
5. **Publish immutable packages atomically.** Staging writes `ingestion.json`, `records.jsonl`, `rejected.jsonl`, `parse-report.json`, `source-manifest.json`, then one SQLite transaction and rename under the case lock. Re-ingestion with the same run/parser/version/schema is deduplicated; `--reingest` creates a superseding immutable ingestion. Triggers reject updates/deletes to immutable core tables.
6. **Project one SQLite database per case.** Location: `cases/<case_id>/parsed/case.sqlite3`. JSONL remains the portable canonical output; SQLite is the indexed query projection. SQLite only — DuckDB is intentionally unsupported (not standard library, not needed for single-case/single-writer work). Migrations, online backups, case-local restore and orphan recovery are available.

## Bounded query and source retrieval

- **Storage:** SQLite via stdlib `sqlite3`; pragmas include `foreign_keys=ON`, `journal_mode=DELETE`, `synchronous=FULL`, `busy_timeout=5000`, `temp_store=MEMORY`. No JSON1/FTS5/WAL/server or external package requirement.
- **Allowlisted views:** `latest`, `timeline`, `windows-events`, `detections`, `filesystem`, `registry`, `execution`, `browser`, `network`, `iocs`.
- **Structured filters only:** allowlisted fields/operators (`eq`, `ne`, `gte`, `lte`, `contains`, `prefix`, bounded `in` with at most 100 values); sort fields are allowlisted; queries use parameter placeholders. Aggregations accept `eq` filters only.
- **Caps:** query pages 1..1,000 records (default 100) with opaque offset cursor and deterministic `record_id` tie-break; aggregations 1..500 groups; CLI source excerpts 1..8,192 chars (default 2,048) with bounded line/row locator; `list-ingestions` limit also bounded by argument validation. **No arbitrary SQL** is exposed — no `--sql`/statement option, cross-case query, or caller-built SQL.
- **Provenance retrieval:** `source` rechecks current SHA256 against the registered output, confines paths to the case, and returns a bounded excerpt only for recognized text formats/line locators.

## CLI quick reference

Run from the skill directory with stdlib Python:

```text
python3 scripts/normalization/dfir_ingest.py --root <case-root> ingest-run --case-id <case> --run-id <R-...> [--reingest]
python3 scripts/normalization/dfir_ingest.py --root <case-root> query --case-id <case> --view timeline \
  --filter '{"field":"hostname","op":"eq","value":"HOST"}' --limit 100 [--cursor TOKEN]
python3 scripts/normalization/dfir_ingest.py --root <case-root> aggregate --case-id <case> --view detections --group-by record_subtype
python3 scripts/normalization/dfir_ingest.py --root <case-root> source --case-id <case> --record-id <uuid> --ingestion-id <I-...> [--excerpt]
python3 scripts/normalization/dfir_ingest.py --root <case-root> list-ingestions --case-id <case>
python3 scripts/normalization/dfir_ingest.py --root <case-root> migrate|backup|restore|recover --case-id <case> ...
```

Exit codes: `0` success; `2` validation/policy; `3` integrity/isolation; `4` unsupported parser/schema; `5` parsing/database/publication; `6` partial ingestion; `1` unexpected. Responses are JSON envelopes.

## Phase 4G.1 Windows validation and mapping fixes

- `dfir_remote_ingest.py` deployed canonical parser/normalization files to `C:\Users\<USER>\p4f\scripts\` and ran ingestion, query, aggregate, source, repeat-ingestion, case-isolation and bounded-limit checks against the retained Phase 4F/4F.2 validation cases using Windows Python 3.11.
- All 25 supported tools were promoted to `fixture_validated` only after successful retained-output parsing (28 runs including Hayabusa CSV/JSONL variants, both hashdeep fixtures and an empty ripgrep run; 477 checks verified counts, fields, timestamps, provenance, hashes, detection status, case isolation, view dedupe and supersession).
- Real-output mapping fixes: bounded relaxed-JSON reader for LECmd/JLECmd; Hayabusa timestamps with space-separated UTC offsets; Chainsaw nested System/EventData promotion; Hayabusa JSONL `Details`/`ExtraFieldInfo` promotion; APT-Hunter epoch/ISO timestamps and host/event pivots; PECmd timeline `RunTime`; Amcache per-role `KeyLastWriteTimestamp`/`FileKeyLastWriteTimestamp`; explicit `*Utc` field-name UTC hints; `time_quality` projection; RegRipper plugin-block grouping; TrID/PDFiD source path extraction; expanded user/SID/host/path/domain aliases.
- Schema updates: `normalized-record.schema.json` adds `time_quality` and locator kind `relaxed_json_pointer`; evidence schema adds optional `derived_from` for derived artifacts.
- Derived artifacts: `dfir_case.py evidence-register --derived-from '<JSON>'` records parent evidence/run/output hash provenance. Validation chain: RLA recovered hive (run `R-20261215-165221-248288`) → derived evidence `E-013` (`duplicate_of E-004`) → RECmd run `R-20261216-035817-a80594` / `J-020` → 122 normalized records linked to `E-013`.
- Plaso: direct storage remains `UNSUPPORTED_OPAQUE`. Existing Autopsy Plaso `psort.exe` exported the retained fixture to 7 JSONL events (14,489 bytes, SHA256 `4309ba251ce6b0d3384705b7792d7b10343560d6579a848f3df728197a8b7f5d`); original `.plaso` hash unchanged. The derived `psort` JSONL parser was implemented in Phase 5C.1 (microsecond integer `timestamp`, `computer_name`, `event_identifier`, `source_name`, `message`); parse the exported JSONL rather than storage directly.

## Re-validating a parser or mapping change on Windows

1. **Back up what you will overwrite.** Copy the local skill tree; if changing `scripts/case-management/dfir_case.py`, first pull the remote copy to a backup path before `scp` deployment.
2. **Deploy canonical files only.** `python3 scripts/normalization/dfir_remote_ingest.py --deploy-only` uploads the allowlisted parser/normalization files and emits local/remote SHA256 values. Verify key remote hashes match local before testing.
3. **Point the transport at the actual case root.** For validation workspaces under `D:\DFIR-Cases\_validation\<run>\workspace`, pass `--remote-root '<workspace>' -- ingest-run --case-id <case> --run-id <R-...>`. The default `D:\DFIR-Cases` root will not resolve those cases.
4. **Re-ingest after mapping changes.** Run `ingest-run ... --reingest`; old ingestions stay immutable and the new ingestion links `supersedes_ingestion_id`. Validate against `v_latest_records` (not raw `records`) so superseded rows are not double-counted; confirm `record_count`, `rejected_count == 0`, source hashes, evidence IDs and `record_evidence` links.
5. **Exercise the remote query surface.** Use the same wrapper for `query` (limit/pagination/cursor), `aggregate`, `source --excerpt`, `list-ingestions`, repeat `ingest-run` (expect `deduplicated: true`), cross-case rejection and over-limit rejection. Check source excerpts return the expected row and `hash_matches: true`.
6. **Account for SQLite affinity when asserting fields.** `records.event_id` is a TEXT column, so integer event IDs come back as strings (`"4720"`, not `4720`); compare the stored representation.
7. **Promote only after retained-output checks pass.** Set `fixture_validated` only for tools whose actual retained runs passed; keep `unsupported_opaque` for RLA/Plaso. Update the registry set, the exact `**Phase 4G parser status:**` lines on all parser-registered cards, `tests/phase4g_normalization_validation.py`, `tests/phase4g-selftest.py`, and `scripts/parsers/selftest.py`, then rerun local static/component checks; the static test enforces card-line and doc-pointer exactness.
8. **Preserve derived-artifact provenance.** Register a recovered hive or exporter output as new evidence with `evidence-register --derived-from '<JSON>'` (parent evidence IDs, run, tool, output relative path/hash), run the downstream adapter on the new evidence ID, and verify normalized `record_evidence` references that derived ID. Do not register opaque binary formats as row-parsed event schemas.

## Limitations and false claims to avoid

- Constructed selftests and parser unit tests still prove parser behavior only; the 25 `fixture_validated` claims from Phase 4G.1 plus Phase 5C/5C.1/5C.2 additions (Zircolite, MemProcFS, SQLECmd, Juntei, Plaso psort, Volatility 3, SrumECmd, WxTCmd, OLEDump = 34 total) refer to retained synthetic/public Windows outputs; see `windows-dfir-parser-coverage.json` and Phase 4G.1/5C/5C.1/5C.2 validation artifacts.
- `rla` is `UNSUPPORTED_OPAQUE`; direct ingestion fails closed. Plaso `.plaso` storage direct ingestion fails closed/opaque, while `psort` JSONL stage output is fixture-validated. RLA recovered hives are derived artifacts for registry tools; Plaso storage requires `psort` export (implemented Phase 5C.1) before normalization.
- Only the 35 processing-validated execution tools are registered; the 27 manual-only tools and 30 active NOT_IMPLEMENTED + 4 dependency-blocked + 4 other non-automated records have no parser registration.
- Parsers produce `parsed_evidence`/`detection_result` only; corroboration and `confirmed_finding` remain analyst/reasoning-layer decisions.
- Normalization itself makes no causal, attribution or confirmed-finding judgments; those belong to correlation/findings layers with explicit limits.

## Query semantics for downstream correlation and timeline

- Query `v_latest_records`, not `records`, so superseded ingestions are not double-counted.
- `v_latest_records` has no `source_tool` or `source_relative_path`; join `ingestions` on `ingestion_id` and `source_outputs` on `source_output_id` (and use the joined `source_sha256` for provenance).
- Do not rely on `record_entities` being populated in Phase 4G/4G.1 ingestions; derive entities from record columns and `attributes_json`/record details. SQLite `event_id` is TEXT, so compare the stored string representation.
- `v_network` contains only `record_type=network`; Amcache/Shimcache parsers emit `record_type=process`, so rows can appear in execution views without being execution evidence. Filter `artifact_type`/`record_subtype` before correlating or presenting them as process execution.
- Collect candidate rows through host/user/entity indexes first, then filter details in Python when expressions are complex; bounded SQL queries and opaque pagination remain the only supported query surface.

## Related references

- Contracts: `schemas/contracts.md` §3; storage model: `schemas/normalized-db.md`.
- Procedures and gates: `references/output-parsing-normalization.md`; architecture: `references/architecture.md`; status: `references/implementation-status.md`.
- Implementation: `scripts/parsers/registry.py`, `scripts/parsers/engine.py`, `scripts/normalization/dfir_ingest.py`, `scripts/normalization/sqlite_store.py`.
- Tests: `tests/phase4g_normalization_validation.py`, `tests/phase4g-selftest.py`, `tests/README.md`.
- Per-tool status line on the 35 parser cards under `references/tools/<category>/<Tool>.md`.
