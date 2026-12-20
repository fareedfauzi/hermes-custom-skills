# Phase 4G normalized data store

## Phase 5D addendum

Phase 5D does not alter the normalized schema. It adds a separate, case-local read-only projection database at `cases/<case_id>/intelligence/intelligence.sqlite3` (SQLite standard library, FTS5 when available) for bounded investigative search, unified timeline, entity index, correlation groups, contradictions, evidence gaps and checkpoints. The normalized database remains the immutable source of truth; composite identity `(ingestion_id, record_id)` is preserved in the sidecar. See `references/phase5d-intelligence.md`.

## Storage decision

Phase 4G uses **one SQLite database per case**, implemented only with Python 3.11's standard-library `sqlite3`. SQLite is the indexed/query projection; each ingestion's canonical portable output remains immutable JSONL. DuckDB is intentionally unsupported: it is not in the Python standard library, would introduce a deployment dependency, and is not needed for the single-case/single-writer workload.

Database location: `cases/<case_id>/parsed/case.sqlite3`.

SQLite settings are `foreign_keys=ON`, `journal_mode=DELETE`, `synchronous=FULL`, `busy_timeout=5000`, and `temp_store=MEMORY`. The implementation does not depend on JSON1, FTS5, WAL, servers, or external packages.

## Case layout

`ensure_case_layout()` upgrades old cases idempotently without modifying originals:

```text
parsed/
  case.sqlite3
  index.json
  ingestions/<I-...>/
    ingestion.json
    records.jsonl
    rejected.jsonl
    parse-report.json
    source-manifest.json
  backups/
  recovery/
  .staging/
```

Original evidence and execution outputs are never written. Every selected output is checked against the finished execution job's registered size/SHA256 before parsing and SHA256 is recomputed after parsing and immediately before publication.

## Ingestion contract

The CLI accepts only `case_id + run_id`; it does not accept an arbitrary source path, tool name, hash, or parser override. The run must be a registered execution job at `execution/runs/<run_id>/job.json`, have `phase=finished`, normally have `status=succeeded`, and carry a non-null `case_job_id`. Every referenced evidence record must still belong to the case.

An ingestion has a separate `I-YYYYMMDD-HHMMSS-xxxxxx` identity. Records and supporting rows are append-only. Database triggers reject updates/deletes to ingestion, source-output, and record core tables. Reprocessing with the same run/parser/parser-version/schema returns the existing ingestion; `--reingest` creates a new immutable ingestion whose `supersedes_ingestion_id` points to the previous one. Views select the newest ingestion without deleting history.

Parsing streams to `.staging`; duplicate record IDs are rejected through a temporary SQLite set instead of unbounded memory. Final source verification, SQLite insertion, staging rename, and index replacement occur under the normalization case lock and one SQLite transaction. On failure the transaction rolls back and a published package/index is restored. `recover` moves orphan staging/publication packages to `parsed/recovery` and rebuilds the index from committed SQLite state.

Schema migrations use numbered SQL files under `scripts/normalization/migrations`. A pre-migration online SQLite backup is placed in `parsed/backups`. Manual `backup` and case-local `restore` are available; restore validates `PRAGMA integrity_check` and refuses paths outside that case's backup directory.

## Parser registry interface assumptions

Phase 4G imports `parsers.registry` only at ingestion time. The parser package directory must be importable from the containing `scripts/` directory. No import through `case-management/` or `execution/` is attempted.

The preferred registry API is:

```python
resolve_for_job(job: dict, outputs: list[dict]) -> binding | None
```

For compatibility, `resolve(job, outputs)`, `get_binding(job, outputs)`, `get_parser(tool_id)`, `get(tool_id)`, or a `REGISTRY[tool_id]` mapping are also accepted. A binding must expose:

- `parser_id: str`
- `parser_version: str`
- `parse` or `parser.parse`, callable
- selected outputs as `selected_outputs`/`outputs`, or `select_outputs(job, outputs)`

Selected output entries identify a registered `relative_path` and may provide `role`/`parser_role` and `format`. If the binding supplies no selector, normalization excludes execution logs by default and permits `_execution_stdout.log` only for the documented stdout-primary tools. Parsers must never select paths absent from the execution job.

The parse callable may receive `SourceOutput`, `source=SourceOutput`, or `(source.path, SourceOutput)`. It yields dictionaries. A normal item requires `record_type`; it may provide normalized fields, `source_locator`, IDs, timestamps, entities, attributes, and warnings. Missing deterministic IDs are generated with UUIDv5 from the source SHA256/path/locator and schema major version. A rejection item is `{"rejection": {...}}` or has `kind="rejection"`. Parsers may not emit `confirmed_finding`. Source locators include `csv_row`, `jsonl_line`, `json_pointer`, `relaxed_json_pointer` (LECmd/JLECmd relaxed JSON), `text_line`, `text_block`, `xml_element`, and `sqlite_row`.

## Relational schema

Core tables:

- `schema_info`: applied database schema versions.
- `ingestions`: immutable ingestion provenance/counts/artifact paths and supersession link.
- `source_outputs`: selected output, role/format, size, and pre/post hashes.
- `records`: promoted common fields (including `primary_timestamp_utc`, `primary_timestamp_raw`, `time_quality`, `timezone_source`) plus JSON preservation of attributes/warnings.
- `record_evidence`, `record_times`, `record_entities`: one-to-many normalized data.
- `record_fields`: uncommon attributes flattened without requiring SQLite JSON1.
- `rejections`: bounded excerpt, raw hash, locator, and stable error.

Stable views: `v_latest_records`, `v_timeline`, `v_windows_events`, `v_detections`, `v_filesystem`, `v_registry`, `v_execution_artifacts`, `v_browser`, `v_network`, and `v_iocs`.

Each case owns its database. Opening verifies that all existing ingestion case IDs match the requested case. Paths and execution provenance are constrained to the case directory. Cross-case SQL and arbitrary SQL are not exposed.

## CLI

```text
python dfir_ingest.py --root <case-root> ingest-run --case-id <case> --run-id <R-...> [--reingest]
python dfir_ingest.py --root <case-root> query --case-id <case> --view timeline \
  --filter '{"field":"hostname","op":"eq","value":"HOST"}' --limit 100 [--cursor TOKEN]
python dfir_ingest.py --root <case-root> aggregate --case-id <case> --view detections --group-by record_subtype
python dfir_ingest.py --root <case-root> source --case-id <case> --record-id <uuid> --ingestion-id <I-...> [--excerpt]
python dfir_ingest.py --root <case-root> list-ingestions --case-id <case>
python dfir_ingest.py --root <case-root> migrate|backup|restore|recover ...
```

Queries are structured and bounded: allowlisted views/columns/operators, maximum 1,000 records per page, opaque offset cursor, deterministic secondary record-ID ordering, and at most 500 aggregation groups. Operators are `eq`, `ne`, `gte`, `lte`, `contains`, `prefix`, and bounded `in`; aggregation filters permit `eq` only. Source retrieval joins record provenance to the registered output, rechecks current SHA256, and only returns a bounded line excerpt for recognized text formats and line/row locators.

All CLI responses are JSON envelopes. Exit codes: `0` success, `2` validation/policy, `3` integrity/isolation, `4` unsupported parser/schema, `5` parsing/database/publication, `6` partial ingestion, and `1` unexpected error.


## Phase 5E sidecar schema addendum

`cases/<case_id>/intelligence/intelligence.sqlite3` schema `5E.1` adds `finding_groups`, `attack_stages`, `cross_host_relationships`, `host_identities`, `correlation_refs` and `phase5e_rules_cache`, plus query-pattern indexes on `indexed_records`. Existing `parsed/case.sqlite3` schema remains `DB_SCHEMA_VERSION=2`; no source tables/columns are altered by Phase 5E. Existing case sidecars are upgraded automatically on connect via `CREATE TABLE IF NOT EXISTS` and `schema_version` metadata upsert; original rows remain unchanged.
