# Phase 4G normalization

Standard-library per-case SQLite ingestion/query layer. SQLite is supported; DuckDB is intentionally unsupported (no hidden dependency; immutable JSONL remains the portable canonical output). See `../../references/normalization.md` for the full behavior, status and limits, and `../../schemas/normalized-db.md` for the storage model and CLI contract.

- `dfir_ingest.py` — CLI entry point (`ingest-run`, `query`, `aggregate`, `source`, `list-ingestions`, `migrate`, `backup`, `restore`, `recover`), with `_dispatch --b64` for the SSH transport.
- `dfir_remote_ingest.py` — Hermes-side SSH/SCP transport for Phase 4G; uploads canonical parser/normalization files and invokes `dfir_ingest.py` with base64 JSON argv (exercised against Windows in Phase 4G.1: deployment, remote ingestion, repeat deduplication, bounded query/aggregate and source retrieval verified).
- `ingest.py` — finished-run validation, source selection through the parser registry (`parsers.registry`), pre/post SHA256 checks, staged JSONL/report/source-manifest packages, atomic SQLite publication, re-ingestion supersession and recovery.
- `sqlite_store.py` — schema/PRAGMAs, append-only triggers, migrations, query views, bounded structured filters/aggregations, backup/restore and case isolation checks.
- `migrations/001_initial.sql`, `util.py`, `models.py`, `errors.py`, `ids.py` — schema, locking/atomic helpers, dataclasses, stable errors/IDs.
- `selftest.py` — synthetic lifecycle/query checks; `../../tests/phase4g-selftest.py` — broader constructed-fixture checks; `../../tests/phase4g_normalization_validation.py` — offline static validation.

Safety/limits: input is only `case_id + run_id` from a finished registered execution job; raw outputs are never modified; paths stay inside the case; queries use allowlisted views/fields/operators with parameter placeholders; caps are 1..1,000 records per query page and 1..500 aggregation groups; no arbitrary SQL and no DuckDB. Parser registry after Phase 5C.2 reports 35 processing-validated tools: 34 `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque` (`rla`). Plaso `.plaso` storage remains opaque while `psort` JSONL output is normalized. Run `python3 scripts/normalization/selftest.py` from the skill directory.
