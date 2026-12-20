# Output Parsing and Normalization

Use this reference when converting completed forensic-tool outputs into normalized records and a per-case query layer. This is a procedure and design gate; implementation status remains in `implementation-status.md`.

## Procedure

1. **Start from a finished registered execution job.** Resolve `case_id`, execution run ID, case processing job ID, evidence IDs, tool ID/version, output manifest and recorded hashes. Do not accept an arbitrary source path as a parser input.
2. **Inspect the actual output before mapping it.** Record relative filename, format/magic, header or top-level shape, tool version, row count, representative values and SHA256. Select by tool ID + output role + schema discriminator; never select by extension alone.
3. **Classify each tool/format mapping.** Use exactly `parser_defined`, `fixture_validated`, or `unsupported`. Only a retained, hash-addressed raw output produced by the recorded tool version, with semantic assertions, qualifies as `fixture_validated`; help/version output, filename presence, parser unit tests and constructed local selftests are `parser_defined` only. If the Windows workstation or retained output store is unavailable, record the blocker and do not promote the mapping.
4. **Stream and preserve.** Use reusable CSV/TSV/JSONL/XML/SQLite/text readers, then tool-specific mappings. Preserve every original value and raw-output locator; route malformed rows to explicit rejection records. Never silently drop or coerce a value.
5. **Normalize timestamps conservatively.** Preserve raw text, semantic, source field, precision, epoch and timezone source. Convert only under a documented artifact/tool rule. If timezone is unknown, leave UTC null and mark it unknown; never assume UTC or workstation-local time.
6. **Keep evidence semantics distinct.** Deterministic extraction is `parsed_evidence`; rule/alert hits are `detection_result`; parsers never emit `confirmed_finding`. Derived stacks or summaries retain their upstream lineage and are not independent corroboration.
7. **Publish atomically.** Hash source output before and after parsing. Write normalized JSONL, rejections and parse report in staging, validate counts/schema/hashes, then commit one immutable ingestion. A completed ingestion must trace record → parse report → raw output hash → execution run/job → evidence ID/hash.
8. **Project into one SQLite database per case.** Prefer Python `sqlite3`: it is available without installation and keeps the case self-contained. Treat JSONL as the portable canonical representation and SQLite as the bounded query/index projection. Use transactions, foreign keys, fixed migrations and indexes; avoid caller-supplied SQL and do not depend on JSON1/FTS5.
9. **Query through typed bounded filters.** Support stable pagination and explicit filters for time, host, user/SID, process, path, hash, IP/domain, Event ID and detection status. Cap page size and returned field sizes; return source-record links with every result.
10. **Validate release gates.** Test semantic field mappings, malformed/unexpected input, unknown timezones, deterministic IDs/output, repeat ingestion, independent duplicates, interruption/rollback, case isolation, bounded queries, source/evidence integrity and all prior case/execution regressions.

## Output-selection pitfalls

- Do not parse every `job.outputs` entry: execution logs and data files are mixed together.
- Do not globally exclude execution logs: for stdout-oriented tools, `_execution_stdout.log` is the forensic result.
- Match dynamic filenames and nested subdirectories by registered output role and schema, not a requested basename; tools may emit timestamp-prefixed or multiple subtype files.
- Treat binary derivatives such as recovered hives as hashed derived artifacts unless a validated row parser exists.
- Permit empty output only for a role explicitly documented as valid; a successful process with a malformed or header-only output is not parser success.
- Preserve repeated source observations. Re-ingesting the same source/parser version is idempotent, but identical content in independent rows or outputs remains separately traceable and may only share a duplicate-group marker.

## Reader hardening pitfalls

- A CSV `DictReader` fills missing trailing columns with `None`; reject both short and extra rows explicitly instead of treating missing cells as empty strings.
- Reject duplicate JSON object keys and DTD/ENTITY declarations in XML before parsing; do not add a third-party XML dependency for this.
- Open SQLite inputs read-only/immutable with `query_only=ON` and `trusted_schema=OFF`; never write or attach to evidence databases.
- Convert epoch seconds with `Decimal`; handle negative fractional epochs by borrowing one second, and preserve raw precision when truncating subsecond digits.

## SQLite decision boundary

Use SQLite for the default local per-case store when no installation is authorized. Consider DuckDB only if it is already available or separately approved and a workload requires columnar cross-case analytics; never make it a hidden dependency. Keep databases under the case `parsed/` tree, not beside original evidence or raw tool outputs.

## Phase 4G.1 observed-format lessons

- LECmd/JLECmd `--json` output is relaxed JavaScript-style JSON (unquoted keys/values, literal Windows backslashes); use the bounded `iter_relaxed_json` reader, never `eval` and never a JSON escape decoder that turns `\t` in paths into tabs. Locators are `relaxed_json_pointer`.
- Hayabusa CSV timestamps can contain a space before the numeric offset (`... +08:00`); normalize that whitespace before ISO parsing. Fields explicitly ending in `Utc` (such as AppCompatCache `LastModifiedTimeUTC`) use a UTC hint; other naive timestamps remain `timezone_unknown`.
- Chainsaw nests event fields under `document.data.Event.System`/`EventData`; promote scalar fields for pivots while preserving the complete original document in `attributes`. Hayabusa JSONL `Details`/`ExtraFieldInfo` are promoted similarly without changing raw attributes.
- AmcacheParser bundle roles use `KeyLastWriteTimestamp` (and `FileKeyLastWriteTimestamp` for unassociated entries), not one shared column; APT-Hunter `timestamp` is Unix seconds while `datetime` is ISO with offset; PECmd timeline uses `RunTime`; RegRipper separates plugin blocks with dashed lines.
- Derived artifacts keep lineage explicitly: RLA recovered hives are registered as evidence with `derived_from` provenance and processed by RECmd/RegRipper; Plaso storage is exported with `psort` first, and direct storage is not forced into event schemas.
