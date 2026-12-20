# Phase 5D intelligence package

Additive case-local intelligence over an existing normalized case database
(`cases/<case_id>/parsed/case.sqlite3`). It never writes to the normalized database or original
evidence; all derived state lives in `cases/<case_id>/intelligence/intelligence.sqlite3`.

## Modules

| Module | Role |
|---|---|
| `api.py` | `IntelligenceAPI` entry point (`index`, `status`, `search`, `timeline`, `entities`, `correlate`, `assessment`) |
| `store.py` | Case-local SQLite schema, pragmas, checkpoints and deterministic IDs |
| `query.py` | Source streaming, composite `(ingestion_id, record_id)` indexing, FTS5/escaped-LIKE search, timeline and entity views |
| `correlate.py` | Evidence-root-aware correlation groups, relationships, contradictions, confidence labels and missing-evidence gaps |
| `dfir_intelligence.py` | JSON-envelope CLI |

## CLI

```text
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> status --case-id <case>
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> index --case-id <case> --batch-size 100 --max-batches 1
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> index --case-id <case> --resume
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> search --case-id <case> --text "evil.exe" --limit 50 [--cursor TOKEN]
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> timeline --case-id <case> --host HOST-A --limit 50 [--include-untimed]
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> entities --case-id <case> --entity-type user --value alice
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> correlate --case-id <case> [--batch-size 50 --max-batches 1 --resume]
python3 scripts/intelligence/dfir_intelligence.py --root <case-root> assessment --case-id <case>
```

## Invariants

- SQLite standard library only; no arbitrary SQL or caller-built SQL surface.
- Composite identity `(ingestion_id, record_id)` everywhere; latest ingestion per `(run_id, parser_id)` is selected.
- Evidence-root independence uses original evidence SHA256 from `cases/<case_id>/evidence/*.json`
  (falling back to source output hashes when evidence metadata is absent). Duplicate tools/evidence do
  not count as independent corroboration.
- Search is FTS5 when available; every term is quoted. If FTS5 is unavailable or removed, escaped
  `LIKE ... ESCAPE '\\'` is used.
- Pages are 1..1000 records (default 100) with opaque keyset cursors; results are deterministically
  ordered by composite identity (or timestamp plus composite identity for timeline).
- Indexing and correlation persist checkpoints; `--resume` continues partial work without duplicate
  composite rows. A completed resume is idempotent.
- Correlation is non-causal (`causation_claimed=false`), host-isolated for PID reuse, surfaces
  timestamp/hash conflicts, and treats missing evidence as explicit gaps rather than negative proof.
- Source record text (including prompt-injection-like content) is inert evidence; it is indexed and
  returned as data only.

## Phase 5E extensions

- `scalable.py` — SQL-side ordered streaming correlation (`engine="sql_streaming"`), file-backed SQLite temp storage, bounded group memory, durable stage checkpoints/resume, batch/time/memory budgets, cooperative cancellation and affected-host incremental refresh via `correlation_refs`.
- `rules.py` — 14 versioned evidence-backed correlation rules with required metadata (evidence, artifacts, tools, joins, temporal constraints, independence, confidence, false positives, contradictions, gaps, provenance, playbooks, fixtures).
- `reconcile.py` — non-destructive multi-tool finding reconciliation groups/queries (identical, different same evidence, complementary, independent corroboration, contradictory, unique, inconclusive) preserving every original record and tool identity.
- `crosshost.py` — case-scoped host identities/aliases and conservative cross-host relationships with confidence classes (`confirmed`, `strongly_supported`, `possible`, `unresolved`, `contradicted`); shared identifiers alone never assert lateral movement.
- `attackchain.py` — 13-stage evidence-linked observations (initial access → cleanup) with evidence levels, MITRE leads, alternatives, contradictions and explicit missing stages; no fabricated stages or attribution.
- API additions: `correlate(incremental/affected_hosts/budgets)`, `reconcile()`, `finding_groups()`, `cross_host()`, `register_host_alias()`, `attack_chain()`, `evidence_summary()`, `preflight()`. Sidecar schema `5E.1`.
- New tests: `tests/phase5e-selftest.py` (61/61), `tests/phase5e-incremental-selftest.py` (13/13), benchmarks `tests/phase5e_benchmark.py` and `tests/phase5e_scale_correlation.py`.

## Schemas and selftest

- `schemas/phase5d-query.schema.json`
- `schemas/phase5d-entity.schema.json`
- `schemas/phase5d-correlation.schema.json`
- `schemas/phase5e-{correlation,reconciliation,crosshost,attackchain,adaptive,hunts}.schema.json`
- `tests/phase5d-ae-selftest.py` (deterministic synthetic case)
- `tests/phase5e-selftest.py`, `tests/phase5e-incremental-selftest.py`
