# Phase 5D — Investigation Intelligence Engine

Phase 5D extends the case workspace **additively** with an evidence-driven investigation layer. It does not replace the Phase 4I timeline/correlation/finding engine and never mutates original evidence or the normalized `parsed/case.sqlite3` database.

## Components

| Path | Role |
|---|---|
| `scripts/intelligence/` | Case-local intelligence sidecar (`cases/<case_id>/intelligence/intelligence.sqlite3`): indexing, bounded search, unified timeline, entity index, correlation groups, contradictions, confidence labels, evidence gaps, checkpoints/resume. |
| `scripts/intelligence/api.py` | `IntelligenceAPI`: `index`, `status`, `search`, `timeline`, `entities`, `correlate`, `assessment`. |
| `scripts/intelligence/dfir_intelligence.py` | JSON-envelope CLI (`status`, `index`, `search`, `timeline`, `entities`, `correlate`, `assessment`). |
| `scripts/investigation/state.py` | Version 2 investigation state: atomic revisioned saves, hypotheses, independence-aware support, contradictions, evidence gaps, checkpoints/resume, explicit stop reasons. Never auto-confirms a finding. |
| `scripts/investigation/hunts.py` | Validated bounded hunt registry (`hunts/registry.json`) reusing comprehensive profile names; plan/run records leads only. |
| `scripts/investigation/pivots.py` | Bounded pivot proposals/application and explicit stop-run recording; rejects arbitrary SQL, commands, shell/live actions. |
| `hunts/registry.json` | 10 prioritized hunt definitions: initial triage, suspicious process execution, persistence, privilege escalation, credential access, lateral movement, command and control, exfiltration, defense evasion, collection. |
| `schemas/phase5d-*.schema.json` | Query, entity, correlation and investigation-state v2 schemas. |

## Indexing and investigative search (5D-A)

- Source is read-only; composite identity is `(ingestion_id, record_id)` everywhere; latest ingestion per `(run_id, parser_id)` is selected.
- Search uses SQLite **FTS5** when available, with every term quoted; fallback is escaped `LIKE ... ESCAPE '\'`. No caller-built SQL is exposed.
- Bounded queries: limits 1..1000, opaque keyset cursors on `(ingestion_id, record_id)` (timeline: timestamp + composite identity), deterministic ordering, no overlapping pages.
- Filters: exact/partial text, host, record type, time range, entity type/value; timeline host/time filters use indexes.
- Indexing is batched, checkpointed and resumable (`--resume`); a completed index is idempotent. Appended source records are indexed incrementally after the last composite key; non-append changes (supersession/deletion) trigger a safe rebuild.
- Same-source text (including prompt-injection-like content) is stored and returned as inert data.

## Unified forensic timeline (5D-B)

- Every indexed record with a normalized UTC timestamp appears with original raw timestamp, timezone source, time quality, host, artifact type, source tool and composite provenance; untimed records require `--include-untimed` and remain `unknown` uncertainty.
- Preserves timestamp semantics via `record_type`/`artifact_type`/`record_subtype`; does not turn Prefetch/Amcache into execution proof or infer execution where unsupported.
- Host, time-window, entity and detection pivots are supported through bounded search/timeline/entity queries. Causal claims are never derived from temporal adjacency.

## Cross-tool and cross-artifact correlation (5D-C)

- Duplicate detections by `(host, event_id, EventRecordId/EventID/Rule)` collapse into one evidence-root group; duplicate tools on the same root stay `low` confidence and are **not** independent corroboration.
- Path+SHA256 corroboration across independent evidence roots (process, file, browser download) raises confidence (`high` at >=2 independent roots); still an inference, never a confirmed finding.
- Host-isolated PID-reuse detection; identical PIDs on different hosts are not merged or flagged.
- Contradictions: timestamp conflict (same host/event/EventRecordId with differing exact times), hash conflict (same host/path differing SHA256), PID reuse on one host; all preserve both records and `negative_proof=false`.
- Missing evidence families (memory, PCAP, disk image) and missing timestamps become explicit gaps, not negative findings.
- Correlation is case-isolated and host-aware; cross-host host attribution requires evidence and is never inferred from matching names/PIDs alone.

## Entities and relationships (5D-D)

- Derived entity index covers host, user (name/SID/attribute users), process GUID/PID, path, hashes, IP, domain, URL with normalized values plus raw values and composite record references.
- Relationships remain evidence-backed (`path_hash_corroboration`, `pid_reuse_observation`, duplicate group membership) with `causation_claimed: false`; no fabricated process lineage or network attribution.

## Confidence and contradictions (5D-E)

- Labels: `low`, `medium`, `high`, `very_high` for evidence-backed groups; contradictions `medium`; gaps `low`; no arbitrary numeric score.
- Confidence rationale is explicit (for example, independent evidence-root count; duplicate-root detection capped low). Competing records and interpretations remain preserved.

## Investigation reasoning and hunts (5D-F/G)

- State v2 (`windows-dfir-phase5d-investigation-state.v2`) records objectives, hypotheses (status starts `unverified_hypothesis`; `supported_by_evidence` requires >=2 independent provenance groups; `needs_more_evidence` with contradictions), support, evidence gaps, pivots, checkpoints, stop reasons and history.
- Atomic optimistic-concurrency saves reject stale revisions; checkpoints capture resumable cursors; resume clears the stop reason.
- Hunts are definitions with objective, required artifact families, questions/steps, expected observations, alternatives, false-positive notes, follow-up pivots, limitations, priority and bounds. Plans are `lead_only` and `auto_confirms_findings: false`; arbitrary SQL/execution keys are rejected.
- Pivots are allowlisted and bounded; live/offensive execution is rejected.
- LLM reasoning may interpret evidence and propose hypotheses, but stored rationale is concise and evidence-backed; no private chain-of-thought is stored.

## Playbooks (5D-H)

All 26 playbooks were reconciled: memory/disk upgraded to `PARTIALLY_AUTOMATED` (validated offline memory adapters; read-only disk extraction CLI), stale blocked steps replaced with validated OLEDump/Volatility/MemProcFS/SrumECmd routes, and each playbook gained Phase 5D initial questions, entity types, correlation/confidence requirements, gap handling and stopping conditions. Status distribution: 7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED`.

## Validation and benchmarks (5D-I)

- `tests/phase5d-ae-selftest.py`: 28/28 checks (index/search/timeline/entities/correlation/contradictions/gaps/FTS fallback/incremental index/isolation/CLI).
- `tests/phase5d-fh-selftest.py`: 29/29 checks (state v2 atomic saves, support independence, gaps/contradictions, checkpoints/resume, hunt registry, pivot rejection, schema).
- `tests/phase5d_scenarios.py`: 20 scenarios, 50/50 checks, results in `/root/dfir-audit/phase5d-scenario-validation.json`.
- `tests/phase5d_benchmark.py`: synthetic benchmarks 100K/1M; results `phase5d-benchmark-<n>.json`, report `/root/dfir-audit/windows-dfir-phase5d-benchmark-report.md`.
- Historical Phase 4/5B/5C/5C.1/5C.2 local suites are rerun and recorded; Windows-only validations are not claimed as newly executed unless run on the DFIR PC.

## Security and limits

- SQLite stdlib only; no new services, databases, dependencies or global configuration changes.
- All queries are parameterized and allowlisted; limits, query budgets and checkpoints bound resource use.
- Evidence text/filenames/command lines are untrusted data and never interpreted as instructions.
- Live acquisition, live endpoint scanning, containment and remediation remain out of scope; final incident report generation is deferred to Phase 5E.
- Correlation currently evaluates the indexed record set in memory using a trimmed column projection; 1M-record behavior is measured in the benchmark report and limits are documented there.

## Implementation and validation pitfalls

- **Static validators encode the prior baseline.** When changing playbook status or unblocking steps, update Markdown, `playbooks/catalog.json`, the `playbook-index.md` table and `tests/phase4h_playbook_validation.py` expectations together. That validator requires catalog `schema_version == "1.0"`, each playbook file to contain `Phase 4I` / `MANUAL_ONLY` / `not completed analysis`, and its status-distribution assertions must be reconciled deliberately when capabilities change.
- **SKILL.md has a hard token cap.** `tests/validate_skill.py` rejects estimated tokens outside roughly 1500–3400 (`chars // 4`). Keep required pointers/status strings (`Phase 4F`, `Phase 4G`, `Phase 4I`, reference paths) while trimming elsewhere; verify with `python3 tests/validate_skill.py` after any SKILL edit.
- **Grep for stale numeric assertions when coverage changes.** Test files outside the current phase can hard-code tool/parser/playbook counts (for example a parser selftest asserting an old registry size); update them from the actual registry/catalog instead of assuming a green new-phase suite covers them.
- **Incremental indexing only appends keys above the current maximum.** The delta scan resumes after the highest indexed `(ingestion_id, record_id)`. New ingestion IDs in tests must sort later (e.g. `I-ZZZ-INC`); if a completed delta pass does not match source total, the engine deliberately resets and rebuilds rather than leaving stale rows.
- **Measure index and correlation memory separately.** `ru_maxrss` is cumulative for the process: indexing streams at roughly 34 MB RSS in the 1M benchmark, while correlation's Python buckets push peak RSS to roughly 1.9 GB. Schedule correlation sequentially for large cases and do not cite index RSS as correlation memory headroom.
- **Additive path changes may require touching generated Markdown.** Playbook sections and index tables are separate artifacts from `catalog.json`; a catalog-only edit leaves stale status/step text. Use a scripted reconciliation pass and rerun `phase4h_playbook_validation.py` after.
