# Phase 5E — Scalable Intelligence, Reconciliation, Cross-Host, Attack Chain and Adaptive Investigation

## Scope

Phase 5E extends the existing case-local intelligence sidecar and investigation package. It does not replace Phase 5D APIs, normalized case DBs, adapters, parsers, tool installations or manual-only/WELA exclusions. Sidecar schema version is `5E.1`; original `parsed/case.sqlite3` is read-only.

## New and extended modules

| Module | Purpose |
|---|---|
| `scripts/intelligence/scalable.py` | SQL-side streaming correlation engine (`engine="sql_streaming"`): single ordered pass per rule, file-backed SQLite temp storage, only current group refs in Python. Batch/time/memory budgets, cooperative cancellation, durable stage checkpoints/resume, affected-host incremental correlation via `correlation_refs`. |
| `scripts/intelligence/rules.py` | Versioned registry of 14 evidence-backed correlation rules (`5E-CR-001`…`014`) with required evidence, artifacts, tools, joins, temporal constraints, independence, confidence, false positives, contradictions, gaps, provenance, playbooks and fixtures. |
| `scripts/intelligence/reconcile.py` | Multi-tool finding reconciliation from normalized detection records; preserves every record and tool identity. Finding groups: identical, different findings on same evidence, complementary pattern, independent corroboration, contradictory, unique, inconclusive. |
| `scripts/intelligence/crosshost.py` | Case-scoped host identities/aliases, explicit remote activity vs shared-indicator relationships, confidence classes (`confirmed`, `strongly_supported`, `possible`, `unresolved`, `contradicted`), conservative clock observations. Never infers lateral movement from a shared IP/user/hash/rule alone. |
| `scripts/intelligence/attackchain.py` | Evidence-ref-linked stage observations across 13 stages (initial access → cleanup), MITRE mappings as leads, stage alternatives, contradictions, missing-stage list; no fabricated stages, confirmed conclusions or actor attribution. |
| `scripts/investigation/lifecycle.py` | `AdaptiveInvestigation`: bounded persistent lifecycle using offline APIs only; budgets for cycles/queries/results/time; allowlisted pivots; interruption checkpoint/resume; state v2; stop conditions; structured summary. |
| `hunts/registry.json` | 23 prioritized hunt definitions (all 20 requested categories covered), each with required metadata, allowed pivots, budgets, stopping conditions, independence/confidence/false-positive/missing-evidence criteria; all `lead_only`, `auto_confirms_findings=false`. |

## CLI/API additions

`IntelligenceAPI` retains existing methods and adds:

- `correlate(batch_size=..., max_batches=..., resume=..., incremental=..., affected_hosts=..., memory_budget_mb=..., max_seconds=..., cancel_event=...)`
- `reconcile(refresh=True, limit=...)`, `finding_groups(kind=..., limit=...)`
- `cross_host(refresh=True, clock_tolerance_seconds=..., limit=...)`, `register_host_alias(alias, canonical, ...)`
- `attack_chain(refresh=True, limit=...)`
- `evidence_summary()`, `preflight(minimum_free_mb=...)`

CLI `scripts/intelligence/dfir_intelligence.py` retains Phase 5D commands; direct Python API is used for the new Phase 5E outputs and contracts.

## Validation levels

| Level | Status |
|---|---|
| Discovered | Hosted tool discovery unchanged (Phase 5C.2 baseline 100 active/35 validated) |
| Processing validated | No new tool adapter claims in Phase 5E |
| Parser fixture validated | Existing 34 fixture-validated + 1 opaque retained; no parser changes |
| Local Phase 5E implementation tests | `tests/phase5e-selftest.py` 61/61; `tests/phase5e-incremental-selftest.py` 13/13 |
| Phase 5D regressions | `phase5d-ae-selftest.py` 28/28; `phase5d_scenarios.py` 20 scenarios/50 checks |
| Windows runtime | See `windows-dfir-phase5e-windows-runtime-report.md` and `phase5e-windows-validation.json` |
| Benchmarks | 100K/1M full results and 5M pre-indexed correlation-scale result in Phase 5E benchmark report (full 5M indexing explicitly deferred) |

## Implementation and validation pitfalls

- **Streaming correlation needs selective grouping keys and one ordered pass.** Keep only the current group's refs in Python, but reject broad keys that collapse hundreds/thousands of records into one group (for example, authentication sessions require a non-empty LogonId; grouping by host+account with an empty session key created huge payloads, slow correlation and multi-GB sidecars). Measure group cardinality and max payload size on a 10K fixture before running 100K/1M.
- **Do not query one SELECT per group.** Per-group key lookups make correlation O(groups × rows) and were ~70× slower at 100K than a single SQL-ordered streaming pass grouped in Python. Use SQLite `ORDER BY` with file-backed temp storage (`PRAGMA temp_store=FILE`), fetchmany batches, and only materialize one group at a time.
- **Preserve bounded-work partial semantics even when no groups match.** If a caller supplies `max_batches` and the result set is empty, still return a resumable `partial` checkpoint instead of silently completing; existing investigation scenarios expect the slice/resume contract.
- **Incremental indexing must detect non-append source changes.** A changed source fingerprint with zero newly inserted rows, or a total mismatch, means modification/removal/supersession: reset and rebuild the derived index rather than serving stale rows. Append-only incremental correlation updates only affected hosts via `correlation_refs` and must preserve unaffected host-derived items.
- **Run cheap static validators after every documentation/hunt edit.** The structural validator enforces an SKILL.md token budget (~2,000–3,000 tokens) and the Phase 4G static validator requires the literal `Phase 4G` pointer plus parser-status terms in SKILL.md; the Phase 5D FH selftest expects `hunts/registry.json` `priority_order` to retain the legacy first-two-category meaning even when more hunts are added. Fix the text/data, do not weaken the tests.
- **Windows validation CLI response shape:** `dfir_case.py case-create` returns `{case_id, status}` (not `{ok: true}`); assert `returncode == 0`, `case_id` match and `status == "open"`. Deploy the current scripts as an isolated tar (exclude `__pycache__`) before a validation rerun; hardlink large approved memory fixtures instead of copying; verify original hashes afterward.
- **Do not over-label runtime validation.** Tool-generated Windows EVTX fixtures may contain no cross-host telemetry; if cross-host behavior needs runtime coverage, run a clearly separated `synthetic_normalized_fixture_on_windows_not_tool_evidence` case and label it separately from actual tool processing. Historical Windows suites are not newly executed results.
- **Benchmark labeling and safety.** Test a 10K/100K sample before committing to multi-million runs. If full FTS/entity indexing at 5M exceeds the shared-VPS safe time/CPU budget, defer it explicitly and report any pre-indexed correlation-only scale run as a different execution class; never present it as a full 5M indexing measurement. Validate 100K/1M correctness and bounded RSS before reporting scale gains.
- **Close deliverable bookkeeping from the final accepted run.** Keep a progress file and do not declare completion while a required deliverable or benchmark is pending. When a deferred benchmark later completes, update the report, validation matrix, changes diff and progress from its JSON output in one pass; then re-run final regressions and rebuild/verify the manifest. Any edit after manifest generation (even a one-line report or README correction) invalidates the recorded hash, so regenerate and verify again before summarizing. When closing from a background-completion notification turn, approvals are unavailable: write helper scripts with `write_file` and run them instead of heredoc shell commands, and defer approval-gated cleanup such as recursive scratch deletion to a user-present turn.

## Invariants preserved

- Original raw/normalized records are never deleted or overwritten by correlation/reconciliation/attack-chain derivation.
- Multiple tools parsing the same evidence root are not treated as independent corroboration.
- Relationships carry `causation_claimed=false`; no latency/proximity-based causal inference.
- Evidence content is inert data; no commands from evidence are executed and no live actions are performed.
- Evidence gaps are non-negative-proof; missing attack stages are explicit gaps.
- Case identity and paths remain confined under the existing case-local directories.
