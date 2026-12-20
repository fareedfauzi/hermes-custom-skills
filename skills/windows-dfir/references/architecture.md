# Architecture — windows-dfir

## Phase 5D addition

Phase 5D adds an additive investigation-intelligence layer without replacing Phase 4I or the normalized workspace: `scripts/intelligence/` (case-local `intelligence/intelligence.sqlite3` sidecar: indexed bounded search, unified timeline, entities, correlation/contradictions/confidence/gaps, checkpoints/resume), `scripts/investigation/` (persistent state v2, hypotheses, hunts, pivots, stop reasons) and `hunts/registry.json`. Playbooks reconciled to Phase 5D status (7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED`). See `references/phase5d-intelligence.md`.

## Design (Option D from Phase 4A)

- **Thin hub (this skill):** SKILL.md ~2.8–3.4k tokens; on-demand references; contracts; implemented scripts for case-management, execution, parsing/normalization, Phase 4H workflow/playbooks, and Phase 4I correlation/timeline/findings/reporting.
- **Execution layer (`dfir-pc`):** SSH/SCP, cmd/PowerShell quoting, file ops, error handling, safety/approval rules. Never embed tool command docs here for execution; cite it.
- **Methodology layer:** `digital-forensics` (generic IR principles), `threat-hunting` (hypotheses/Sigma), `threat-intelligence` (OSINT corroboration), `email-security` (email checklist).
- **Specialists:** `malware-analysis`, `reverse-engineering`, `ida-reverse`, etc., only when the task is sample/binary analysis. Preserve the existing malware RE environment; do not route forensic artifacts there.

## Directory layout

```
windows-dfir/
  SKILL.md
  references/            foundational docs + indexes
    tools/               per-tool reference cards by category (108 cards; Phase 4D)
  artifacts/             artifact knowledge cards (137 cards; Phase 4E)
  playbooks/             investigation playbooks + catalog.json (Phase 4H; 26 playbooks)
  schemas/               component contracts and schemas (Phase 4B; Phase 4G parser/normalization; Phase 4H investigation state)
  scripts/
    case-management/     case/evidence scripts (implemented in Phase 4C: dfir_case.py)
    execution/           safe-run/job scripts (implemented Phase 4F–4F.2: dfir_exec.py, adapters.py, dfir_remote.py, manual_only_tools.json, catalog)
    parsers/             output parsers (Phase 4G + 5C + 5C.1 + 5C.2: 35 processing-validated registrations, 34 fixture_validated, 0 parser_defined, 1 unsupported_opaque)
    normalization/       per-case SQLite ingestion/query layer (implemented Phase 4G; SQLite only, DuckDB unsupported; JSONL canonical)
    workflow/            investigation workflow engine (implemented Phase 4H: dfir_workflow.py; playbook selection/planning/state/resume/pivots/bounded queries)
    correlation/         Phase 4I correlation engine + timeline (implemented: common.py, entities.py, timeline.py, engine.py, dfir_correlate.py)
    intelligence/        Phase 5D case-local intelligence sidecar (api.py, query.py, correlate.py, store.py, dfir_intelligence.py)
    investigation/       Phase 5D persistent state v2, hunts and pivots (state.py, hunts.py, pivots.py)
    reporting/           Phase 4I findings store/promotion + report generator/verification (implemented: findings.py, reporting.py)
  hunts/                 Phase 5D bounded hunt registry (registry.json; 10 prioritized hunts)
  benchmarks/phase4j/    Phase 4J harness, dataset manifest, scenarios, blind candidate generator, offline scorer, scale benchmark
  templates/             case/custody templates (Phase 4C) + reports/dfir-investigation-report.md (Phase 4I)
  tests/                 validation + routing dry runs + Phase 4G/4H/4I static/selftests
```

Rule: **no nested SKILL.md** anywhere below this directory; supporting docs are plain Markdown so skill discovery sees exactly one skill (`windows-dfir`).

## Ownership matrix

| Concern | Owner | Contract |
|---|---|---|
| Scope, case ID, evidence manifest, chain of custody | windows-dfir case-management script (implemented Phase 4C) | `schemas/contracts.md` §1 |
| SSH execution, stdout/stderr/exit, approval, timeouts | dfir-pc | `schemas/contracts.md` §2 |
| Raw tool output capture | windows-dfir execution runner (`dfir_exec.py` via `dfir_remote.py`) + dfir-pc | §2 |
| Parse and normalize to canonical records | windows-dfir parsers/normalization (Phase 4G + 5C + 5C.1 + 5C.2: 34 fixture_validated + 1 unsupported_opaque; SQLite projection) | §3 |
| Investigation playbooks/workflow state, hypotheses, pivots | windows-dfir playbooks + scripts/workflow + scripts/investigation (Phase 4H; Phase 5D reconciled: 7 WORKFLOW_VALIDATED, 17 PARTIALLY_AUTOMATED, 2 ROUTING_VALIDATED, 0 BLOCKED) | `playbooks/catalog.json`, `schemas/investigation.schema.json`, `schemas/phase5d-investigation.schema.json` |
| Investigative search, unified timeline, entities, Phase 5D correlation | windows-dfir `scripts/intelligence/` (case-local SQLite sidecar; bounded/keyset queries, checkpoints) | `references/phase5d-intelligence.md`, `schemas/phase5d-*.schema.json` |
| Timeline merge | windows-dfir `scripts/correlation/timeline.py` (implemented Phase 4I; per-case SQLite/JSONL, bounded queries/exports) | §4 |
| Cross-artifact correlation | windows-dfir `scripts/correlation/engine.py` (implemented Phase 4I; entities/relationships/independence/contradictions/pivots) | §5 |
| Findings, confidence, report | windows-dfir `scripts/reporting/` + `templates/reports/` (implemented Phase 4I; promotion rules, MD/JSON/CSV, report-verify) + docs-generator for external formatting | §6 |
| Tool existence/inventory truth | `D:\DFIR-Tools\TOOL-INVENTORY.json` and `references/tool-index.md` | — |
| Tool command cards | implemented Phase 4D `references/tools/*.md` (installed-help verified) | — |

## Progressive disclosure

1. `skill_view('windows-dfir')` loads SKILL.md only and lists linked files.
2. Load one foundation reference per decision point (e.g., `artifact-index.md` for selection).
3. Load a specific category card or playbook only when needed; never preload the full tree.
4. All references are plain files relative to the skill directory; `skill_view(name='windows-dfir', file_path='references/...')` reads one file.

## Hermes skill loading mechanics (verified)

- Only `<skill_dir>/SKILL.md` is loaded by `skill_view(name)`. Supporting files are read on demand via `skill_view(name, file_path='<relative path>')`.
- `skill_view`'s `linked_files` advertises top-level files under `references/` and `templates/`; files in custom directories (`artifacts/`, `playbooks/`, `schemas/`, `scripts/`, `tests/`, `references/tools/`) are still readable by explicit `file_path` but are not listed. Keep an index table in SKILL.md pointing to every non-advertised file so future agents know it exists.
- Never place a nested `SKILL.md` under a hub skill: the loader discovers it as a separate skill and duplicate names cause `skill_view(name)` to refuse with an ambiguity error. Supporting docs are plain Markdown.
- Keep the hub SKILL.md at roughly 2,000–3,000 tokens; put detail in references. After edits, run the structural validator and routing dry-run under `tests/` and confirm `skill_view(name='...')` still succeeds.
- Before modifying an existing skill file, copy it to a backup outside the skill directory; changing the layout/reference files of another skill (e.g. `dfir-pc`) requires the same backup + validation.

## Validation checklist for architecture changes

1. `skill_view('<hub>')` loads and lists expected references.
2. Every relative path in SKILL.md exists (structural validator script).
3. Exactly one `SKILL.md` exists under the hub directory.
4. No new skill name duplicates; existing collisions unchanged and documented.
5. Routing dry-run scenarios resolve to the expected primary/specialist without executing tools or touching evidence.
6. Existing specialist skills still load via `skill_view`; no unintended file changes outside the hub.

## Read-only architecture and automation audits

When auditing the skill/tooling without implementing changes:

1. Verify the baseline before proposing anything: run the read-only structural/static tests (`validate_skill.py`, execution static validation, normalization/playbook/Phase 4I/Phase 4J static checks) and hash the current baseline deliverables. Do not edit the skill tree or move tools during the audit.
2. Read the live inventory from `D:\DFIR-Tools\TOOL-INVENTORY.json` over SSH/SCP (hash the copied file) rather than trusting snapshots in `references/dfir-tools-layout.md` or stale status paragraphs; treat tool paths and versions as verified only after checking the live filesystem.
3. Enumerate status buckets exactly instead of collapsing them: `108 = 35 PROCESSING_VALIDATED + 27 MANUAL_ONLY + 30 NOT_IMPLEMENTED + 4 DEPENDENCY_BLOCKED + 7 EXCLUDED + 1 USER_EXCLUDED (WELA) + 1 each STAGED/UNKNOWN/DUPLICATE/DEFERRED`. Active/selectable records = 100 (excludes all 8 user-excluded: WELA + 7 legacy exclusions); historical = 108. Adapters: `35 = 35 processing-validated + 0 adapter-defined` for 35 unique tools. Parser registry: `35 = 34 fixture_validated + 1 unsupported_opaque (rla)`.
4. Keep audit outputs isolated under `/root/dfir-audit/` with a unique citation ledger path when external sources are cited (avoid concurrent-task collisions in the shared ledger).
5. Separate verified facts, proposed architecture and blockers in every deliverable; stop at the requested approval gate before any implementation phase.

## Safety architecture

- No evidence mutation: work on copies; no mounts/live scanning/cloud API calls without explicit authorization.
- Every future script must fail closed on unknown paths, missing hashes, case ID conflicts or non-empty case dirs.
- Every tool run must record command, host, user, timestamp, exit code, stdout/stderr paths, input hashes.
- Phase 4G normalization accepts only finished registered execution runs, preserves raw hashes before/after parsing, exposes no arbitrary SQL, and bounds queries (SQLite only; DuckDB unsupported). Parser status after Phase 5C.2 is 35 registrations: 34 `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque`; see `references/normalization.md`. Phase 5C adds Zircolite CSV detection mapping and dependency-aware Hayabusa JSONL→Takajo execution provenance; Phase 5C.2 adds Volatility 3, SrumECmd, WxTCmd and OLEDump fixture-validated mappings and validated disk-image extraction.
- Phase 4H workflow engine uses only processing-validated adapters and `fixture_validated` parsers for automated steps, refuses MANUAL_ONLY execution, respects approval gates, records pending manual recommendations separately, keeps investigation state inside the case, and bounds SQLite queries/source retrieval. `references/playbook-index.md`.
- Phase 4I correlation/timeline are read-only against normalized records and write derived case-local state (`correlation/`, `timeline/`); relationships never claim causation, duplicate tools on same evidence are not independent corroboration, untimed/unknown timezone records stay untimed, findings require explicit promotion/analyst review for confirmed status, and reports regenerate only from stored records/findings (`report-verify` checks accuracy). See `references/correlation.md` and `references/reporting.md`.
- Elevation-required tools (17 flagged in Phase 4A matrix) need an explicit approval gate before execution.


## Phase 5E addendum — scalable correlation and investigation layers

- **Streaming engine:** `scripts/intelligence/scalable.py` replaces Python full-load correlation with SQL-side ordered streaming. Each rule performs a single ordered pass using file-backed SQLite temporary storage; only the current group's record refs remain in Python. The Phase 5D baseline searches, FTS5/escaped-LIKE fallback, keyset pagination, evidence provenance and `IntelligenceAPI` methods are preserved.
- **Rule and reconciliation layers:** `rules.py` holds versioned correlation-rule metadata; `reconcile.py` derives non-destructive multi-tool finding groups and tool-coverage queries; `crosshost.py` adds case-local host identities/aliases and explicitly uncertain cross-host relationships; `attackchain.py` produces evidence-ref-linked stage observations without fabricated stages or attribution.
- **Adaptive lifecycle:** `scripts/investigation/lifecycle.py` consumes existing search/correlation/gap APIs and investigation state v2 with bounded cycles, allowlisted pivots, checkpoints/resume, stop reasons and structured summaries. It does not execute commands extracted from evidence or live actions.
- **Schema compatibility:** intelligence sidecar schema is `5E.1`; additive tables `finding_groups`, `attack_stages`, `cross_host_relationships`, `host_identities`, `correlation_refs` and indexes are created automatically. `parsed/case.sqlite3`, evidence and prior sidecars remain read-compatible; original records are never deleted by derived analysis.

## Phase 5F addendum — reporting, reasoning, orchestration and hardening

- **Reporting layer:** `scripts/reporting/unified.py` projects one canonical investigation state (case metadata, evidence/custody, execution/normalization provenance, findings, reconciliation, intelligence assessment, cross-host, attack chain, hypotheses, contradictions/gaps, adaptive state) into executive, full technical (35 sections `F01`–`F35`), host, finding and progress reports. Stable `EVR-...` reference registry traces conclusions→findings→records→evidence; `verify.py` performs structural/provenance verification and explicitly does not claim semantic entailment. Reports preserve draft/reviewed/finalized states with immutable finalized revisions; redacted copies are separate.
- **Reasoning/orchestration:** `scripts/investigation/reasoning.py` provides bounded deterministic 14-question reasoning with artifact limitations and an optional unreviewed model hook; `scripts/investigation/orchestration.py` plans/runs playbooks across quick_triage/standard/comprehensive/targeted profiles with visible omitted/manual/blocked steps. All 26 playbooks carry `phase5f` metadata; statuses remain 7/17/2/0; WELA and manual-only tools are excluded from automated selection.
- **Hardening:** additive `source_record_hashes` table stores lightweight row digests for mixed append/modify detection and conservative rebuild; bulk indexing path; `max_group_records` bounds pathological correlation groups with explicit partial/group_limit_reached status. No new adapters, installs, cloud services or shared runtime changes in Phase 5F.
