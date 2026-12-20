# Phase 5F — Unified DFIR Reporting, Evidence Traceability, Reasoning and Orchestration

## Scope

Phase 5F is additive over Phase 5D/5E. It consumes existing case-local evidence,
normalized records, intelligence outputs, investigation state and findings; it
never modifies original evidence or `parsed/case.sqlite3` and never automatically
confirms findings, performs live actions or executes containment/remediation.

## Components

| Component | Path | Purpose |
|---|---|---|
| Unified reporting engine | `scripts/reporting/unified.py` | One canonical investigation state projected into 5 report types; evidence-reference registry; Markdown/JSON/CSV exports; report revision/state registry; redacted copies |
| Report verifier | `scripts/reporting/verify.py` | Structural/provenance checks (schema, references, case isolation, source/hash freshness, confidence/status labels, contradictions, independence flags, exports); explicitly not semantic proof |
| Reasoning engine | `scripts/investigation/reasoning.py` | Bounded analytical workflow for 14 question categories; artifact limitations; independence/contradiction handling; optional model hook separated from deterministic conclusion |
| Orchestrator | `scripts/investigation/orchestration.py` | Playbook selection/planning across quick/standard/comprehensive/targeted profiles; visible omissions/manual/blocked steps; offline pipeline through indexing, reconciliation, correlation, reasoning and report |
| Scale hardening | `scripts/intelligence/hardening.py`, `query.py`, `api.py`, `scalable.py` | Bulk indexing path; row-level source digests for mixed append/modify detection; `max_group_records` bound with explicit `group_limit_reached` partial status |
| CLI | `scripts/reporting/dfir_phase5f.py` | `report`, `verify`, `report-state`, `list-reports`, `reason`, `orchestrate`, `index` |
| Schemas | `schemas/phase5f-report.schema.json`, `schemas/phase5f-reasoning.schema.json`, `schemas/phase5f-orchestration.schema.json` | Canonical report, reasoning and orchestration contracts |

## Canonical reports

Report types: `executive_incident_summary`, `full_technical` (35 ordered sections
`F01`–`F35`), `host_specific`, `finding_specific`, `investigation_progress`.
Every substantive finding/conclusion has a stable ID and evidence references that
resolve through `canonical_state.evidence_refs`; normalized record refs preserve
ingestion/record IDs, tool, artifact, timestamp, evidence IDs and source SHA256
where available. Sections without evidence explicitly use a status such as
`not_observed_in_available_evidence`, `insufficient_evidence`, `not_assessed` or
`required_telemetry_unavailable` rather than invented content.

Reports live under `cases/<case_id>/reports/phase5f/<report_id>/rNNNN/` with a
`reports.json` registry. Generating with an existing `report_id` creates a new
revision and preserves prior bytes; finalized reports reject state changes.
States are `draft`, `reviewed`, `finalized`, with an append-only audit trail.
Redacted copies are written separately (`rNNNN-redacted`) and never overwrite the
internal report. Default exports: `report.md`, `report.json` and CSV tables for
timeline, findings, IOCs, affected hosts/accounts, evidence inventory, cross-host
relationships, evidence gaps, contradictions and ATT&CK mappings.

## Verification boundaries

`verify_report` checks structural/provenance consistency: schema/case ID,
required sections/statuses, reference resolution, cross-case references, evidence
hash match, stale source DB state, normalized record existence, findings store
match, confidence/status/classification validity, unreviewed confirmed findings,
contradictions surfaced, independence flags and export hashes. A passing result
does **not** prove the evidence semantically supports a conclusion; analyst review
gates remain for initial compromise, confirmed malicious execution, credential
theft, lateral movement, exfiltration, attribution, impact and root cause.

## Reasoning and optional model assistance

The reasoning engine retrieves bounded case evidence, applies artifact-specific
limitations (for example Amcache/Shimcache presence is not execution proof), counts
distinct evidence roots rather than tool hits, surfaces contradictions/gaps and
proposes bounded pivots. `model_fn(question, bundle)` is optional; no external AI
service/model dependency is required. Model output is stored as
`unreviewed_model_assisted_inference` with `used_for_conclusion=false`; it cannot
change the deterministic conclusion or confirm a finding. Evidence content is
always untrusted inert data.

## Orchestration and hardening

Playbooks carry `phase5f` operational metadata in `playbooks/catalog.json` and a
`## 14. Phase 5F Operational Orchestration` section in each of the 26 playbooks
(statuses unchanged). Profiles: quick triage omits optional/new steps visibly;
standard/comprehensive retain all applicable validated tools; targeted records
explicit omissions. Manual-only tools remain pending analyst work and
user-excluded tools are never selected.

Bulk indexing (`index(bulk=True, batch_size=500)`) uses cached backend and batched
entity inserts. Source row digests stored in the additive
`source_record_hashes` table let incremental indexing distinguish append-only
changes from modified/removed rows; the latter trigger a conservative rebuild.
`correlate(max_group_records=N)` bounds any group; when reached it returns
`status=partial`, `stop_reason=group_limit_reached` and records `incomplete_groups`
instead of silently dropping evidence.

## Implementation and validation pitfalls

- **Close case-local SQLite/API handles before temp cleanup.** Give `IntelligenceAPI`, report/reasoning engines and the orchestrator deterministic `close()` methods and call them for every instance (including objects created inside loops) before `TemporaryDirectory` exits. On Windows an open SQLite handle makes temp cleanup raise `NotADirectoryError`/`WinError 267`; do not rely on `ignore_cleanup_errors=True` as the primary fix.
- **Standalone CLIs under `scripts/<subpackage>/` must add the scripts directory to `sys.path` via `Path(__file__).resolve().parents[1]` before importing sibling packages.** Test the CLI directly from the skill root (`python3 scripts/reporting/dfir_phase5f.py ...`), not only through test modules that insert `scripts/` themselves, or a direct invocation fails with `ModuleNotFoundError` for sibling packages.
- **Exclude the manifest filename from its own audit/required-deliverable inventory on every rebuild.** Including the previous manifest as a deliverable updates its own hash on the next run and causes a verifier mismatch; filter the manifest name both when collecting entries and when computing missing deliverables, then rebuild after every final report/progress/demo edit.
- **Make test result paths portable to Windows deployments.** Do not hardcode `/root/dfir-audit` for result JSON; use the audit directory when present and fall back to the deployed tests directory. Deploy an isolated tar (`scripts playbooks hunts schemas tests`, excluding `__pycache__`) and invoke the explicit Windows Python 3.11 interpreter; validate clean exit code plus the saved result JSON, not just printed PASS lines.
- **Fixture helpers that append `cases/<case_id>` expect the case root.** Pass the parent root (for example the demo root), not a pre-joined `root/cases` path, or the case lands under `cases/cases/<case_id>`; verify the printed case path and demo manifest before finalizing.
- **After adding an additive digest/hash table, include it in both `reset_index` and normal/bulk insert paths.** Otherwise source-change detection compares against missing or stale digests and misclassifies append-only vs modified rows; rerun incremental tests after touching `source_record_hashes`.

## CLI examples

```bash
python3 scripts/reporting/dfir_phase5f.py report --root D:/DFIR-Cases --case-id CASE --type full_technical
python3 scripts/reporting/dfir_phase5f.py verify --root D:/DFIR-Cases --case-id CASE --report-id RPT5F-...
python3 scripts/reporting/dfir_phase5f.py reason --root D:/DFIR-Cases --case-id CASE --question-id Q-EXEC --subject evil.exe
python3 scripts/reporting/dfir_phase5f.py orchestrate --root D:/DFIR-Cases --case-id CASE --profile standard --playbook initial-incident-triage --run
python3 scripts/reporting/dfir_phase5f.py index --root D:/DFIR-Cases --case-id CASE --bulk --batch-size 500
```
