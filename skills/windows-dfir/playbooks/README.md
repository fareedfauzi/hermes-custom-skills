# Windows DFIR Playbooks — Phase 5D reconciled

26 investigation playbooks are implemented under this directory, with machine-readable orchestration metadata in `catalog.json` and the reusable workflow engine at `scripts/workflow/dfir_workflow.py`. Phase 5D reconciled every playbook with the investigation intelligence engine (see `references/phase5d-intelligence.md`): each has a "Phase 5D Investigation Intelligence Integration" section and a `phase5d` catalog object. Status distribution after reconciliation: 7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED` (memory and disk were upgraded after Phase 5C.2 validated offline memory adapters and read-only image extraction; stale blocked steps were replaced with validated OLEDump/Volatility/MemProcFS/SrumECmd routes).

Use `references/playbook-index.md` for the index, status table and selection rules. The catalog is the source of truth for step IDs, validated adapter choices, evidence classes, conditions, queries, pivots and manual-only recommendations.

## Automation status labels

- `DOCUMENTED` — authored/indexed only; no routing or execution validation claimed.
- `ROUTING_VALIDATED` — selection/activation/planning validated; no integrated workflow run claimed (cloud/M365 playbooks where no validated local adapter exists).
- `PARTIALLY_AUTOMATED` — some validated adapters/queries mapped; explicit manual/blocked remainder; routing/planning tested, no complete integrated validation.
- `WORKFLOW_VALIDATED` — representative integrated investigation validated end-to-end on synthetic/public evidence with validated adapters, normalized datasets, state tracking, queries, provenance and reasoning guardrails.
- `BLOCKED` — core required evidence/capability unavailable or unvalidated; manual/approval guidance only. (No playbook is `BLOCKED` after Phase 5D reconciliation; the label remains defined for future use.)

## Orchestration rules

- Automated tool steps use only processing-validated execution adapters and `fixture_validated` parser mappings. Manual-only tools are never executed; `MANUAL_ONLY` recommendations are pending analyst work, not completed analysis.
- RLA/Plaso remain `unsupported_opaque` directly; use derived-artifact workflows (RLA recovered hive → RECmd/RegRipper; Plaso → psort export) outside these automated steps.
- Live collection, elevation, disk mounting, destructive operations and security-configuration changes require explicit approval.
- Queries are read-only and bounded; no arbitrary SQL. Source retrieval rechecks hashes and bounds excerpts.
- Existing finished runs/ingestions are reused for matching evidence/tool/options; duplicate processing is avoided.
- Phase 4I post-investigation commands are available through the same workflow CLI: `correlate`, `timeline-build`, `timeline-query`, `finding-add`, `finding-promote`, `report`, `report-verify` (optional `--investigation-id` links artifacts/findings/reports into investigation history). Findings/reports never auto-confirm; see `references/correlation.md` and `references/reporting.md`.
- Alerts, suspicious artifacts and individual IOCs are never automatic proof of compromise. Follow `references/forensic-reasoning.md` (`RR-001`–`RR-024`) and timestamp rules (`TS-001`–`TS-014`).
- Phase 4I automated correlation/timeline/findings/report generation is implemented in `scripts/correlation/` and `scripts/reporting/`; causal attack-chain inference and confirmation without analyst review remain intentionally absent.
- Phase 5D adds the additive investigation intelligence engine (`scripts/intelligence/`, `scripts/investigation/`, `hunts/registry.json`): indexed bounded search, unified timeline, entities, evidence-root correlation, contradictions/gaps, persistent hypotheses/hunts/pivots and stopping decisions. Missing evidence is recorded as unavailable/uncollected, never as a negative finding.

