# `scripts/workflow` — Phase 4H

Reusable investigation workflow support for the 26 playbooks in `playbooks/catalog.json`.

- `dfir_workflow.py` — stdlib CLI/library: playbook catalog/selection, evidence-driven planning, conditional steps, tool execution via the existing safe runner + normalization, bounded SQLite query/source retrieval, persistence/resume, notes, hypotheses and pivots.
- State is stored per case under `cases/<case_id>/investigations/<INV-YYYYMMDD-HHMMSS-xxxxxx>.json` using atomic writes and a case-local `.workflow.lock`.
- Automated tool steps are limited to processing-validated adapters and `fixture_validated` parser mappings. Manual-only tools are never executed; `rla`/`plaso-log2timeline` opaque parsers and adapter-defined-only tools are reported as blocked when referenced by a playbook.
- Step states: `pending`, `completed`, `skipped`, `blocked` (`running` is transient and recovered to `pending` on resume). Missing required evidence blocks the step; false conditions skip; existing finished runs/ingestions with matching case/evidence/tool/options are reused.
- Bounded queries use the existing allowlisted views/filters (max 1,000 records/page, 500 groups, excerpt 1..8192 chars); no arbitrary SQL.
- Manual recommendations come from `scripts/execution/manual_only_tools.json` and remain pending manual work, not completed analysis.
- **Phase 4I integration commands:** `correlate`, `timeline-build`, `timeline-query`, `finding-add`, `finding-promote`, `report`, `report-verify` (optional `--investigation-id` links summaries into `state["phase4i"]` and history; findings link to investigations; reports include all case investigations). See `../../references/correlation.md` and `../../references/reporting.md`.

See `../../playbooks/README.md` and `../../references/playbook-index.md`.
