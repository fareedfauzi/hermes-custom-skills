# Phase 8A modular templates

- `report-content.template.json` — strict input contract for analyst/LLM narrative and synthesis (`report build --content-file`). Fill only allowed fields; material paragraphs must cite existing workspace evidence IDs (`[claim_...]`, `[af_...]`) or valid ledger numbers. Unknown fields are rejected.
- `detection-specs.template.json` — strict detection proposal contract (`detect generate --detections-file`). Replace placeholders with validated evidence refs and controlled fixtures. Missing telemetry, false positives, limitations, blind spots or fixture outcome data is rejected.

Canonical section schemas and report profiles live in `scripts/ti_lib/reporting.py` (`SECTION_DEFS`, `REPORT_PROFILES`, `AUDIENCES`, `REPORT_STYLES`); list them with `python3 ti.py report templates --json`. Detection format schemas live in `scripts/ti_lib/detection.py` (`DETECTION_FORMATS`). References: `references/reporting-methodology.md`, `references/reporting-cli.md`, `references/reporting-contracts.md`.
