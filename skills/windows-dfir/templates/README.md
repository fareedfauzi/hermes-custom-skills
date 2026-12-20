# Templates (Phase 4B placeholder + Phase 4C case templates + Phase 4I report template)

Implemented in Phase 4C:
- `case-summary.md` — case summary skeleton (metadata/status, hosts, evidence manifest table, custody status, notes/history, processing outputs).
- `chain-of-custody-report.md` — chain-of-custody report skeleton to accompany exported custody and evidence manifest.

Implemented in Phase 4I:
- `reports/dfir-investigation-report.md` — 14-section DFIR investigation report template (executive summary; scope/objectives; evidence inventory/custody; methodology; incident timeline; technical findings; attack reconstruction; IOCs; impact/affected assets; MITRE ATT&CK mapping; recommendations; manual investigation requirements; evidence gaps/limitations; tool execution/provenance appendix). Rendered by `scripts/reporting/reporting.py` together with structured `report.json` and bounded CSV exports; reports must pass `report-verify` accuracy checks.
