# `scripts/reporting` — Phase 4I + Phase 5F

Stdlib-only findings store, promotion engine and DFIR report generator/verifier.

- `findings.py` — `add_finding`, `update_finding`, `promote_finding`, `list_findings`, `show_finding`, `sync_workflow_hypotheses`: validates record/evidence refs against the normalized DB, computes evidence groups/independent source types (duplicate tools on same underlying evidence not independent), confidence dimensions/ceiling factors, enforces promotion rules (observation/hypothesis → supported_finding with analyst review → confirmed_finding with prior stage, analyst review, no unresolved contradictions and ≥2 independent source types/groups or validated deterministic narrow fact), and imports Phase 4H workflow hypotheses as hypotheses.
- `reporting.py` — `generate_report` and `verify_report`: renders `templates/reports/dfir-investigation-report.md` with 14 sections into `report.md`, structured `report.json` (schema `../../schemas/report.schema.json`) and bounded CSV exports (`timeline.csv`, `findings.csv`, `iocs.csv`, `evidence.csv`, `relationships.csv`, `executions.csv`, `ingestions.csv`) under `cases/<case_id>/reports/<RPT-id>/`; report verification re-checks evidence hashes/IDs, timeline events vs timeline DB, findings vs findings store, execution/ingestion provenance, IOC entity membership, CSV hashes/counts, Markdown sections/placeholders and claim discipline.
- `unified.py` — Phase 5F canonical engine: 5 report types (`executive_incident_summary`, `full_technical` 35 sections, `host_specific`, `finding_specific`, `investigation_progress`), stable evidence-reference registry, report revision/state registry, Markdown/JSON/CSV exports, redaction copy.
- `verify.py` — Phase 5F structural/provenance report verifier; explicitly not semantic proof.
- `dfir_phase5f.py` — Phase 5F CLI (`report`, `verify`, `report-state`, `list-reports`, `reason`, `orchestrate`, `index`).

See `../../references/reporting.md`, `../../references/phase5f-reporting.md` and `../../references/correlation.md`.

## Phase 5F hardening notes

- `scripts/intelligence/hardening.py` adds a batched bulk index path (`api.index(..., bulk=True)`) with cached FTS backend and batched entity inserts; 100K focused benchmark measured 62.982 s normal vs 40.735 s bulk (1.546x, -35.32%) with identical search/entity/FTS/hash counts.
- Additive `source_record_hashes` table stores row-level digests; mixed append+modify source updates trigger a conservative rebuild rather than stale incremental index rows.
- `api.correlate(..., max_group_records=N)` bounds pathological groups and returns `status=partial`, `stop_reason=group_limit_reached`, `incomplete_groups`; no silent evidence drop.
