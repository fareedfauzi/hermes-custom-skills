# Findings and DFIR Report Generation (Phase 4I)

## Findings model

Store: `cases/<case_id>/findings/findings.json` (schema `schemas/finding.schema.json`). CLI: `scripts/correlation/dfir_correlate.py finding-add|finding-update|finding-promote|finding-list|finding-show|finding-sync-workflow`, also exposed through `scripts/workflow/dfir_workflow.py`.

States and promotion criteria:

- `observation` — narrow recorded fact or detection result cited to verified normalized record refs; no intent/impact inference. May be created without analyst review.
- `hypothesis` — falsifiable statement with unresolved alternatives/gaps; may be created automatically from Phase 4H workflow hypotheses via `finding-sync-workflow` (free-text workflow evidence refs are kept separately and are not treated as verified record refs).
- `supported_finding` — requires ≥1 verified supporting record ref, analyst `reviewer` and `review_note`. Promotion is recorded in `promotion_history`.
- `confirmed_finding` — requires prior `supported_finding`, analyst review, no unresolved contradictory record/contradiction refs, and either (a) ≥2 materially independent source types/groups (distinct underlying evidence groups by SHA256/evidence and distinct artifact families) or (b) validated deterministic narrow technical fact with `--deterministic-fact --deterministic-basis`, limited to `observation`/`narrow_technical_fact` scope. Broad claims (`compromise_or_impact`, `intent`, `human_attribution`, `authorization`) require ≥2 independent source types.

Fields include finding ID/description/status, claim scope, severity and confidence as separate attributes, supporting/contradictory record refs, evidence IDs/groups, related entities/timeline events, independent source types, duplicate-source detection (tools parsing same underlying evidence are not independent), alternatives, evidence gaps, limitations, MITRE ATT&CK mappings only when explicitly supplied with justification, recommended actions, reviewer/review note and promotion history.

Confidence uses Phase 4E dimensions with minimum-necessary-dimension aggregation, `CC-001` detection ceiling, `CC-008` ambiguous-time ceiling, `CC-010` independent-source ceiling, `CC-011` contradiction ceiling; no numeric averaging. `confirmed_finding` is never emitted automatically by correlation/report generation.

## Report generator

Template: `templates/reports/dfir-investigation-report.md` (14 required sections). CLI: `dfir_correlate.py report --case-id <id> [--formats md,json,csv] [--timeline-limit N] [--timeline-csv-limit N] [--out-dir cases/<case>/reports/<...>]` (also `dfir_workflow.py report`). Output directory is confined to `cases/<case_id>/reports/`; each report gets a `RPT-YYYYMMDD-HHMMSS-xxxxxx` ID and contains:

- `report.md` — sections: Executive Summary; Incident Scope and Investigation Objectives; Evidence Inventory and Chain of Custody; Investigation Methodology; Incident Timeline; Technical Findings and Supporting Evidence; Attack Reconstruction; Indicators of Compromise; Impact and Affected Assets; MITRE ATT&CK Mapping; Recommendations; Manual Investigation Requirements; Evidence Gaps and Limitations; Tool Execution and Provenance Appendix.
- `report.json` — structured sections matching the same headings (`schemas/report.schema.json`), with explicit claim boundaries separating observed records, detections, interpretations/inferences, hypotheses, supported findings and confirmed findings.
- `csv/` — `timeline.csv`, `findings.csv`, `iocs.csv`, `evidence.csv`, `relationships.csv`, `executions.csv`, `ingestions.csv` (each with SHA256/size in `report.json` exports).

Report accuracy/provenance rules:

- Report is assembled only from registered case metadata/evidence/custody, execution jobs, normalized ingestions, timeline DB, correlation JSON, findings store, workflow investigations and explicit finding annotations. It never invents evidence, findings, attribution, impact, IOCs or recommendations.
- Observed timeline events remain separate from inferred relationships; Attack Reconstruction labels relationships as non-causal with limitations/contradictions. IOCs are observed indicator values with no maliciousness verdict. Affected assets are limited to hosts referenced by supported/confirmed findings; MITRE mappings only come from explicit finding mappings; recommendations come from finding actions plus gap follow-ups.
- `report-verify --case-id <id> <report-id-or-dir>` re-checks evidence IDs/hashes, timeline events vs timeline DB, findings vs findings store, execution/ingestion provenance, IOC entity membership, CSV hashes/counts, Markdown sections/placeholders/claim discipline. Validated reports must pass this check immediately after generation.
- Reports and validation use only synthetic/public non-sensitive data in Phase 4I; no real evidence, attribution, impact or compromise conclusions are fabricated.

## Phase 5F canonical reporting extension

Phase 5F adds a separate canonical reporting layer (`scripts/reporting/unified.py`, `verify.py`, CLI `dfir_phase5f.py`) rather than changing the Phase 4I report schema. It consumes existing findings/timeline/correlation/intelligence/investigation outputs, generates executive/full-technical/host/finding/progress reports, preserves report revisions and states with a `reports.json` audit registry, supports separate redacted copies, and verifies structural/provenance references (not semantic entailment). See `references/phase5f-reporting.md` for schema, traceability, reasoning and orchestration contracts.
