# Component Contracts

Implemented in Phase 4F and expanded in Phase 4F.1/4F.2: `scripts/execution/dfir_exec.py` + `adapters.py` + `dfir_remote.py` + `manual_only_tools.json` (see `../references/execution-framework.md`, `../references/manual-only-tools.md`). Phase 5B adds manual-tool exclusion helpers/migration metadata, additive workspace tables (`002_workspace.sql`, schema version 2) and `scripts/workspace/` (see `../references/workspace-engine.md`). The Phase 4B input/output fields are retained; concrete records use `schemas/execution-job.schema.json` / `execution-result.schema.json` and IDs `R-YYYYMMDD-HHMMSS-xxxxxx` (execution run) plus `J-###` (Phase 4C case processing record). Phase 4G implements §3 parsers/normalization (see below); Phase 4H implements §3.1 playbook/workflow orchestration; Phase 4I implements §4 timeline, §5 correlation and §6 findings/report generation.

## 1. Case and evidence management (implemented Phase 4C: scripts/case-management/)

Inputs:
- `case_id` (required; immutable; format `YYYYMMDD-<slug>` or user-supplied unique)
- `title`, `requester`, `authorization_basis`, `scope` (hosts, time range), `investigator`, `created_at` (ISO-8601 with timezone)
- evidence source descriptor: `source_host`, `source_path`, `acquisition_method`, `collected_at`, `collector`, `original_sha256`, `size_bytes`, `storage_path`, `copy_flag`, `notes`

Outputs (append-only JSON + human-readable Markdown):
- Case record: `cases/<case_id>/case.json`
- Evidence manifest entry: `evidence_id` (e.g. `E-001`), `case_id`, hashes, provenance, custody events (`action`, `actor`, `timestamp`, `note`), verification hashes.
- Workspace layout convention: `cases/<case_id>/{case.json,evidence/,working/,output/<tool>/,parsed/,timeline/,findings/,reports/,logs/}`.

Rules:
- Refuse to overwrite existing case/evidence IDs; never create case directories during validation; original evidence never written.
- Hash verification before use and after processing; mismatch => stop with error record.

Record schema (minimum): `schema_version`, `case_id`, `evidence_id`, `source{...}`, `hashes{sha256}`, `custody[]`, `status`, `created_at`, `updated_at`.

## 2. Tool execution and job management (implemented Phase 4F: scripts/execution/)

Input envelope:
```
{
  "job_id": "J-<case>-<nnn>",
  "case_id": "...",
  "evidence_ids": ["E-001"],
  "tool": "MFTECmd",
  "tool_path": "D:\\DFIR-Tools\\...\\MFTECmd.exe",
  "tool_version": "verified-at-runtime",
  "command": "verified argv (from command card / --help)",
  "args": ["..."],
  "working_directory": "...",
  "output_dir": "cases/<case_id>/output/<tool>/<job_id>/",
  "requires_elevation": true/false,
  "approved_by": "user/timestamp when required",
  "timeout_seconds": 600,
  "ssh_connection": "dfir-pc configuration reference (no secrets)"
}
```
Output envelope:
`job_id`, `case_id`, `status` (`queued|running|succeeded|failed|timed_out|cancelled`), `exit_code`, `started_at`, `ended_at`, `host`, `user`, `command_rendered`, `stdout_path`, `stderr_path`, `log_path`, `input_hashes[]`, `output_hashes[]`, `error`, `approval_ref`.

Rules: read-only defaults; no shell interpolation of untrusted values (argv passing); job log append-only; elevation/collection flags require recorded approval; timeout kills stale remote process and records it; wrapper never mounts, installs or modifies system.

## 3. Output parsing and normalization (implemented Phase 4G: scripts/parsers/, scripts/normalization/)

Implementation note: Phase 4G provides an explicit parser registry and streaming parser engine in `scripts/parsers/`, plus a per-case SQLite ingestion/query layer in `scripts/normalization/`. Concrete artifacts: `parser-registry.schema.json`, `parse-report.schema.json`, `parse-rejection.schema.json`, `normalized-record.schema.json`, `ingestion-record.schema.json`, and `normalized-db.md`; behavior and status are detailed in `../references/normalization.md`. The registry covers 35 processing-validated tools after Phase 5C.2: 34 `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque` (`rla`). Phase 5C.1 adds MemProcFS, SQLECmd, Juntei and Plaso psort JSONL parsing; Phase 5C.2 adds Volatility 3, SrumECmd, WxTCmd and OLEDump parsers (raw `.plaso` storage remains opaque). Ingestion accepts only a finished registered execution run (`case_id + run_id`), verifies output hashes before/after parsing, publishes immutable JSONL/report/source-manifest packages, and projects into one SQLite database per case (`parsed/case.sqlite3`). SQLite is supported; DuckDB is not. Queries are structured/bounded (allowlisted views/fields/operators, max 1,000 records per page, max 500 aggregation groups) and arbitrary SQL is not exposed. Constructed selftests are not fixture validation.

Input: `{raw_output_path, sha256, tool, tool_version, artifact_type, case_id, job_id, source_evidence_ids[]}` plus format hint (`csv|json|jsonl|xml|xlsx|sqlite|evtx|pcap|text|html`).

Output: normalized JSONL records + parse report:
```
{
  "record_id": "uuid",
  "case_id": "...",
  "evidence_ids": ["E-001"],
  "job_id": "J-...",
  "source_tool": "MFTECmd",
  "source_file": "output/.../mft.csv",
  "source_record_index": 12,
  "source_sha256": "...",
  "record_type": "file|process|registry|event|network|browser|document|cloud",
  "timestamp_utc": "...",
  "timestamp_raw": "...",
  "timestamp_source_tz": "UTC+00:00",
  "host": "...",
  "user": "...", "sid": "...",
  "pid": null, "process_guid": null,
  "path": "...", "hash_sha256": null,
  "ip": null, "domain": null,
  "action": "...", "status": "raw_evidence|parsed_evidence|...",
  "confidence": "high|medium|low",
  "attributes": { "tool-specific fields preserved verbatim" }
}
```
Parse report: counts in/out/rejected, errors, unparsed fields, parser version. Rules: deterministic; never modify raw; preserve raw timestamps; reject malformed rows with reasons; no lossy field normalization. Concrete Phase 4G reports/rejections/records/ingestions are defined by the schemas listed above; parsers never emit `confirmed_finding`.

## 3.1 Investigation playbooks and workflow orchestration (implemented Phase 4H: playbooks/, scripts/workflow/)

- 26 playbooks under `playbooks/*.md` cover all Phase 4A workflows; machine-readable step/tool/evidence/query/pivot/manual metadata is in `playbooks/catalog.json`.
- Workflow state is persisted per case at `cases/<case_id>/investigations/<INV-YYYYMMDD-HHMMSS-xxxxxx>.json` and validated by `schemas/investigation.schema.json`. State records playbook/objective, evidence availability snapshot, step states (`pending|completed|skipped|blocked|running`), run/ingestion links, manual recommendations (`pending_manual`, never completed analysis), notes, hypotheses (`unverified_hypothesis|supported_by_evidence|refuted_by_evidence|needs_more_evidence`; `confirmed_finding` rejected), history and pivots.
- Rules: automated tool steps use only processing-validated adapters and `fixture_validated` parsers; MANUAL_ONLY/unsupported/unvalidated adapters or opaque parsers are blocked or manual recommendations; existing finished runs/ingestions are reused for matching evidence/tool/options; queries are bounded read-only allowlisted views (no arbitrary SQL); pivots must target declared related playbooks; resume recovers interrupted `running` steps to `pending` without duplicating runs.
- Status labels are explicit: `DOCUMENTED`, `ROUTING_VALIDATED`, `PARTIALLY_AUTOMATED`, `WORKFLOW_VALIDATED`, `BLOCKED`. Phase 4J review: 7 `WORKFLOW_VALIDATED`, 15 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 2 `BLOCKED`, 0 `DOCUMENTED`; Phase 4I implements §4–§6 timeline/correlation/findings/report generation and workflow commands (`correlate`, `timeline-build`, `timeline-query`, `finding-add`, `finding-promote`, `report`, `report-verify`).

## 4. Timeline reconstruction (implemented Phase 4I: scripts/correlation/timeline.py)

Input: normalized records from `parsed/case.sqlite3` plus `parsed/case/evidence/execution` metadata; no parsing of raw artifacts. Output per case: `timeline/timeline.sqlite3` (events, entities, annotations), `timeline/timeline.jsonl`, `timeline/timeline-summary.json`; schema `schemas/timeline-event.schema.json`.
Events: one per latest normalized record (`event_origin: observed_record`), sorted/queryable by `timestamp_utc`; include raw timestamp, normalized UTC, `time_quality`, timezone source, all `record_times`, source locator/SHA256/evidence IDs, host/user/SID/process/path/hash/network/event fields, significance reason, `timestamp_uncertain`, `clock_conflict`; untimed/unknown-timezone records remain untimed with null UTC (never assigned an exact instant). Significance reasons are deterministic triage markers (detection_result/event ID/subtype), not proof.
Rules: preserve original timestamp/timezone; UTC secondary; no silent timezone assumptions (TS-001/TS-002); clock discrepancies surfaced as groups with limitations (TS-006/TS-010); inferred relationships remain in correlation output, not timeline events; bounded queries (limit 1..1000, filters time/host/artifact/record-type/event-ID/entity/text/significant, cursor); CSV/JSON/Markdown exports; annotations persisted with actor/timestamp/target.

## 5. Evidence correlation (implemented Phase 4I: scripts/correlation/engine.py)

Input: normalized latest records, case evidence/hosts metadata; options `{process_window_seconds, temporal_window_seconds, clock_tolerance_seconds, max_*}`. Output: `correlation/correlation.json` (schema `schemas/correlation.schema.json`) containing entities, identity clusters, evidence independence/duplicate source groups, relationships (process parent-child, authentication/remote authentication/lateral-movement candidate, execution↔file, persistence config/execution, host/process network, temporal association), host pivots, entity correlations, contradictions, PID reuse observations, evidence coverage and gaps, unsupported correlations.
Rules: deterministic rules; confidence per relationship via Phase 4E ceilings; evidence independence by underlying evidence group/artifact family, not tool/record count (RR-007); account/SID is a technical context, not a human (RR-011); no causation from temporal proximity (`causation_claimed:false`, temporal confidence capped low, TS-007); conflicts surfaced, not hidden (RR-012); parent-child uses GUID or bounded host/PID window and records PID-reuse/ambiguity; provenance links back to record IDs, evidence IDs, source paths/SHA256.

## 6. Findings and reporting (implemented Phase 4I: scripts/reporting/, templates/reports/)

Finding store: `findings/findings.json`; individual schema `schemas/finding.schema.json`. Statuses: `observation`, `hypothesis`, `supported_finding`, `confirmed_finding`. Fields: finding_id/title/description/status/claim_scope/severity/confidence (separate), confidence dimensions/factors, supporting/contradictory record refs, evidence IDs/groups, independent source types, duplicate-source flags, related entities/timeline events, alternatives, gaps, limitations, MITRE ATT&CK mappings (explicit only, with justification), recommended actions, reviewer/review note, promotion history. Promotion: supported requires ≥1 verified supporting record + analyst review; confirmed requires prior supported, analyst review, no unresolved contradictions, and ≥2 independent source types/evidence groups or a validated deterministic narrow fact (RR-004/CC-010/CC-011); no automatic `confirmed_finding`.
Report output: `reports/<RPT-id>/report.md`, `report.json` (schema `schemas/report.schema.json`), and `csv/` (`timeline.csv`, `findings.csv`, `iocs.csv`, `evidence.csv`, `relationships.csv`, `executions.csv`, `ingestions.csv`). Template `templates/reports/dfir-investigation-report.md` defines the 14 required sections. Reports assemble only from registered evidence, normalized records, timeline, correlation, findings and workflow investigations; separate observed records/detections/inferences/hypotheses/supported/confirmed findings; never fabricate evidence, attribution, impact or conclusions; `report-verify` re-checks evidence hashes, timeline/findings/provenance/IOC/CSV consistency.

## 7. Phase 5B workspace/evidence/comprehensive contracts (implemented Phase 5B: scripts/workspace/)

- **Evidence Engine (`scripts/workspace/evidence.py`)**: extends evidence JSON additively with `evidence_kind`, `classification`, `collection`, `container`, `derived_from`, `parent_evidence_ids`, `read_only`, `host_attribution`; existing Phase 4C fields/IDs remain unchanged. Directory collections are registered through a deterministic manifest file and preserve original collection root/member hashes. Extracted files are derived evidence with parent/run/sha provenance plus `artifacts/extraction-<run>/manifest.json`.
- **Extraction safety**: ZIP/7z/nested archives reject absolute/drive paths, `..`, symlinks, encrypted members, control characters, reserved names and ADS; caps entries 1000, total bytes 512 MB, ratio 100, nested time guard; RAW/VHD/VMDK/E01 path uses TSK `mmls`/`img_stat`/`fsstat`/`fls`/`icat` read-only; memory extraction returns `UNSUPPORTED_EXTRACTION` in Phase 5B.
- **Workspace Engine (`scripts/workspace/workspace.py`)**: additive SQLite tables `workspace_evidence`, `workspace_evidence_members`, `workspace_artifacts`, `workspace_tool_runs`, `workspace_detections`, `workspace_tool_comparison`, `workspace_coverage`, `workspace_jobs`, `workspace_queries`, `workspace_meta`; JSONL exports + `workspace/workspace.json`; per-case/per-host isolation; bounded query (limit 1..1000) with 1024-char field truncation, no arbitrary SQL; `record-show` verifies raw source hash and bounds excerpt 1..8192; comparison groups never delete detections and label same-evidence tools non-independent.
- **Comprehensive Processing (`scripts/workspace/comprehensive.py`)**: profile plan includes all applicable validated tools; task statuses/result classes (`succeeded_with_records`, `succeeded_zero_findings`, `succeeded_raw_only`, `partial`, `failed`, `skipped_unsupported`, `manual_required`, `skipped_missing_evidence`); raw outputs and per-run metadata preserved; failure isolation; resumable job manifests in `workspace/jobs/`.
- **Manual Tools**: installed apps/shared suites remain in place; moved portable items + shortcuts + broken reference are described by `scripts/execution/manual_tools_manifest.json` and `references/manual-tool-inventory.json`; exclusion is enforced by resolved-path helper plus MANUAL_ONLY deny list.

## 8. Phase 5D investigation intelligence contract (implemented `scripts/intelligence/`, `scripts/investigation/`)

- **Case-local sidecar:** `cases/<case_id>/intelligence/intelligence.sqlite3`; source `parsed/case.sqlite3` opened read-only and never mutated. Composite identity `(ingestion_id, record_id)` is mandatory; latest ingestion per `(run_id, parser_id)` is indexed.
- **Bounded query envelope:** `{ok, result:{count, records|events, next_cursor, bounded_limit, search_backend}}`; limits 1..1000; opaque keyset cursors; allowlisted filters/fields only; no arbitrary SQL; search terms quoted (FTS5) or escaped `LIKE`.
- **Timeline events:** preserve `timestamp_utc`, raw timestamp, `time_quality`, `timezone_source`, host, artifact/record type, composite provenance; untimed records included only on explicit request and never assigned an exact time.
- **Correlation output:** groups/relationships/contradictions/gaps reference composite IDs and evidence roots; `causation_claimed=false`; duplicate same-root detections capped `low`; `negative_proof=false` on gaps/contradictions; stable IDs and deterministic ordering.
- **Investigation state v2:** schema `windows-dfir-phase5d-investigation-state.v2` (`schemas/phase5d-investigation.schema.json`); atomic revisioned save with stale-revision rejection; hypotheses never auto-confirm (`unverified_hypothesis`, `supported_by_evidence`, `needs_more_evidence`); contradictions, gaps, checkpoints/resume, stop reasons and history are explicit.
- **Hunts/pivots:** validated registry (`hunts/registry.json`, 10 prioritized categories); plans are bounded and `lead_only` with `auto_confirms_findings=false`; pivots/stops reject arbitrary SQL, shell/command keys and live actions.
- **Validation levels:** selftests prove implementation behavior on synthetic fixtures; they do not promote adapter/tool processing validation.

## Component status

Implemented: §1 case/evidence management (Phase 4C), §2 safe tool execution/job management (Phase 4F/4F.2), §3 output parsing/normalization (Phase 4G/4G.1/5C/5C.1/5C.2: 35 processing-validated tools — 34 `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque`; SQLite per-case store, DuckDB unsupported, bounded structured queries, no arbitrary SQL), §3.1 investigation playbooks/workflow orchestration (Phase 4H; Phase 5D reconciled: 26 playbooks, 7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED`), §4–§6 Phase 4I timeline, correlation, findings and report generation, §7 Phase 5B workspace/evidence/comprehensive, and §8 Phase 5D investigation intelligence (`scripts/intelligence/`, `scripts/investigation/`, `hunts/registry.json`; Phase 5D selftests 28/28 + 29/29, 20 scenarios/50 checks, 100K/1M benchmarks; deliverables `/root/dfir-audit/windows-dfir-phase5d-*`). (`scripts/correlation/`, `scripts/reporting/`, `templates/reports/`, schemas `correlation.schema.json`, `timeline-event.schema.json`, `finding.schema.json`, `report.schema.json`). Validation Phase 4I: local 45/45 checks + 20k synthetic performance; Windows 36/36 checks including fresh synthetic/public integrated investigation and retained phase4f2 dataset; example report validation passes. Phase 4J: 5 fresh isolated Windows cases (82/82 checks), 26/26 routing, blind scorer 5/5, security 20/20 + adversarial report 5/5, 7 `WORKFLOW_VALIDATED` playbooks; scale results and dataset manifest under `benchmarks/phase4j/`. Unsupported correlations remain explicit (non-automated dependency/live/cloud adapters; causal chain inference not implemented). Phase 4F.1 classifies 27 tools MANUAL_ONLY and excludes them from automated execution; §2 staging is single-file only for directory/profile adapters. Manual-only and adapter-defined-only tools have no parser registration. Parser fixture validation covers 34 supported tools against retained Phase 4F/4F.2/5C/5C.1/5C.2 outputs; RLA remains `unsupported_opaque` with derived-artifact workflows.


## 9. Phase 5E investigation-intelligence contract

- Phase 5E extends the case-local intelligence sidecar schema (`5E.1`) additively; original normalized records and Phase 4/5B/5C/5D outputs are read-only inputs.
- Correlated items must carry composite record references, evidence roots, rule id/version where applicable, confidence with rationale, `causation_claimed=false`, and explicit false-positive/limitation notes. Missing evidence and missing attack stages are gaps (`negative_proof=false`), never fabricated.
- Reconciliation must never delete/overwrite original findings; tool identity/version, rule identity, parameters, timestamps, severities, warnings and provenance remain in raw outputs and normalized records; finding groups are derived annotations.
- Cross-host relationships are case-scoped and classified as confirmed/strongly_supported/possible/unresolved/contradicted; shared identifiers alone must not produce a lateral-movement conclusion.
- Adaptive investigation uses investigation state v2 atomic revisions, allowlisted offline pivots only, explicit budgets/stop reasons and checkpoints; evidence content is inert data and no evidence-derived command execution, live scan or destructive remediation is permitted.
- Schemas: `schemas/phase5e-correlation.schema.json`, `phase5e-reconciliation.schema.json`, `phase5e-crosshost.schema.json`, `phase5e-attackchain.schema.json`, `phase5e-adaptive.schema.json`, `phase5e-hunts.schema.json`.

## 10. Phase 5F reporting/reasoning/orchestration contract

- **Canonical report schema:** `schemas/phase5f-report.schema.json` (`windows-dfir.phase5f-report.v1`); all 5 report types are projections of one canonical investigation state. Every substantive finding/conclusion has a stable ID and evidence references; missing evidence uses explicit section statuses, never invented content.
- **Traceability/revisions:** report refs resolve conclusion → finding → correlation/reasoning → normalized record → original tool output → source evidence where available; case-scoped; hashes preserved. Reports store under `cases/<case_id>/reports/phase5f/` with append-only revision/state audit; finalized revisions immutable; redacted copies separate; structural verification distinct from semantic correctness.
- **Reasoning:** deterministic assessment distinguishes observations/inferences/hypotheses; artifact limitations enforced; independence counts distinct evidence roots; optional model hook output is `unreviewed_model_assisted_inference`, cannot confirm findings or replace evidence; evidence is untrusted inert data.
- **Orchestration/hardening:** playbook metadata `phase5f` used by `scripts/investigation/orchestration.py`; profiles retain manual/excluded visibility; bulk index/row-digest/groups bounds preserve correctness and report explicit incomplete status; no new adapters/tool installs in Phase 5F.
- Schemas: `schemas/phase5f-report.schema.json`, `schemas/phase5f-reasoning.schema.json`, `schemas/phase5f-orchestration.schema.json`.
