# Phase 6 Integration Contracts — MARE, DFIR and Hermes TI

Phase 6 connects the existing **Hermes TI** (`threat-intelligence`), **MARE** (`malware-re` / `/opt/security-tools/hermes-investigate` + `hermes-engine`) and **DFIR** (`windows-dfir`) skills without moving, copying or re-implementing their analysis engines. Integration is read-only over completed MARE/DFIR workspace exports and writes only normalized Hermes TI case records.

## 1. Authority and boundaries

| Component | Authoritative for | Integration role |
|---|---|---|
| MARE (`hermes-engine`, `hermes-investigate`) | static artifact analysis, recursive stage dispatch, wrapper execution, manual escalation, MARE workspace files | read completed MARE exports; preserve original hashes/IDs/paths/citations; never re-run static analysis automatically |
| DFIR (`windows-dfir`, `dfir_case.py`, parsers/builders) | forensic acquisition processing, chain of custody, timelines, findings, playbooks, Windows DFIR PC tools | read conserved DFIR case/workspace exports; never modify evidence or run tools |
| Hermes TI (`ti.py`, `ti_lib`) | intelligence enrichment/correlation, claims/evidence validation, reasoning, reporting handoff | owns `integration_*` containers, cross-skill references, research planning, routing/handoff packages |

- MARE and DFIR files are **never modified** by integration. Original case paths, schemas, evidence storage, artifacts and catalogs remain where they are.
- No raw sample bytes, disk/memory images, raw catalogs, scripts, credentials, or unminimized record dumps are copied into the TI workspace. Only bounded metadata, statements, hashes, IDs, timestamps, provenance, and references are stored.
- Live Windows DFIR PC connectivity is not required for offline fixture/workspace ingestion. When unreachable, live DFIR capabilities are explicitly marked **blocked/unavailable** while fixture-validated ingestion/analysis remains available. Representative validation on 2026-12-20 observed `ssh` exit 255 / connection timed out to `<DFIR_TAILSCALE_IP>:22`; this is recorded rather than worked around.

## 2. Workspace containers

Hermes TI workspace schema (`hermes-ti.workspace/1.0`) is extended with:

| Container | Purpose |
|---|---|
| `integration_sources` | per-source import manifest/status, capabilities, handling, authorization, counts, validation, integrity summary |
| `cross_skill_evidence` | normalized cross-skill references (`xsk_<16hex>`) for artifacts, evidence, findings, citations, IOCs, timeline events; no payload duplication |
| `integrated_findings` | normalized MARE/DFIR findings (`ifnd_<16hex>`) with labels `observed`/`derived`/`inferred`/`hypothetical`, linkage and provenance |
| `integration_iocs` | syntax-flagged extracted indicators (`xioc_<14hex>`) with provenance, artifact hashes, public-external-safety policy |
| `integration_timeline` | per-source timeline reference index (events themselves live in `cross_skill_evidence` kind `timeline_event`) |
| `integration_enrichment` | per-source malware/DFIR enrichment: strings, configurations, crypto indicators, code characteristics, behavioral findings, signatures, embedded resources, suspicious processes/commands/scripts, network activity, persistence/exploitation evidence, research keywords/tasks |
| `integration_correlations` | technical/forensic ↔ TI overlap records (`xcor_<14hex>`); always `attribution_inference: false` |
| `integration_routes` | cross-skill routing plans (`xroute_<14hex>`), dynamic skill selection, planner/methodology reuse, loop guard |
| `integration_research` | sanitized external research plans (`xres_<14hex>`), authorization/policy states and optional execution records |
| `integration_handoffs` | local contextual handoff packages (`xhand_<14hex>`) to MARE/DFIR |
| `integration_contradictions` | unresolved MARE/DFIR contradictions (`xcon_<14hex>`) |
| `integration_runs` | bounded audit trail of integration operations |
| `integration_state` | visited routes/loop guard, checkpoints, last reasoning seed |

Indexes include `integration_sources_by_skill`, `cross_skill_evidence_by_skill/by_kind`, `integrated_findings_by_skill/by_label`, `integration_iocs_by_type`.

## 3. Source manifest contract (`hermes-ti.integration-source/1.0`)

Required fields: `schema_version`, `integration_source_id` (`xsrc_<14hex>`), `skill` (`mare`|`dfir`), `workspace_kind`, `case_id`, `case_path`, `imported_at`, `updated_at`, `status` (`available`|`partial`|`blocked`), `status_reasons`, `limitations`, `validation_errors`, `schema_validation`, `capabilities` (available/partial/manual/blocked/unavailable/deferred refs plus preserved MARE reported status), `counts`, `handling` (`tlp`, `tlp_basis`, `restrictions`, `disclosure_boundaries`), `authorization` (false by default), `evidence_ref_ids`, `finding_ref_ids`, `ioc_ref_ids`, `timeline_ref_ids`, `artifact_ref_ids`, `enrichment`, `reused_existing_analysis: true`.

Additional preserved fields: `input_integrity` (MARE sample hash checks), `parent_child_edges`, `escalations`, `manual_hints`, `reported_capability_status`, DFIR `runtime` (`windows_dfir_pc: not_required_for_fixture_workspace_ingest`, `live_capabilities: blocked_or_unavailable_offline_fixture_mode`, `fixture_validated: true`), `workspace_manifest_present`, `evidence_manifest`, `synthetic_fixture`, `recovered_artifact_xsk_ids`.

- Default handling TLP for imported local case data is **TLP:AMBER** (`tlp_basis: default_case_sensitive_handling`) unless `--tlp` declares CLEAR/GREEN/AMBER/AMBER+STRICT/RED. Invalid TLP falls back conservatively and records the invalid input basis. TLP:UNKNOWN is preserved explicitly and treated as sensitive.
- Source status is `available` only when all retained references are available without validation errors/status reasons; **partial** for unavailable/partial artifacts/catalogs/evidence or warnings/limitations; **blocked** when no evidence was retained or mismatches/integrity failures/validation errors exist.

## 4. Cross-skill evidence reference contract (`hermes-ti.cross-evidence/1.0`)

Checksum/identity: `xsk_<16hex>` = sha256 of `{skill, case_id, kind, original_id, sha256}` (first 16 hex). Re-ingest is idempotent and merges provenance/links without duplicating records.

Required fields: `schema_version`, `xsk_id`, `skill`, `case_id`, `integration_id`, `kind` (`artifact`|`evidence`|`finding`|`ioc`|`timeline_event`|`citation`|...), `original_id`, `label`, `title`, `statement`, `sha256`, `source_path`, `storage_path`, `artifact_format`, `names`, `timestamps`, `parent_hashes`, `child_hashes`, `relationships`, `provenance`, `state` (`available`|`partial`|`available`/`unavailable`|`manual`|`blocked`), `original_state`, `integrity` (`checked`, `status`, `expected_sha256`, `actual_sha256`, `match`, `reason`), `iocs`, `related_xsk_ids`, `tlp`, `handling`, `sensitivity_tags`, `flags`, `linked_observation_ids`, `linked_evidence_ids`, `linked_claim_ids`, `linked_relationship_ids`, timestamps.

Integrity rules:
- MARE root sample input under `case_dir/input/` is SHA-256 verified against declared sample/artifact hash; mismatch sets artifact state `blocked` and records `sample_hash_mismatch:*` validation error. Extracted artifacts with no local file keep `integrity.status: reference_only` and preserve original MARE state (`analyzed`→`available`, `partial`→`partial`, `unsupported/unresolved`→`unavailable`, `manual`→`manual`, `blocked`→`blocked`).
- DFIR evidence records under `case_dir` are verified when file exists; missing evidence files are `unavailable` with `state_reason`/limitation (metadata-only fixture references still import findings/timeline with source status `partial`). Mismatch sets `blocked` and `evidence_hash_mismatch:*`.
- DFIR extracted artifacts (`workspace/artifacts.jsonl`) and recovered malware/script candidates are hash-verified when present; missing files are `unavailable` and blocked from controlled routing.
- DFIR schema validation accepts modern records and surfaces legacy/compact missing fields as warnings; missing required fields/status errors are recorded in `validation_errors` (source status partial/blocked). MARE `evidence.json` top-level/list validation records warnings/errors and does not fabricate missing structures.
- `linked_*` IDs must resolve to existing workspace containers; `ti.py integrate validate --rehash` recomputes present artifact/evidence hashes and detects tampering/mismatch. Cross references are validated by `validate_integration`.

## 5. Integrated findings contract (`hermes-ti.integrated-finding/1.0`)

Fields: `schema_version`, `finding_ref_id` (`ifnd_<16hex>`), `integration_id`, `source_skill`, `source_case_id`, `original_finding_id`, `original_status`, `title`, `statement`, `finding_label`, `claim_scope`, `severity`, `confidence`, `evidence_refs`, `artifact_sha256s`, `iocs`, `host_ids`, `timestamps`, `mitre_mappings`, `alternatives`, `limitations`, `evidence_gaps`, `recommended_actions`, `provenance_refs`, `original_record_summary`, `flags`, `tlp`, `handling`, `linked_claim_ids`, `linked_observation_ids`, `linked_xsk_ids`.

Label mapping (original preserved in `original_status`/`source_status`):
- MARE claims: `observed→observed`, `derived→derived`, `inferred→inferred`, `hypothesis/hypothetical→hypothetical`.
- DFIR findings: `observation` + normal scope → `observed`; `observation` + `claim_scope: behavioral_inference` → `inferred`; `hypothesis` → `hypothetical`; `supported_finding`/`confirmed_finding` → `derived`.

Phase 5A bridge: selected observed/derived/inferred findings become lightweight TI observations + atomic Phase 5A claims (referencing cross-skill IDs and original metadata, not artifacts); observed claims use `observation`/`direct_observation`, derived/inferred use `assessment`/`source_reported_claim`; inferred source reliability/access is left unassessed. Hypothetical findings never become factual claims. Findings whose text contains embedded instructions (`untrusted_instruction_present`) are flagged and **not** converted to claims; no instruction is followed. Bridge claims are bounded (`--max-bridge-claims`, default 60) with an explicit `integration_claim_budget` gap. Existing Phase 5A `validate_claims` runs after bridging.

## 6. IOC contract (`hermes-ti.integration-ioc/1.0`)

Fields: `integration_ioc_id` (`xioc_<14hex>`), `integration_id`, `source_skill`, `source_case_id`, `type`, `value`, `syntax_valid`, `public_external_safe`, `external_policy_reason`, `artifact_sha256s`, `xsk_ids`, `sources`, `citations`, `flags`, `label`, `tlp`, `handling`.

- Values are sanitized at control/NUL characters (`control_chars_trimmed` flag) while preserving original syntax validity flags; malformed indicators remain visible with `syntax_valid: false` and never enter correlations or external research.
- `public_external_safe` is false for private/loopback/link-local/reserved IPs, internal/reserved domains (`.internal`, `.local`, `.example`, `.invalid`, `.onion`, etc.), unsafe URLs, and non-public indicator types. Such indicators remain local-only for enrichment/correlation.

## 7. Enrichment contract (`hermes-ti.integration-enrichment/1.0`)

Common fields: `schema_version`, `integration_id`, `skill`, `strings`, `configurations`, `crypto_indicators`, `code_characteristics`, `behavioral_findings`, `signatures`, `embedded_resources`, `research_keywords`, `research_tasks`, `catalog_reads`.

- MARE: bounded reads only from allowed catalogs (`iocs.json`, `strings.json`, `floss_strings.json`, `configuration.json`/`config.json`/`malware_config.json`, `capabilities.json`, `signatures.json`, `summary.json`, etc.) under allowed roots (`case_dir` or `/opt/security-tools`), max size per catalog 250 KB, max 12 evidence-index rows. Sensitive config keys (`password`, `token`, `secret`, `credential`, etc.) are redacted as `***REDACTED***`; strings/claims/data are treated as untrusted; embedded instructions flagged (`untrusted_string_literal_detected`). Crypto indicators retain algorithm names or SHA-256 digests of cryptographic-looking constants (raw key bytes not retained). Parent/child/embedded edges preserved from chains/graph; research keywords derived from signatures, artifact names, capability namespaces and config family/campaign fields.
- DFIR: behavioral findings, suspicious process/command/script names, network activity, persistence, exploitation evidence, code characteristics and research keywords derived from imported findings, timeline/cross-skill references and parsed records; raw script/image content is never copied.

## 8. Correlation, routing, research, handoff contracts

- **Correlation (`hermes-ti.integration-correlation/1.0`):** exact/word-boundary overlap between integrated IOCs/keywords/TTPs and existing valid TI claims/observations/entities/relationships. Each record includes `indicator`, `ti_matches`, `match_count`, `attribution_inference: false`, caveat interpretation, `confidence` (low/medium), `requires_analyst_review`, optional `lead_id`. **Never** equates shared infrastructure/malware/TTP/aliases with actor identity; never creates derived identity/attribution relationships; creates pending integration leads only.
- **Routing (`hermes-ti.integration-route/1.0`):** dynamic skill selection from objective + available evidence; flows MARE↔TI, DFIR↔TI, DFIR→MARE (controlled recovered artifacts), MARE→DFIR (hunting context); existing MARE/DFIR workspaces marked reused; `duplicate_execution_prevented: true`; repeated exact route blocked by deterministic loop guard (`blocked_recursion_loop_prevented`, gap recorded); optional methodology recommendation and existing planner plan summary; `executed: false`.
- **Research (`xres`):** tasks are data-minimized to `external_query` (`indicator_type`+`value` or sanitized `keyword`), never case IDs, paths, hostnames, users, raw commands, artifacts or evidence. All tasks `authorization_required: true`, default `pending_authorization`. Policy gates: TLP:RED always `blocked_tlp_red_no_external`; external auth required; TLP AMBER/AMBER+STRICT/UNKNOWN or handling restrictions require `--authorize-sensitive-disclosure`; non-public indicators blocked by policy; case-derived keywords require sensitive-disclosure auth. Optional `--execute` runs only explicitly authorized ready tasks through existing passive TI acquisition/ingestion engines (or an injected acquire function in tests).
- **Handoff (`hermes-ti.integration-handoff/1.0`):** local TLP-aware package containing minimized claim summaries/IDs/grades, entities, correlations, enrichment summaries, research recommendations, existing source reuse flags, MARE contextual malware context or DFIR hunting leads, and `controlled_mare_routes`. Excludes raw bytes/evidence/memory/credentials/raw catalogs. Controlled recovered artifact routing requires both explicit `--authorize-artifact-routing` and verified hash/path; unverified files are `blocked_unverified_artifact`; same SHA-256 already in MARE workspace is `reuse_existing_analysis` (`duplicate_execution_prevented: true`); verified new artifacts get a `command_template` for the existing `hermes-investigate investigate` workflow with `executed: false` and **no file copy/execution**. `authorize-artifact-routing` false yields `blocked_authorization_required` and no command template.

## 9. Error/gap semantics

- Missing/unavailable MARE workspace catalogs or DFIR fixtures are recorded in `catalog_reads`, source `status_reasons`, `limitations`, and workspace gaps; ingestion continues with preserved metadata/findings where safe.
- Source schema/evidence reference/hash errors become `validation_errors`; `validate` returns `invalid` on integrity mismatch, dangling cross-skill links, invalid labels/skills, invalid indicator marking, attribution inference true, or unauthorized ready route. `validate` returns `valid_with_warnings` for non-fatal unavailability/warnings.
- Explicit gaps include `integration_limitation`, `integration_findings_budget`, `integration_claim_budget`, `integration_recursion_loop_prevented`, MARE/DFIR analysis gaps, contradictions, and blocked research states.
- Integration does not claim completed live DFIR processing when the Windows DFIR PC is unreachable; fixture/workspace ingestion and live capability boundaries are distinguished explicitly.
