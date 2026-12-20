# Cross-Artifact Correlation and Timeline (Phase 4I implemented; Phase 5D additive engine)

## Phase 5D addendum

A case-local Phase 5D engine adds indexed bounded search, a unified paginated timeline, entity types with raw/normalized values, evidence-root-aware correlation groups, contradictions/confidence/gaps and checkpoint/resume in `scripts/intelligence/` (`cases/<case_id>/intelligence/intelligence.sqlite3`). It preserves Phase 4I outputs and adds no schema changes to `parsed/case.sqlite3`. Persistent hypotheses, hunts and pivots live in `scripts/investigation/`. See `references/phase5d-intelligence.md`. Phase 4I details below remain authoritative for the original correlation/timeline/findings/reporting implementation.

## Method (Phase 4E reasoning rules)

1. Define the proposition narrowly (for example, “task X launched binary Y at time T” rather than “attacker persistence”).
2. Preserve raw timestamp, clock source, timezone/epoch, precision and parser conversion.
3. Build identity keys: host/evidence ID, SID/account/logon ID, process GUID/PID+time, file hash/MFT reference, task/service GUID/name, IP/port/session, URL/domain, cloud correlation/request ID.
4. Correlate independent mechanisms and distinguish same-source derivatives.
5. Record supporting, contradicting and expected-but-missing evidence.
6. Assign confidence only to the proposition actually supported; no causation from timestamp proximity alone (RR-018/TS-007); multiple tools parsing the same evidence are not independent corroboration (RR-007).

## Common chains

- **Execution:** file creation/Zone.Identifier → process creation/Sysmon → Prefetch/UserAssist/BAM → application output/network → memory.
- **Persistence:** registry/task/service definition → creation/modification EVTX → trigger/logon → child process → durable binary + network/result.
- **Authentication/lateral movement:** identity provider/DC → source-host process/client evidence → network infrastructure → destination logon/share/task/service/process evidence.
- **Browser/download:** browser history/download DB + WAL → cache/session → downloaded file/MFT/USN → process execution → DNS/proxy/TLS.
- **USB:** setupapi + USBSTOR/Portable Devices + MountedDevices/MountPoints2 → LNK/Jump Lists/ShellBags → file-system activity.
- **Exfiltration:** collection/staging/archive → process command line → destination/network bytes → cloud/proxy/server audit. Large transfer alone is not proof of sensitive-content exfiltration.

## Timestamp rules

Retain originals; identify FILETIME/Unix/WebKit/SQLite-specific epoch; account for local display conversion, DST, clock drift, VM suspend/snapshot, log forwarding/ingestion delay, copy/restore/sync and timestamp manipulation. Use intervals when precision is insufficient. A contradiction is evidence about data quality or alternative sequence, not permission to silently pick one clock.

## Implemented entry points (Phase 4I)

- **Correlation engine:** `scripts/correlation/dfir_correlate.py correlate --case-id <id>` → `cases/<case_id>/correlation/correlation.json` (schema `schemas/correlation.schema.json`). Rules: entity resolution (user/SID clusters with `human_attribution:false`, hosts, process GUIDs, provisional PID identities, paths, hashes, IPs, domains, URLs, sessions), evidence independence/duplicate source groups by underlying evidence SHA256, process parent-child (GUID or bounded host/PID window; PID reuse observations/conflicts), authentication/remote-authentication/lateral-movement candidates, execution↔file linkage, persistence configuration/execution linkage, host/process network linkage, cross-host shared-entity pivots, cross-artifact entity correlations, non-causal temporal associations (exact time + distinct artifact family/evidence group only), timestamp/event-ID/PID contradictions and evidence coverage gaps.
- **Timeline:** `timeline-build|timeline-query|timeline-annotate|timeline-export --case-id <id>` → per-case `cases/<case_id>/timeline/timeline.sqlite3`, `timeline.jsonl`, `timeline-summary.json`. `timeline_events` are observed records only (`event_origin: observed_record`) with original raw timestamp, normalized UTC, time quality, timezone source, source locator/SHA256, evidence IDs, significance reasons and clock-conflict flags. Inferred relationships remain in correlation output. Queries are bounded (limit 1..1000, opaque cursor) with time-range/host/artifact/record-type/event-ID/entity/text/significant filters; CSV/JSON/Markdown exports; annotations persist in `annotations.jsonl` and SQLite.
- **Findings/reports:** see `references/reporting.md`; findings live in `cases/<case_id>/findings/findings.json` and reports under `cases/<case_id>/reports/<RPT-id>/`.
- **Workflow integration:** `scripts/workflow/dfir_workflow.py` exposes `correlate`, `timeline-build`, `timeline-query`, `finding-add`, `finding-promote`, `report`, `report-verify`; linked investigation state records `phase4i` artifacts/history.
- **Schemas:** `schemas/correlation.schema.json`, `schemas/timeline-event.schema.json`, `schemas/finding.schema.json`, `schemas/report.schema.json`.
- **Normalized-store notes:** query `v_latest_records` (not `records`) so superseded ingestions are not double-counted; that view omits `source_tool`/`source_relative_path`, so join `ingestions` on `ingestion_id` and `source_outputs` on `source_output_id`. Older ingestions may leave `record_entities` empty—extract entities from record columns/`attributes_json`. `v_network` covers only `record_type=network`; Amcache/Shimcache rows are `record_type=process`, so filter `artifact_type`/`record_subtype` before treating rows as execution evidence.

## Interpretation limits

- Relationship `status` is `observed_relationship` or `inference`; `causation_claimed` is always `false`. Temporal associations are capped at `low` confidence and never imply causation or cross-host clock validity.
- Account/SID associations identify technical security contexts, not humans (RR-011/CC-004).
- PID-only process instances are provisional minute/unknown buckets; parent-child links use GUIDs or bounded host/PID time windows and surface PID-reuse observations/conflicts rather than merging by PID alone.
- Unsupported correlations are explicit: memory (adapters unvalidated), disk-image analysis (manual/approval-gated), cloud/M365 (no validated adapter), and causal attack-chain inference (not implemented).
- Missing evidence families/capabilities are gaps, not negative proof (RR-014/RR-015). No real evidence was processed in validation; synthetic/public non-sensitive fixtures only.


## Phase 5E advanced correlation

- The case-local intelligence engine now exposes `scripts/intelligence/rules.py` (14 versioned rules) and `scalable.py` (SQL-side streaming engine, `engine="sql_streaming"`). Phase 4I remains the separate cross-record investigation correlation/timeline/reporting layer; Phase 5E does not delete or replace Phase 4I outputs.
- Phase 5E rules explicitly limit artifact claims: Amcache/Shimcache presence is not proof of execution; authentication events can be routine/service activity; network connections are not C2 without explicit detection/indicator support; staging is not exfiltration; memory anomalies can be legitimate; persistence configuration is not execution. Shared infrastructure (NAT/DHCP) and clock skew are explicit uncertainties.
- Cross-host relationships are strictly case-local and carry confidence classes (`confirmed`, `strongly_supported`, `possible`, `unresolved`, `contradicted`); shared IP/user/hash/path/domain alone yields possible/unresolved, never automatic lateral movement.
- Multi-tool finding reconciliation preserves every original finding and tool identity; overlapping detections from tools parsing the same evidence root remain low-independence. See `windows-dfir-phase5e-reconciliation-contract.md` and `windows-dfir-phase5e-cross-host-contract.md`.
