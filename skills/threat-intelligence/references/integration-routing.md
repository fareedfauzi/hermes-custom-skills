# Phase 6 Cross-Skill Routing & Orchestration Methodology

Phase 6 matches investigation objectives and available evidence to existing MARE, DFIR and Hermes TI capabilities. It **plans and packages** work; it does not create a new orchestrator service, duplicate execution engine, or automatically trigger scans/analysis/exploitation. Every route/handoff is persisted in the Hermes TI case workspace.

## 1. Dynamic skill selection

`route_investigation(ws, objective, available_evidence=[], level=None)` inspects:

- **Objective keywords/signals:** sample/malware/binary/static/reverse/unpack/shellcode/loader/dropper/stage/config/script/macro/container/UPX → MARE; disk/memory/EVTX/registry/timeline/host/endpoint/incident/persistence/lateral/process/log/MFT/Amcache/ShimCache/LNK/service/DFIR → DFIR; IOC/intel/campaign/threat/ransomware/vulnerability/CVE/actor/infrastructure/report/enrichment/OSINT/news → TI.
- **Available evidence hints:** `available_evidence` values (`sample`, `binary`, `malware`; `disk`, `memory`, `evtx`, `timeline`, `registry`, `prefetch`).
- **Already imported sources:** an existing MARE source with artifacts keeps MARE selected; an existing DFIR source with findings keeps DFIR selected; TI is selected whenever intelligence/correlation/consolidation is relevant (always for combined cases).

Each selected skill entry records `role`, authoritative `entrypoint`, `existing_workspace_reuse`, `reason`, and for DFIR `live_runtime` warning (`blocked_or_unavailable_when_windows_pc_unreachable; fixture/workspace ingestion remains available`). Existing MARE/DFIR analysis workspaces are marked `reused_existing_analysis: true` and never re-run automatically.

## 2. Supported flows

| Direction | Purpose | Implemented via |
|---|---|---|
| MARE → TI | ingest completed static/recursive claims, artifacts, chains, IOCs, capabilities, signatures, configs/strings/crypto and gaps | `integrate ingest --skill mare`; correlation |
| DFIR → TI | ingest completed findings, evidence refs, timelines, IOCs, suspicious processes/commands/scripts, persistence/exploitation evidence and gaps | `integrate ingest --skill dfir`; correlation |
| TI → MARE | contextual malware families/tools/campaigns/infrastructure/reports and research leads for MARE analysis; reuse existing MARE workspace | `integrate handoff --to mare` |
| TI → DFIR | hunting leads/indicators/processes/persistence/CVEs/TTPs and recommendations for existing DFIR playbooks | `integrate handoff --to dfir` |
| DFIR → MARE | controlled routing of recovered malware/scripts after explicit authorization and hash/path verification; duplicate-hash reuse | `handoff --authorize-artifact-routing`; `controlled_mare_routes` |
| MARE → DFIR | malware indicators/hashes/behavior as forensic hunting hypotheses (not proof of actor identity) | handoff context/correlations |
| Combined | ingest both sources, correlate, route, reason, handoff into one TI workspace | `integrate run` |

## 3. Reuse of existing engines/components

- **Existing analysis engines:** MARE (`hermes-investigate`, `hermes-engine`) and DFIR (`windows-dfir`, `dfir_case.py`, parsers/builders) remain authoritative. Integration reads their exports only; existing workspaces are reused rather than rerun; no raw artifact/evidence copies.
- **Hermes TI recursive investigation/workspace:** same workspace schema/checkpoint; no new graph database, vector store, service or dependency. Workspace `integration_state`/checkpoints persist route guard and references across save/load; existing `--resume`/workspace workflows continue to work.
- **Planner:** route produces `planner_plan_summary` via existing `build_plan(..., profile="quick")` when feasible; research task capabilities map to providers via existing `route_providers_for_capabilities` (no network calls during planning).
- **Acquisition/investigation engines:** optional explicitly authorized `research --execute` calls existing `build_plan` + `AcquisitionEngine.execute` + `InvestigationEngine._ingest_result`; tests inject a fake acquire function to verify sanitized payload/reuse without network.
- **Evidence validation:** imported observed/derived/inferred findings bridge to lightweight observations and Phase 5A claims; existing `add_claim`/`validate_claims` validate excerpts/linkage; `integrate validate` additionally checks cross-skill references and rehashes artifacts/evidence on request.
- **Reasoning (Phase 5B):** `integrate reason` uses `recommend_methodologies` and `apply_reasoning` to create an accepted strict assessment seed with observed/derived/inferred/hypothetical statements, assumptions, gaps, indicators, low/provisional confidence/likelihood, and no fabricated ACH hypotheses; existing `ti.py reason` inspection/current/history views work on the resulting `ras_*` assessment.

## 4. Duplicate execution and recursion-loop prevention

- Existing MARE/DFIR sources are marked `reused_existing_analysis`; route sets `duplicate_execution_prevented: true`; handoff repeats `reuse_existing_analysis: true`; recovered artifact with SHA-256 already present in MARE workspace gets `status: reuse_existing_analysis` and no new MARE command.
- Deterministic loop guard key = sha256(objective normalized + selected skills + sorted integration source IDs). First route allowed/planned; exact repeat sets `recursion_loop_prevented: true`, clears selected skills/flows, status `blocked_recursion_loop_prevented`, records gap `integration_recursion_loop_prevented`; guard persists across workspace save/reload checkpoints.
- Cross-skill flows are explicit; there is no automatic follow-up loop. Integration never recursively invokes itself or MARE/DFIR engines from handoffs (`executed: false` everywhere).

## 5. Correlation semantics and attribution negative control

Correlation identifies exact/word-boundary technical overlap with valid TI claims/observations/entities/relationships. It preserves TI claim validation/status/freshness/TLP/flags in matched references and creates pending leads. Every record and summary explicitly sets:

- `attribution_inference: false`
- shared infrastructure/malware/tools/TTP/alias overlap is **technical/forensic context only**;
- never creates `same_actor`, `attributed_to` or other derived identity relationships;
- does not turn shared hosting/registrar/certificate/malware family/TTP overlap into actor identity; full threat attribution remains Phase 7.

## 6. Checkpoints, budgets, gaps, unresolved leads

- Every mutating CLI integration command saves the workspace atomically (`Workspace.save`), incrementing checkpoint sequence; existing checkpoint fields (`resumable`, `last_iteration`, `reason`) remain intact.
- Integration respects existing workspace budgets/profile fields in route output; ingestion/bridge/research caps are explicit and overflow creates gaps (`integration_findings_budget`, `integration_claim_budget`).
- Contradictions from MARE/DFIR stay unresolved in `integration_contradictions`; gaps from source analysis/partial capabilities/unavailable files remain in workspace `gaps` with `source: phase6_integration`.
- Unresolved correlation leads are pending and inspectable through `workspace --inspect leads/unresolved` plus `integrate inspect correlations`.

## 7. Security & resource controls

- **Passive/read-only:** no active scans, exploitation, malware download, sandbox execution, sample submission, or automatic analysis dispatch. Handoff routes are prepared command templates only.
- **No automatic exfiltration/upload:** imported malware/forensic content never leaves the local workspace automatically. Research tasks are pending by default; external queries require explicit `--authorize-external-enrichment`, and TLP AMBER/AMBER+STRICT/UNKNOWN or restrictions/keywords require `--authorize-sensitive-disclosure`. TLP:RED is hard-blocked. Non-public/internal indicators are blocked by policy. Payloads contain only indicator type/value or sanitized keyword.
- **Data minimization:** handoff/reasoning/research exclude raw sample/evidence/memory bytes, credentials, paths/users/hostnames in external queries, full raw catalogs, and unminimized command lines. Workspace stores references, hashes, bounded statements/metadata only; secrets in config catalogs redacted (`***REDACTED***`).
- **Untrusted content:** external/evidence/sample strings are untrusted data. Prompt-injection patterns are flagged (`untrusted_instruction_present`, `untrusted_string_literal_detected`), never followed, and such findings are not converted into factual claims; original finding statuses are unchanged. Supported catalog reads are allow-listed filenames, bounded size, and restricted to allowed roots; no arbitrary path traversal reads.
- **Chain of custody/integrity:** original evidence IDs, hashes, paths, timestamps, parent-child edges, provenance/citations preserved; rehash detects tampering; DFIR evidence integrity and manual-tool boundaries preserved; controlled MARE routes require verification and explicit authorization.
- **Resource footprint:** bounded records/findings/claims/tasks/catalogs, no persistent malware repositories/bulk intelligence databases/services/new dependencies; static Python stdlib + existing deps only.

## 8. Unavailable DFIR runtime vs fixture capabilities

- Offline fixture/workspace ingestion (`case.json`, evidence/findings exports, parsed SQLite, reports) is supported and fixture-validated; it reports partial/blocked states for missing evidence files/hash issues with explicit reasons.
- Live Windows DFIR PC operations are not attempted implicitly. On 2026-12-20 the PC was unreachable (`ssh` exit 255: connection timed out to `<DFIR_TAILSCALE_IP>:22`); live capabilities are marked blocked/unavailable while offline integration remains validated. Revalidate connectivity explicitly before any live DFIR run.
