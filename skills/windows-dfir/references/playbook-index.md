# Playbook Index — Phase 5D (reconciled)

All **26** Phase 4A workflows are implemented as playbooks under `../playbooks/`, with machine-readable orchestration metadata in `../playbooks/catalog.json` and a reusable workflow engine in `../scripts/workflow/dfir_workflow.py`. Phase 5D reconciled every playbook with the investigation intelligence engine and corrected stale Phase 4H capability assumptions.

**Status labels**

- `DOCUMENTED` — authored/indexed only; no routing or execution validation claimed.
- `ROUTING_VALIDATED` — playbook selection/activation/planning validated; no integrated workflow run claimed.
- `PARTIALLY_AUTOMATED` — some validated adapters/queries mapped; explicit manual/blocked remainder; routing/planning tested, no complete integrated validation claimed.
- `WORKFLOW_VALIDATED` — representative integrated investigation validated end-to-end on fresh synthetic/public evidence with validated adapters/parser mappings, normalized datasets, state tracking, queries, provenance, report verification/reproducibility and reasoning guardrails.
- `BLOCKED` — core required evidence/capability is unavailable or unvalidated (memory image, disk image in Phase 4H); manual/approval guidance only.

**Status distribution (Phase 5D):** 7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED`, 0 `DOCUMENTED`. Phase 5D upgraded `memory-forensic-investigation` and `disk-image-investigation` from `BLOCKED` to `PARTIALLY_AUTOMATED` after Phase 5C.2 validated offline Volatility 3/MemProcFS and read-only image extraction (RAW/E01/segmented E01/VHD/VHDX/VMDK); live capture, mounting and GUI-only remains approval-gated or manual. `phishing-related-compromise`, `credential-theft-investigation`, `suspicious-process-execution` and `data-exfiltration-investigation` replaced stale blocked steps with validated OLEDump, Volatility 3/MemProcFS and SrumECmd routes. Cloud/M365 remain `ROUTING_VALIDATED` (offline exports only, no validated cloud adapter). All 26 passed objective-routing checks. Every playbook carries Phase 5D initial questions, entity types, correlation/confidence requirements, gap handling and stopping conditions; final incident report generation remains Phase 5E.

## Playbook table

| # | Playbook ID | Title | Status | Category | File | Required evidence classes | Automated steps / queries / manual / blocked |
|---:|---|---|---|---|---|---|---|
| 1 | `initial-incident-triage` | Initial Incident Triage | `WORKFLOW_VALIDATED` | Triage and assessment | [initial-incident-triage.md](../playbooks/initial-incident-triage.md) | evtx, system_hive, prefetch, mft | 6 / 2 / 2 / 0 |
| 2 | `windows-endpoint-compromise` | Windows Endpoint Compromise | `WORKFLOW_VALIDATED` | Endpoint investigation | [windows-endpoint-compromise.md](../playbooks/windows-endpoint-compromise.md) | evtx, system_hive, prefetch, mft | 8 / 2 / 2 / 0 |
| 3 | `malware-infection` | Malware Infection Investigation | `PARTIALLY_AUTOMATED` | Malware and execution | [malware-infection.md](../playbooks/malware-infection.md) | pe_file, evtx | 9 / 2 / 2 / 0 |
| 4 | `ransomware-investigation` | Ransomware Investigation | `PARTIALLY_AUTOMATED` | Impact and extortion | [ransomware-investigation.md](../playbooks/ransomware-investigation.md) | mft, evtx | 7 / 2 / 2 / 0 |
| 5 | `phishing-related-compromise` | Phishing-Related Compromise | `PARTIALLY_AUTOMATED` | Initial access and email | [phishing-related-compromise.md](../playbooks/phishing-related-compromise.md) | pdf, office_email | 9 / 2 / 2 / 0 |
| 6 | `suspicious-powershell-execution` | Suspicious PowerShell Execution | `PARTIALLY_AUTOMATED` | Execution and scripting | [suspicious-powershell-execution.md](../playbooks/suspicious-powershell-execution.md) | evtx | 5 / 2 / 2 / 0 |
| 7 | `unauthorized-remote-access` | Unauthorized Remote Access | `PARTIALLY_AUTOMATED` | Remote access and authentication | [unauthorized-remote-access.md](../playbooks/unauthorized-remote-access.md) | evtx | 4 / 3 / 2 / 0 |
| 8 | `credential-theft-investigation` | Credential Theft Investigation | `PARTIALLY_AUTOMATED` | Credential access | [credential-theft-investigation.md](../playbooks/credential-theft-investigation.md) | evtx, system_hive | 6 / 3 / 2 / 0 |
| 9 | `lateral-movement-investigation` | Lateral Movement Investigation | `WORKFLOW_VALIDATED` | Multi-host and network | [lateral-movement-investigation.md](../playbooks/lateral-movement-investigation.md) | evtx | 5 / 3 / 2 / 0 |
| 10 | `persistence-investigation` | Persistence Investigation | `WORKFLOW_VALIDATED` | Persistence and configuration | [persistence-investigation.md](../playbooks/persistence-investigation.md) | system_hive, ntuser_hive | 7 / 3 / 2 / 0 |
| 11 | `suspicious-process-execution` | Suspicious Process Execution | `WORKFLOW_VALIDATED` | Execution and process analysis | [suspicious-process-execution.md](../playbooks/suspicious-process-execution.md) | prefetch, evtx | 8 / 3 / 2 / 0 |
| 12 | `web-server-compromise` | Web Server Compromise | `PARTIALLY_AUTOMATED` | Server and application logs | [web-server-compromise.md](../playbooks/web-server-compromise.md) | web_logs | 6 / 2 / 2 / 1 |
| 13 | `data-exfiltration-investigation` | Data Exfiltration Investigation | `PARTIALLY_AUTOMATED` | Collection and exfiltration | [data-exfiltration-investigation.md](../playbooks/data-exfiltration-investigation.md) | pcap | 7 / 2 / 2 / 0 |
| 14 | `insider-threat-investigation` | Insider Threat Investigation | `PARTIALLY_AUTOMATED` | User activity and privacy | [insider-threat-investigation.md](../playbooks/insider-threat-investigation.md) | ntuser_hive, usrclass_hive | 6 / 2 / 3 / 0 |
| 15 | `usb-activity-investigation` | USB Activity Investigation | `PARTIALLY_AUTOMATED` | Removable media and user activity | [usb-activity-investigation.md](../playbooks/usb-activity-investigation.md) | system_hive, ntuser_hive | 6 / 1 / 3 / 1 |
| 16 | `browser-activity-investigation` | Browser Activity Investigation | `PARTIALLY_AUTOMATED` | Browser and web activity | [browser-activity-investigation.md](../playbooks/browser-activity-investigation.md) | browser_profile | 3 / 2 / 2 / 0 |
| 17 | `memory-forensic-investigation` | Memory Forensic Investigation | `PARTIALLY_AUTOMATED` | Memory and live response | [memory-forensic-investigation.md](../playbooks/memory-forensic-investigation.md) | memory_dump | 14 / 1 / 3 / 0 |
| 18 | `disk-image-investigation` | Disk Image Investigation | `PARTIALLY_AUTOMATED` | Disk and filesystem | [disk-image-investigation.md](../playbooks/disk-image-investigation.md) | disk_image | 4 / 1 / 3 / 1 |
| 19 | `windows-event-log-investigation` | Windows Event Log Investigation | `WORKFLOW_VALIDATED` | Event log analysis | [windows-event-log-investigation.md](../playbooks/windows-event-log-investigation.md) | evtx | 5 / 3 / 3 / 0 |
| 20 | `active-directory-investigation` | Active Directory Investigation | `PARTIALLY_AUTOMATED` | Identity and domain | [active-directory-investigation.md](../playbooks/active-directory-investigation.md) | evtx | 4 / 3 / 2 / 1 |
| 21 | `microsoft-365-compromise` | Microsoft 365 Compromise | `ROUTING_VALIDATED` | Cloud and SaaS | [microsoft-365-compromise.md](../playbooks/microsoft-365-compromise.md) | cloud_export | 2 / 1 / 2 / 1 |
| 22 | `cloud-identity-compromise` | Cloud Identity Compromise | `ROUTING_VALIDATED` | Cloud and SaaS | [cloud-identity-compromise.md](../playbooks/cloud-identity-compromise.md) | cloud_export | 2 / 1 / 2 / 1 |
| 23 | `timeline-reconstruction` | Timeline Reconstruction | `PARTIALLY_AUTOMATED` | Timeline and correlation | [timeline-reconstruction.md](../playbooks/timeline-reconstruction.md) | evtx | 1 / 3 / 2 / 0 |
| 24 | `ioc-based-forensic-hunting` | IOC-Based Forensic Hunting | `PARTIALLY_AUTOMATED` | Hunting and indicators | [ioc-based-forensic-hunting.md](../playbooks/ioc-based-forensic-hunting.md) | evtx | 5 / 3 / 2 / 0 |
| 25 | `compromise-assessment` | Compromise Assessment | `PARTIALLY_AUTOMATED` | Assessment and triage | [compromise-assessment.md](../playbooks/compromise-assessment.md) | evtx, system_hive | 7 / 2 / 2 / 0 |
| 26 | `root-cause-analysis` | Root Cause Analysis | `WORKFLOW_VALIDATED` | Synthesis and lessons learned | [root-cause-analysis.md](../playbooks/root-cause-analysis.md) | evtx | 6 / 4 / 3 / 0 |

## Selection and orchestration

- Select with `dfir_workflow.py select --objective "..."` (ranked keyword/sample-objective routing) or explicit `--playbook <id>`.
- Start/plan with `start --case-id <case> --playbook <id> [--execute]`; resume with `resume --investigation-id ... [--execute]`.
- Evidence availability is computed from registered evidence classes; required missing evidence blocks steps; optional missing evidence steps are skipped; false conditions are skipped; manual-only steps remain `pending` manual recommendations; unsupported/unvalidated adapters/parsers are `blocked`.
- Only processing-validated execution adapters and `fixture_validated` parsers are used for automated steps. Existing finished runs/ingestions are reused (no duplicate processing). No GUI automation, live collection or arbitrary shell/SQL is exposed.
- Notes and hypotheses are persisted in `cases/<case_id>/investigations/<INV-ID>.json`; `supported_by_evidence` requires at least two evidence references (RR-004/RR-007); `confirmed_finding` is rejected.
- Pivots are declared per playbook and enforced by `dfir_workflow.py pivot`; child investigations retain `parent_investigation_id` and `pivot_reason`.
- Bounded query/source retrieval uses `dfir_workflow.py query`/`source` (same allowlisted views/caps as normalization; no arbitrary SQL).
- Phase 4I integration: `dfir_workflow.py correlate|timeline-build|timeline-query|finding-add|finding-promote|report|report-verify` links timeline/correlation/findings/reports into `state["phase4i"]` and history; findings can reference `--investigation-id` and workflow hypotheses sync via `dfir_correlate.py finding-sync-workflow`. See `references/correlation.md` and `references/reporting.md`.

## Reasoning and timestamp rules

All playbooks follow Phase 4E `RR-001`–`RR-024` and `TS-001`–`TS-014`. Alerts, detections, suspicious artifacts, artifact presence and individual IOCs are never automatic proof of compromise. Unknown timezones remain `timezone_unknown`, and timestamp semantics/quality are preserved. Automated steps never emit `confirmed_finding`.

## Authoring and maintenance pitfalls

- **Catalog is the source of truth.** Step tool IDs, evidence classes, options, query steps, manual recommendations, pivots and status live in `../playbooks/catalog.json`; playbook Markdown and the table above must be updated with any catalog change. Re-run `tests/phase4h_playbook_validation.py` and `tests/validate_skill.py`; stale step counts or status in Markdown/index fail static checks and mislead planning. The SKILL token budget is tight: trim reference descriptions elsewhere rather than dropping required status/routing text.
- **Evidence classes need patterns for generic types.** A class matching only by `type` (`file`, `hive`, `registry_hive`) makes every registered evidence path of that type satisfy `evidence_present` (e.g., `system_hive` matches any hive; `file` matches any case file). Require a filename/path glob (`*SYSTEM*`, `*.hve`, etc.) and test with mixed evidence. Derived evidence is excluded unless `include_derived` is explicitly used, keeping RLA-derived hives separate from original evidence.
- **Reuse keys include adapter options.** The engine reuses a finished run only when evidence, tool and options match. Steps with non-empty options must declare identical options for related steps (e.g., Hayabusa JSONL vs JSON output flags; RECmd batch options) or a prior completed run will not be reused and execution can double-process evidence.
- **`start`/`plan` is non-executing by default; `--execute` runs pending steps.** Planning against a case with existing outputs legitimately reports `completed` with reused run counts; a fresh case leaves steps `pending`/`blocked`/`skipped`. Use `--execute` only for validated automated steps; manual/blocked steps never execute.
- **State lock and path checks.** Investigation files live under `cases/<case_id>/investigations/INV-*.json` and use a workflow-specific `.workflow.lock`; keep it distinct from normalization's lock because workflow state writes wrap long-running tool/ingestion subprocesses. Validate state paths by checking the existing parent directory/symlink containment rather than `Path.resolve(strict=True)` on the not-yet-created investigation file.
- **Completion summary semantics.** Standalone pending manual recommendations do not block completion; required blocked steps do. Run `tests/phase4h_workflow_selftest.py` after changing condition, completion or resume logic.
- **Phase 4J benchmark evidence.** Fresh isolated Windows cases with natural-language routing, repeated workflow reuse, timeline/correlation, blind observation candidates, reproducible report generation and 36/36 report verification promoted 5 playbooks. No `confirmed_finding` is generated automatically; manual-only/risk-gated actions remain unexecuted.

- **Phase 5D integration:** every playbook now carries a "Phase 5D Investigation Intelligence Integration" section with initial investigative questions, entity types, correlation/confidence requirements, gap handling and stopping conditions; `catalog.json` adds a matching `phase5d` object per playbook. The investigation intelligence engine (`scripts/intelligence/`, `scripts/investigation/`, `hunts/registry.json`) supplies indexed search, unified timeline, entities, correlations, contradictions, hypotheses, hunts and pivots. Playbooks remain evidence-adaptive: missing evidence is recorded as unavailable/uncollected and never treated as a negative finding.

## Original Phase 4A coverage

Phase 4A assessed 26 workflows (0 complete, 8 partial, 18 none). `playbooks/catalog.json` and 26 playbooks are the Phase 4H/4J validated baseline; **Phase 5D reconciliation supersedes the stale Phase 4H adapter-status notes throughout the playbooks and catalog:** all four former adapter-defined tools (`oledump`, `srumecmd`, `volatility-3`, `wxtcmd`) are processing-validated; MemProcFS + Volatility 3 memory processing is validated and both are represented in the memory playbook; disk extraction for RAW/E01/segmented E01/VHD/VHDX/VMDK is fixture-validated and documented in the disk playbook (extraction CLI before playbook steps; mounting remains manual/approval-gated). Use `references/workspace-engine.md`, `references/implementation-status.md` and `references/correlation.md` for current capability status. Original Phase 4A workflow names were preserved; coverage was refined with validated tools (EvtxECmd, Hayabusa, Chainsaw, APT-Hunter, Takajo, Zircolite, RECmd/RegRipper, MFTECmd/RBCmd, PECmd/Amcache/AppCompat, LECmd/JLECmd/SBECmd, Hindsight, TShark, etc.), normalized SQLite queries and explicit manual/blocked steps.

## Phase 5E reconciliation addendum

All 26 playbooks include `## 13. Phase 5E Adaptive Investigation Integration` and catalog `phase5e` metadata for reconciliation, cross-host, attack-chain and adaptive-lifecycle usage. Automation statuses are conservatively retained: 7 `WORKFLOW_VALIDATED`, 17 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 0 `BLOCKED`; Phase 5E did not promote playbooks to full automation without end-to-end workflow validation.

## Phase 5F orchestration addendum

All 26 playbooks include `## 14. Phase 5F Operational Orchestration` and catalog `phase5f` metadata (objectives, evidence classes, automation-ready tools, execution dependencies, investigation questions, applicable correlation rules, relevant hunts, allowed pivots, interpretation requirements, confidence criteria, evidence gaps, manual review, resource budgets, stopping conditions, expected report sections). Status distribution remains 7/17/2/0; manual-only and USER_EXCLUDED policies remain enforced; profiles quick_triage/standard/comprehensive/targeted record omissions explicitly. See `scripts/investigation/orchestration.py` and `references/phase5f-reporting.md`.
