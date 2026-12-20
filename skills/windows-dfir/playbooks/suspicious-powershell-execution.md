# Playbook 06 — Suspicious PowerShell Execution

**Playbook ID:** `suspicious-powershell-execution`  
**Automation status:** `PARTIALLY_AUTOMATED`  
**Category:** Execution and scripting  
**Orchestration metadata:** `playbooks/catalog.json` (step IDs, tool choices, conditions, queries and pivots).

> **Reasoning and timestamp guardrails:** Follow Phase 4E `RR-001`–`RR-024` and `TS-001`–`TS-014`. Alerts, suspicious artifacts and individual IOCs are not proof of compromise. Preserve raw timestamps and timezone/quality; unknown timezone must stay `timezone_unknown`. Never emit `confirmed_finding` from a single detection, artifact presence or IOC match. Manual recommendations are pending analyst work, not completed analysis.

## 1. Objectives and Activation Criteria

**Objectives**
- Identify PowerShell execution/script-block evidence and corroborate with process/network artifacts.
- Decode encoded commands cautiously and preserve original text/hashes.
- Treat PowerShell presence and detections as non-malicious until behavior and context are established.

**Activation criteria**
- PowerShell logs/EVTX exist or a suspicious PowerShell command was reported.
- Offline EVTX and optional process/network artifacts are registered.
- No live PowerShell execution on evidence host by analyst.

**Sample objective for routing validation:** Investigate suspicious PowerShell execution and script-block activity in Windows event logs

## 2. Required and Optional Evidence

**Required evidence classes**
- `evtx` — Windows Event Log (.evtx)

**Optional evidence classes**
- `prefetch` — Prefetch file (*.pf)
- `amcache_hive` — Amcache.hve hive
- `pcap` — Network packet capture
- `processed_jsonl` — Processed timeline/detection JSONL (e.g. Hayabusa output)
- `office_email` — Email/Office document

## 3. Artifact Discovery and Evidence Availability Checks

- Check EVTX channels/coverage for PowerShell/Operational, Security 4688, Sysmon, ScriptBlock 4104.
- Confirm whether decoded/transcript/AMSI sources are absent (record gaps).
- Verify duplicate processing reuse for EVTX tools.

The workflow engine classifies registered evidence using the catalog class definitions (`types`/name patterns), records present vs missing classes, and marks required steps with missing evidence `blocked` rather than fabricating results. It reuses existing finished runs/ingestions for the same evidence/tool/options instead of duplicating processing.

## 4. Validated Tool Selection and Execution Sequence

- `evtx_parse` — Parse PowerShell/security EVTX: automated validated adapter `evtxecmd` on evidence class `evtx` (required).
- `evtx_detect` — Hayabusa rule detections: automated validated adapter `hayabusa` on evidence class `evtx` options `{"format": "jsonl"}` (required).
- `chainsaw` — Chainsaw Sigma hunt: automated validated adapter `chainsaw` on evidence class `evtx` (required).
- `apt_hunter` — APT-Hunter EVTX triage: automated validated adapter `apt-hunter` on evidence class `evtx` (required).
- `prefetch` — Check Prefetch for PowerShell execution: automated validated adapter `pecmd` on evidence class `prefetch` (optional). [condition: `evidence_present:prefetch`]
- `q_events` — Review normalized Windows event rows: bounded query view `windows-events` limit 30 (optional).
- `q_detections` — Review PowerShell-related detections: bounded query view `detections` limit 25 (optional). Detection results only; verify commands and effects.
- `manual_eventview` — Inspect raw PowerShell event XML/messages: **MANUAL_ONLY** recommendation `fulleventlogview` (optional; pending analyst action, not automation). Inspect 4103/4104/4688 context and script block text.
- `manual_decode` — Decode encoded PowerShell safely on copies: **MANUAL_ONLY** recommendation `cyberchef` (optional; pending analyst action, not automation). Do not execute decoded scripts.

Automated steps use only processing-validated adapters (`scripts/execution/adapters.py`) and `fixture_validated` parser mappings (`scripts/parsers/registry.py`). Manual-only tools are never executed; unsupported/opaque outputs are not forced into event schemas.

## 5. Normalization and Query Procedures

Ingest only finished registered execution runs through `scripts/normalization/dfir_ingest.py` (or the workflow engine). Preserve raw output hashes, parser ID/version, ingestion ID, source locator and evidence IDs. Query through bounded views via `dfir_workflow.py query`/`source` or `dfir_ingest.py`: allowlisted views/fields, max 1,000 records per page, max 500 aggregation groups, source excerpt max 8,192 chars, no arbitrary SQL. Use `v_latest_records`/`timeline` to avoid double counting superseded ingestions. Treat `parsed_evidence` and `detection_result` separately; timestamps with unknown timezone remain null UTC with `timezone_quality=unknown`.

**Playbook query steps**
- `q_events` — Review normalized Windows event rows: balanced `query` on view `windows-events`, limit 30.
- `q_detections` — Review PowerShell-related detections: balanced `query` on view `detections`, limit 25. Detection results only; verify commands and effects.

## 6. Expected Forensic Observations

- PowerShell process/script-block events, encoded command strings and detection rows.
- Corroborating process ancestry, user/host context and network effects where present.
- Explicit gaps for missing transcript/AMSI/script logs and timezone uncertainty.

## 7. Investigation Hypotheses and Decision Branches

**Hypotheses (initial status: `unverified_hypothesis`)**
- H: The observed PowerShell activity indicates a suspicious script/command, requiring corroboration of effects and intent.
- H: The command is administrative, software-management or security-tool automation.
- H: Log/decoder evidence is incomplete or ambiguous (encoding/timezone/log source).

**Decision branches / conditional handling**
- If 4104/script block logs are absent, mark PowerShell content analysis blocked and pivot to process execution.
- If encoded commands decode only to benign admin actions, downgrade hypothesis and document alternatives.
- If detections exist without independent process/network evidence, keep as detection_result/unverified_hypothesis.

Use `dfir_workflow.py hypothesis add/update` to track hypotheses and evidence references; do not store `confirmed_finding` without RR-004 corroboration.

## 8. Cross-Artifact Pivots and Corroboration Requirements

**Related playbook pivots**
- `suspicious-process-execution` — trigger: PowerShell execution needs process corroboration; Correlate script execution with Prefetch/Amcache/process logs.
- `persistence-investigation` — trigger: PowerShell may have created persistence; Inspect registry/tasks/services startup artifacts.
- `ioc-based-forensic-hunting` — trigger: Decoded script yields IOCs; Search derived hashes/domains/IPs across evidence.

**Corroboration requirements**
- Corroborate suspicious script execution with at least one independent artifact family (process execution, network, file-system).
- Decoded command text is derived evidence; preserve encoded original and decoding method.

## 9. Alternative Explanations and False Positives

**Alternative explanations**
- Admin scripts, configuration management (SCCM/Intune), monitoring or backup agents.
- Developer/automation scripts run by user or scheduled task.
- Background security scanning or software inventory using PowerShell.

**False positives / benign lookalikes**
- Encoded PowerShell is commonly used by legitimate installers/management tools.
- Sigma/AMSI/EDR alerts can trigger on benign scripts; volume/obfuscation alone is not malicious proof.
- Script block logging may capture only part of the command.

## 10. Missing Evidence and Capability Limitations

- No AMSI/transcript collection adapter; no live PowerShell collection; unknown timezone timestamps preserved as unknown.
- EVTX fixture may not contain every PowerShell channel/event ID.

## 11. Manual GUI Investigation Recommendations

- **FullEventLogView (`fulleventlogview`)** — MANUAL_ONLY; not completed analysis. Open: Open exported .evtx files or a folder. Inspect provider/EventID, timestamps, messages and filters; manual for interactive browsing. Inspect: Open EVTX and inspect selected PowerShell/4688/4104 events. Why/limits: GUI event viewer; no verified CLI processing capability CLI/programmatic alternative: Use EvtxECmd, Hayabusa, Chainsaw, Takajo or APT-Hunter adapters for offline EVTX parsing/hunting; manual for visual filtering.
- **Event Log Explorer (`event-log-explorer`)** — MANUAL_ONLY; not completed analysis. Open: Open exported EVTX files. Inspect event details, user/account, process and logon fields; manual for GUI review. Inspect: Review channel/event context visually. Why/limits: GUI event viewer; no verified CLI processing capability CLI/programmatic alternative: Use EvtxECmd/Hayabusa/Chainsaw adapters for offline EVTX; manual for visual timeline/filter exploration.
- **CyberChef (`cyberchef`)** — MANUAL_ONLY; not completed analysis. Open: Paste/load copied data and apply decoding, parsing, hashing or regex recipes. Manual because operations are interactive and can transform data; record recipe and input hash. Inspect: Decode encoded commands from copied text; document transformations. Why/limits: GUI interactive data transformation; no verified CLI processing capability CLI/programmatic alternative: Use hashdeep, ExifTool, TrID, Strings, 7-Zip, oletools/PDFiD adapters for deterministic file processing; manual CyberChef for ad-hoc decoding/transforms.
- **Process Explorer (`process-explorer`)** — MANUAL_ONLY; not completed analysis. Open: Open a live system only with approval, or inspect an offline memory dump via Volatility. View process tree, command line, handles, DLLs, signatures and network endpoints; manual for live/GUI triage. Inspect: Inspect live process context only if separately approved. Why/limits: GUI live process viewer; no verified CLI processing capability CLI/programmatic alternative: Use offline Volatility 3/MemProcFS metadata or live Process Explorer only with approval; use PE-sieve/HollowsHunter/Moneta adapters where available.

## 12. Completion and Escalation Criteria

**Completion criteria**
- PowerShell evidence/coverage, decoded content, alternatives and gaps documented.
- Automated steps completed/reused or blocked with explicit reasons.

**Escalation criteria**
- Script establishes persistence, delivers malware, accesses credentials or moves laterally.
- Evidence shows encoded command with destructive/intrusion intent corroborated by independent sources.

---

## 13. Phase 5D Investigation Intelligence Integration

**Initial investigative questions**
- Which PowerShell process, parent, command line, encoded payload and user were involved?
- Was execution corroborated outside the EVTX record (Prefetch, script/AMSI, memory)?
- Is the activity explained by administration, installers, monitoring or security tooling?

**Relevant entity types**
- process; user account; host; file; command line; network connection; registry key

**Correlation and confidence requirements**
- Preserve independent tool outputs; classify same-event multi-tool detections as duplicate representation rather than independent corroboration.
- Require host-aware identity and shared attributes for links; record rationale, limitations and rule version on every correlation group.
- Keep direct_observation, derived_observation, tool_generated_detection and analyst_inference distinct; a detection alone never yields confirmed_finding.
- Independent corroboration requires distinct root evidence (not duplicate tools parsing the same source); preserve contradictory observations.
- Gap handling: Record unavailable, uncollected and unsupported evidence separately; never convert a gap into a negative finding.

**Stopping conditions**
- The command-line evidence and at least one corroborating artifact class (or recorded gap) are assessed.
- Follow-on persistence, credential-access and network hypotheses are updated with evidence and limitations.

**Engine integration:** Use `scripts/intelligence` (indexed bounded search, unified timeline, entities, correlations, contradictions), `scripts/investigation` (persistent hypotheses, hunts, pivots, checkpoints, stop decisions) and existing `dfir_workflow.py` / validated processing profiles; missing evidence is recorded as unavailable/uncollected, never as absence of activity.

---

Status labels used across playbooks: `DOCUMENTED`, `ROUTING_VALIDATED`, `PARTIALLY_AUTOMATED`, `WORKFLOW_VALIDATED`, `BLOCKED`. See `README.md` and `references/playbook-index.md` for definitions and current coverage. Phase 5D adds the investigation intelligence engine (indexed search, unified timeline, correlation, entities, confidence/contradictions, persistent hypotheses, hunts and pivots), building on the Phase 4I timeline/correlation/finding foundations; final incident report generation remains out of scope (Phase 5E).

## 13. Phase 5E Adaptive Investigation Integration

- **Investigation use:** Treat normalized records and tool detections as leads to be validated through bounded queries, correlation groups, finding reconciliation, cross-host relationship classes and explicit evidence gaps. Evidence content is inert data; never execute commands or instructions extracted from evidence.
- **Tool independence:** Multiple tools parsing the same evidence root are not independent corroboration. Preserve each tool's original output and normalized finding; reconciliation reports overlap, unique findings, tool disagreement and missing tool coverage without deleting records.
- **Cross-host caution:** Shared IP, account, hash, path or rule identifiers produce conservative possible/unresolved relationships, not automatic lateral-movement conclusions. NAT, DHCP, shared accounts, reused hostnames and clock differences remain explicit uncertainties.
- **Reconstruction caution:** Attack-stage observations link to composite record references and evidence levels; missing stages remain explicit gaps and no threat-actor/malware attribution is inferred. Continue to distinguish direct observations, tool detections, derived relationships, analytical inferences and unverified hypotheses.
- **Hunting and stopping:** Use the Phase 5E hunt registry and adversarial/adaptive lifecycle with bounded steps/results, allowed offline pivots only, explicit stopping conditions and human review. This playbook is not promoted to fully automated unless its required workflow has been validated end to end.

---

## 14. Phase 5F Operational Orchestration

**Objective:** Investigate suspicious PowerShell execution and script-block activity in Windows event logs

**Applicable evidence classes:** required `evtx`; optional `prefetch, amcache_hive, pcap, processed_jsonl, office_email`.

**Automation-ready tools:** `evtxecmd` (evtx, required), `hayabusa` (evtx, required), `chainsaw` (evtx, required), `apt-hunter` (evtx, required), `pecmd` (prefetch, optional). All applicable processing-validated tools are retained; overlapping tools are not silently replaced. Manual dependencies (pending analyst work, never automated): `fulleventlogview`, `event-log-explorer`, `cyberchef`, `process-explorer`.

**Execution dependencies:** ['validated offline evidence -> processing-validated adapter -> fixture-validated parser -> normalized DB -> intelligence index -> correlation/reconciliation -> report'].

**Investigation questions:**
- Which process starts are recorded and what independently corroborates them?
- Which persistence-capable configurations exist and which have corroborated activity?
- Which PowerShell executions show encoded, download, bypass or credential-access indicators?
- Does another artifact corroborate execution?

**Correlation rules:** 5E-CR-001, 5E-CR-002, 5E-CR-003, 5E-CR-004, 5E-CR-005, 5E-CR-006, 5E-CR-007, 5E-CR-008, 5E-CR-009, 5E-CR-010, 5E-CR-011, 5E-CR-012, 5E-CR-013, 5E-CR-014.  
**Relevant hunts:** `suspicious-powershell`, `persistence`, `suspicious-process-execution`.  
**Allowed pivots:** `suspicious-process-execution`, `persistence-investigation`, `ioc-based-forensic-hunting`.

**Evidence interpretation requirements:** Preserve artifact-specific limitations; Amcache/Shimcache presence is not execution proof; network connection is not C2; archive creation is not exfiltration; remote authentication is not lateral movement; absence of evidence is not absence of activity.  
**Confidence criteria:** Corroborate suspicious script execution with at least one independent artifact family (process execution, network, file-system). Decoded command text is derived evidence; preserve encoded original and decoding method.  
**Evidence gaps:** No AMSI/transcript collection adapter; no live PowerShell collection; unknown timezone timestamps preserved as unknown.  
**Manual review requirements:** Significant conclusions (initial access, malicious execution, credential theft, lateral movement, exfiltration, attribution, impact, root cause) require analyst review and are never auto-confirmed.

**Resource budgets:** quick_triage `{'max_queries': 20, 'max_results': 100, 'max_seconds': 60, 'optional_steps': 'omitted_explicitly'}`; standard `{'max_queries': 60, 'max_results': 500, 'max_seconds': 300}`; comprehensive `{'max_queries': 200, 'max_results': 2000, 'max_seconds': 1800}`; targeted `{'max_queries': 40, 'max_results': 300, 'max_seconds': 180}`.  
**Stopping conditions:** PowerShell evidence/coverage, decoded content, alternatives and gaps documented.; Automated steps completed/reused or blocked with explicit reasons.; Script establishes persistence, delivers malware, accesses credentials or moves laterally.; Evidence shows encoded command with destructive/intrusion intent corroborated by independent sources.  
**Expected report sections:** `F01`–`F35` (canonical report schema selects relevant sections and preserves not-assessed/insufficient-evidence statuses).  
**Automation status retained:** `PARTIALLY_AUTOMATED` — no automatic promotion to full automation is claimed.
