# Playbook 04 — Ransomware Investigation

**Playbook ID:** `ransomware-investigation`  
**Automation status:** `PARTIALLY_AUTOMATED`  
**Category:** Impact and extortion  
**Orchestration metadata:** `playbooks/catalog.json` (step IDs, tool choices, conditions, queries and pivots).

> **Reasoning and timestamp guardrails:** Follow Phase 4E `RR-001`–`RR-024` and `TS-001`–`TS-014`. Alerts, suspicious artifacts and individual IOCs are not proof of compromise. Preserve raw timestamps and timezone/quality; unknown timezone must stay `timezone_unknown`. Never emit `confirmed_finding` from a single detection, artifact presence or IOC match. Manual recommendations are pending analyst work, not completed analysis.

## 1. Objectives and Activation Criteria

**Objectives**
- Identify encryption/note/deletion indicators and build a defensible timeline with strict impact language.
- Use validated EVTX/registry/filesystem/network adapters without executing payloads.
- Preserve evidence for containment/recovery decisions; document missing backup/shadow-copy sources.

**Activation criteria**
- Encrypted files, ransom note, disabled recovery or suspicious destructive activity is reported.
- Offline host artifacts/exports are available; containment is handled by incident command.
- No live remediation or deletion is performed during forensic analysis.

**Sample objective for routing validation:** Investigate suspected ransomware encryption, ransom notes and destructive activity on a Windows host

## 2. Required and Optional Evidence

**Required evidence classes**
- `mft` — NTFS $MFT file
- `evtx` — Windows Event Log (.evtx)

**Optional evidence classes**
- `recycle_bin` — Recycle Bin $I/$R artifact
- `system_hive` — SYSTEM registry hive
- `prefetch` — Prefetch file (*.pf)
- `amcache_hive` — Amcache.hve hive
- `pcap` — Network packet capture
- `disk_image` — Disk image
- `pe_file` — Portable executable/binary

## 3. Artifact Discovery and Evidence Availability Checks

- Verify evidence hashes; check whether encryption target paths and notes are registered.
- Check EVTX for service/process/log deletion and security log activity; record gaps.
- Determine whether disk image/memory evidence exists; note blocked direct image/memory automation.

The workflow engine classifies registered evidence using the catalog class definitions (`types`/name patterns), records present vs missing classes, and marks required steps with missing evidence `blocked` rather than fabricating results. It reuses existing finished runs/ingestions for the same evidence/tool/options instead of duplicating processing.

## 4. Validated Tool Selection and Execution Sequence

- `mft` — Filesystem metadata/timestamps: automated validated adapter `mftecmd` on evidence class `mft` (required).
- `evtx_parse` — Parse EVTX records: automated validated adapter `evtxecmd` on evidence class `evtx` (required).
- `evtx_detect` — Hayabusa detection pass: automated validated adapter `hayabusa` on evidence class `evtx` options `{"format": "jsonl"}` (required).
- `evtx_hunt` — Chainsaw hunt pass: automated validated adapter `chainsaw` on evidence class `evtx` (required).
- `recycle` — Recycle Bin metadata: automated validated adapter `rbcmd` on evidence class `recycle_bin` (optional). [condition: `evidence_present:recycle_bin`]
- `prefetch` — Prefetch execution evidence: automated validated adapter `pecmd` on evidence class `prefetch` (optional). [condition: `evidence_present:prefetch`]
- `strings_note` — Strings from suspect note/sample: automated validated adapter `strings` on evidence class `pe_file` options `{"min_length": 6}` (optional). [condition: `evidence_present:pe_file`]
- `q_detections` — Review destructive/impact detections: bounded query view `detections` limit 25 (optional). Detection rows are leads; verify actual encryption/deletion.
- `q_filesystem` — Review filesystem observations: bounded query view `filesystem` limit 25 (optional).
- `manual_disk` — Browse disk image/filesystem manually: **MANUAL_ONLY** recommendation `autopsy` (optional; pending analyst action, not automation). [condition: `evidence_present:disk_image`] Image ingest/mount is manual and approval-gated.
- `manual_timeline` — Review timeline visually: **MANUAL_ONLY** recommendation `timeline-explorer` (optional; pending analyst action, not automation). Use for visual sequencing; verify with raw records.

Automated steps use only processing-validated adapters (`scripts/execution/adapters.py`) and `fixture_validated` parser mappings (`scripts/parsers/registry.py`). Manual-only tools are never executed; unsupported/opaque outputs are not forced into event schemas.

## 5. Normalization and Query Procedures

Ingest only finished registered execution runs through `scripts/normalization/dfir_ingest.py` (or the workflow engine). Preserve raw output hashes, parser ID/version, ingestion ID, source locator and evidence IDs. Query through bounded views via `dfir_workflow.py query`/`source` or `dfir_ingest.py`: allowlisted views/fields, max 1,000 records per page, max 500 aggregation groups, source excerpt max 8,192 chars, no arbitrary SQL. Use `v_latest_records`/`timeline` to avoid double counting superseded ingestions. Treat `parsed_evidence` and `detection_result` separately; timestamps with unknown timezone remain null UTC with `timezone_quality=unknown`.

**Playbook query steps**
- `q_detections` — Review destructive/impact detections: balanced `query` on view `detections`, limit 25. Detection rows are leads; verify actual encryption/deletion.
- `q_filesystem` — Review filesystem observations: balanced `query` on view `filesystem`, limit 25.

## 6. Expected Forensic Observations

- Encryption/note/deletion indicators, execution evidence and recovery-configuration observations.
- Timeline boundaries and explicit uncertainty about unaffected/covered intervals.
- Clear separation of observed impact from attribution or intent.

## 7. Investigation Hypotheses and Decision Branches

**Hypotheses (initial status: `unverified_hypothesis`)**
- H: The observed file/note/recovery activity is consistent with ransomware-like encryption/destruction.
- H: The activity may reflect legitimate disk/backup administration or security tooling.
- H: Impact scope cannot be determined from available evidence.

**Decision branches / conditional handling**
- If no file/image evidence is available, limit to event/registry observations and request disk/image export.
- If ransom note or encrypted files present, pivot to timeline reconstruction and root-cause-analysis.
- If shadow-copy deletion detected only in logs, require independent corroboration before claiming intent.

Use `dfir_workflow.py hypothesis add/update` to track hypotheses and evidence references; do not store `confirmed_finding` without RR-004 corroboration.

## 8. Cross-Artifact Pivots and Corroboration Requirements

**Related playbook pivots**
- `timeline-reconstruction` — trigger: Encryption/deletion sequence needs ordering; Ransomware impact requires chronological reconstruction.
- `root-cause-analysis` — trigger: Initial access/root cause needs investigation; Impact is established; determine how execution occurred.
- `suspicious-process-execution` — trigger: Suspect encryptor execution needs validation; Identify process execution evidence.

**Corroboration requirements**
- Corroborate encryption impact with filesystem metadata and/or note artifacts; do not infer from a single alert.
- Corroborate execution with Prefetch/EVTX/Amcache where available; log gaps.

## 9. Alternative Explanations and False Positives

**Alternative explanations**
- Legitimate disk encryption/decommissioning/backup cleanup or admin script.
- Ransomware simulation or security testing by authorized personnel.
- File extension/rename anomalies from software installers or sync tools.

**False positives / benign lookalikes**
- vssadmin/backup deletion commands can be legitimate admin activity.
- File extension changes or high-volume writes can come from legitimate migration/sync.
- Detection alerts may fire on tool names without actual encryption impact.

## 10. Missing Evidence and Capability Limitations

- No disk image/memory processing adapter; no YARA; Plaso storage requires psort export.
- Backup/shadow-copy completeness is usually unavailable from offline host artifacts alone.

## 11. Manual GUI Investigation Recommendations

- **Autopsy (`autopsy`)** — MANUAL_ONLY; not completed analysis. Open: Open a disk image or case folder. Inspect filesystem tree, deleted files, keywords, timeline and ingest results; use Autopsy to visually triage and correlate, then confirm with raw artifacts/CLI outputs. Inspect: Inspect disk image for encrypted files, notes and deleted artifacts. Why/limits: GUI-only suite; no verified CLI processing capability CLI/programmatic alternative: Use The Sleuth Kit, MFTECmd, Plaso, EvtxECmd, RECmd/RegRipper for automated offline parsing; Autopsy manual when GUI ingest/timeline pivoting is useful.
- **FTK Imager (`ftk-imager`)** — MANUAL_ONLY; not completed analysis. Open: Open the disk image or its exported $MFT/$I/registry/EVTX files. Manually verify acquisition format/hash if imaging, browse filesystem and export artifacts; FTK is manual when GUI image mounting/browsing adds value. Inspect: Inspect image/exported filesystem if separate imaging/visual review is approved. Why/limits: GUI imaging/mounting; CLI command documentation missing; mount/write capability requires approval CLI/programmatic alternative: Use The Sleuth Kit read-only CLI, MFTECmd/RBCmd/OSFMount (mounting requires approval) for supported image parsing.
- **HxD (`hxd`)** — MANUAL_ONLY; not completed analysis. Open: Open a copy of the binary/file; inspect headers, structures, embedded strings and offsets. Manual because it edits bytes; do not save over original evidence. Inspect: Inspect copied ransom note/sample bytes. Why/limits: GUI hex editor; no verified CLI processing capability CLI/programmatic alternative: Use TrID, ExifTool, Strings, 7-Zip, hashdeep or Python read-only inspection for file identification/metadata; use HxD manual for byte-level editing/viewing (never edit originals).
- **Timeline Explorer (`timeline-explorer`)** — MANUAL_ONLY; not completed analysis. Open: Open generated CSV/JSON timelines (e.g., Hayabusa, EvtxECmd, MFTECmd, Plaso). Inspect time ordering, columns and filters; manual for visual pivot; record source files and filters. Inspect: Visual timeline review of normalized events. Why/limits: GUI CSV/timeline viewer; no verified CLI processing capability CLI/programmatic alternative: Use Plaso/log2timeline for timeline generation (adapter) and analyze CSV/JSON with scripts; manual for visual sorting/filtering.

## 12. Completion and Escalation Criteria

**Completion criteria**
- Impact observations, timeline bounds, evidence gaps and escalation decision documented.
- Automated steps completed/reused or blocked with reasons; hypotheses remain falsifiable.

**Escalation criteria**
- Evidence of active encryption, widespread destructive activity or backup destruction -> immediate escalation.
- Sensitive data exposure/extortion indicators -> involve incident command/legal per policy.

---

## 13. Phase 5D Investigation Intelligence Integration

**Initial investigative questions**
- What encryption, destruction, shadow-copy deletion or ransom-note indicators exist?
- What was the initial execution and persistence path, and did it succeed?
- Which hosts, accounts, shared paths and backups are in scope?

**Relevant entity types**
- host; user account; process; file; file hash; service

**Correlation and confidence requirements**
- Preserve independent tool outputs; classify same-event multi-tool detections as duplicate representation rather than independent corroboration.
- Require host-aware identity and shared attributes for links; record rationale, limitations and rule version on every correlation group.
- Keep direct_observation, derived_observation, tool_generated_detection and analyst_inference distinct; a detection alone never yields confirmed_finding.
- Independent corroboration requires distinct root evidence (not duplicate tools parsing the same source); preserve contradictory observations.
- Gap handling: Record unavailable, uncollected and unsupported evidence separately; never convert a gap into a negative finding.

**Stopping conditions**
- Impact indicators, initial access and persistence hypotheses are recorded with independent evidence and contradictions.
- Scope and unrecovered evidence gaps are documented; no containment action is proposed without approval.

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

**Objective:** Investigate suspected ransomware encryption, ransom notes and destructive activity on a Windows host

**Applicable evidence classes:** required `mft, evtx`; optional `recycle_bin, system_hive, prefetch, amcache_hive, pcap, disk_image, pe_file`.

**Automation-ready tools:** `mftecmd` (mft, required), `evtxecmd` (evtx, required), `hayabusa` (evtx, required), `chainsaw` (evtx, required), `rbcmd` (recycle_bin, optional), `pecmd` (prefetch, optional), `strings` (pe_file, optional). All applicable processing-validated tools are retained; overlapping tools are not silently replaced. Manual dependencies (pending analyst work, never automated): `autopsy`, `ftk-imager`, `hxd`, `timeline-explorer`.

**Execution dependencies:** ['validated offline evidence -> processing-validated adapter -> fixture-validated parser -> normalized DB -> intelligence index -> correlation/reconciliation -> report'].

**Investigation questions:**
- Are encryption/shadow-copy deletion/ransom notes evidenced?
- What recovery and integrity evidence exists?
- Are log clearing, audit policy changes or service tampering evidenced?
- Who performed the action and from what context?
- Are timestomping, secure deletion, log clearing or artifact deletion evidenced?
- Could normal administration/retention explain it?

**Correlation rules:** 5E-CR-001, 5E-CR-002, 5E-CR-003, 5E-CR-004, 5E-CR-005, 5E-CR-006, 5E-CR-007, 5E-CR-008, 5E-CR-009, 5E-CR-010, 5E-CR-011, 5E-CR-012, 5E-CR-013, 5E-CR-014.  
**Relevant hunts:** `ransomware-activity`, `anti-forensic-activity`, `event-log-tampering`.  
**Allowed pivots:** `timeline-reconstruction`, `root-cause-analysis`, `suspicious-process-execution`.

**Evidence interpretation requirements:** Preserve artifact-specific limitations; Amcache/Shimcache presence is not execution proof; network connection is not C2; archive creation is not exfiltration; remote authentication is not lateral movement; absence of evidence is not absence of activity.  
**Confidence criteria:** Corroborate encryption impact with filesystem metadata and/or note artifacts; do not infer from a single alert. Corroborate execution with Prefetch/EVTX/Amcache where available; log gaps.  
**Evidence gaps:** No YARA/live endpoint scanning; offline disk/memory processing uses validated adapters; Plaso storage requires psort export for parsing.  
**Manual review requirements:** Significant conclusions (initial access, malicious execution, credential theft, lateral movement, exfiltration, attribution, impact, root cause) require analyst review and are never auto-confirmed.

**Resource budgets:** quick_triage `{'max_queries': 20, 'max_results': 100, 'max_seconds': 60, 'optional_steps': 'omitted_explicitly'}`; standard `{'max_queries': 60, 'max_results': 500, 'max_seconds': 300}`; comprehensive `{'max_queries': 200, 'max_results': 2000, 'max_seconds': 1800}`; targeted `{'max_queries': 40, 'max_results': 300, 'max_seconds': 180}`.  
**Stopping conditions:** Impact observations, timeline bounds, evidence gaps and escalation decision documented.; Automated steps completed/reused or blocked with reasons; hypotheses remain falsifiable.; Evidence of active encryption, widespread destructive activity or backup destruction -> immediate escalation.; Sensitive data exposure/extortion indicators -> involve incident command/legal per policy.  
**Expected report sections:** `F01`–`F35` (canonical report schema selects relevant sections and preserves not-assessed/insufficient-evidence statuses).  
**Automation status retained:** `PARTIALLY_AUTOMATED` — no automatic promotion to full automation is claimed.
