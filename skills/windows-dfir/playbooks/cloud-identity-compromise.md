# Playbook 22 — Cloud Identity Compromise

**Playbook ID:** `cloud-identity-compromise`  
**Automation status:** `ROUTING_VALIDATED`  
**Category:** Cloud and SaaS  
**Orchestration metadata:** `playbooks/catalog.json` (step IDs, tool choices, conditions, queries and pivots).

> **Reasoning and timestamp guardrails:** Follow Phase 4E `RR-001`–`RR-024` and `TS-001`–`TS-014`. Alerts, suspicious artifacts and individual IOCs are not proof of compromise. Preserve raw timestamps and timezone/quality; unknown timezone must stay `timezone_unknown`. Never emit `confirmed_finding` from a single detection, artifact presence or IOC match. Manual recommendations are pending analyst work, not completed analysis.

## 1. Objectives and Activation Criteria

**Objectives**
- Plan an offline review of cloud identity/audit logs and distinguish console/API activity from compromise.
- Document that no cloud provider API/Senrigan/Suzaku/Hawk adapter is processing-validated.
- Avoid live cloud queries/credential use and offensive cloud-k8s skill.

**Activation criteria**
- A cloud identity/principal compromise is suspected and logs are in scope.
- Offline CloudTrail/Entra/Azure/IAM/sign-in exports are registered (cloud_export).
- Authorization covers tenant/account log review; no live credentials.

**Sample objective for routing validation:** Investigate suspected cloud identity compromise using CloudTrail, Entra/Azure and IAM change logs

## 2. Required and Optional Evidence

**Required evidence classes**
- `cloud_export` — Cloud/M365 export (JSON/CSV/log)

**Optional evidence classes**
- `browser_profile` — Browser profile SQLite database
- `pcap` — Network packet capture

## 3. Artifact Discovery and Evidence Availability Checks

- Verify export provenance/hash/time range/account identifiers.
- Check coverage of authentication, control-plane, IAM and data-access logs.
- Confirm no live cloud API connector or credentials are available/authorized.

The workflow engine classifies registered evidence using the catalog class definitions (`types`/name patterns), records present vs missing classes, and marks required steps with missing evidence `blocked` rather than fabricating results. It reuses existing finished runs/ingestions for the same evidence/tool/options instead of duplicating processing.

## 4. Validated Tool Selection and Execution Sequence

- `cloud_api` — Automated cloud log/API processing: **BLOCKED** capability — `NO_CLOUD_ADAPTER`. No processing-validated CloudTrail/Entra/Azure/Senrigan/Suzaku/Hawk adapter exists; use authorized offline exports and manual review. (required).
- `export_strings` — Inspect exported cloud log text for selected indicators: automated validated adapter `strings` on evidence class `cloud_export` options `{"min_length": 6}` (optional). [condition: `evidence_present:cloud_export`]
- `export_grep` — Search export for suspicious API pattern: automated validated adapter `ripgrep` on evidence class `cloud_export` options `{"pattern": "CreateAccessKey"}` (optional). [condition: `evidence_present:cloud_export`]
- `q_latest` — Review any normalized host/network context: bounded query view `latest` limit 20 (optional).
- `manual_export` — Manual offline export review: **MANUAL_ONLY** recommendation `db-browser-for-sqlite` (optional; pending analyst action, not automation). [condition: `evidence_present:cloud_export`] If export is SQLite, inspect read-only; otherwise analyze authorized CSV/JSON exports.
- `manual_decode` — Decode copied log snippets: **MANUAL_ONLY** recommendation `cyberchef` (optional; pending analyst action, not automation). Use copies; preserve original export.

Automated steps use only processing-validated adapters (`scripts/execution/adapters.py`) and `fixture_validated` parser mappings (`scripts/parsers/registry.py`). Manual-only tools are never executed; unsupported/opaque outputs are not forced into event schemas.

## 5. Normalization and Query Procedures

Ingest only finished registered execution runs through `scripts/normalization/dfir_ingest.py` (or the workflow engine). Preserve raw output hashes, parser ID/version, ingestion ID, source locator and evidence IDs. Query through bounded views via `dfir_workflow.py query`/`source` or `dfir_ingest.py`: allowlisted views/fields, max 1,000 records per page, max 500 aggregation groups, source excerpt max 8,192 chars, no arbitrary SQL. Use `v_latest_records`/`timeline` to avoid double counting superseded ingestions. Treat `parsed_evidence` and `detection_result` separately; timestamps with unknown timezone remain null UTC with `timezone_quality=unknown`.

**Playbook query steps**
- `q_latest` — Review any normalized host/network context: balanced `query` on view `latest`, limit 20.

## 6. Expected Forensic Observations

- Export inventory/format and manual observations only.
- Explicit blocked automated status and no live API claims.
- Principal/IP/time/API-operation hypotheses with uncertainty.

## 7. Investigation Hypotheses and Decision Branches

**Hypotheses (initial status: `unverified_hypothesis`)**
- H: Exported cloud logs may show suspicious identity/API/IAM activity, requiring context/independent corroboration.
- H: Activity reflects automation/(CI/CD)/admin tooling in expected location/time.
- H: Log gaps preclude assessment.

**Decision branches / conditional handling**
- If export incomplete, mark blocked/partial and request scoped logs.
- If suspicious principal/API activity found, pivot to broader identity/endpoint review.
- If only authentication logs exist, do not claim data access.

Use `dfir_workflow.py hypothesis add/update` to track hypotheses and evidence references; do not store `confirmed_finding` without RR-004 corroboration.

## 8. Cross-Artifact Pivots and Corroboration Requirements

**Related playbook pivots**
- `microsoft-365-compromise` — trigger: SaaS identity evidence needs review; Correlate tenant identity activity.
- `data-exfiltration-investigation` — trigger: Cloud data access/transfer suspected; Evaluate storage/data transfer channels.
- `initial-incident-triage` — trigger: Need broad incident framing; Assess host/endpoint implications.

**Corroboration requirements**
- Cloud compromise claims require control-plane/identity/data-access corroboration and context; a single API event is not proof.
- Do not use offensive cloud methodology as defensive evidence.

## 9. Alternative Explanations and False Positives

**Alternative explanations**
- CI/CD/service accounts, IaC automation, admin scripts, security scanners.
- Unexpected travel/VPN/IP or delegated access.
- Log ingestion delay/field schema differences.

**False positives / benign lookalikes**
- Automation and security tooling create privileged API calls.
- Console sign-ins from new IPs can be legitimate.
- Missing CloudTrail/Entra logs or time skew can mislead.

## 10. Missing Evidence and Capability Limitations

- No cloud adapter/API access/credentials; Senrigan unhealthy; cloud-k8s offensive skill must not be used for DFIR.
- Offline exports may be incomplete; no live cloud collection.
- `cloud_api` is explicitly blocked: `NO_CLOUD_ADAPTER` — No processing-validated CloudTrail/Entra/Azure/Senrigan/Suzaku/Hawk adapter exists; use authorized offline exports and manual review.

## 11. Manual GUI Investigation Recommendations

- **DB Browser for SQLite (`db-browser-for-sqlite`)** — MANUAL_ONLY; not completed analysis. Open: Open a copied SQLite database (with WAL/SHM). Inspect tables, schema, timestamps and records; never modify original. Manual when interactive SQL/table exploration is needed. Inspect: Inspect authorized offline SQLite export read-only. Why/limits: GUI SQLite browser/editor; no verified CLI processing capability CLI/programmatic alternative: Use Hindsight/SQLECmd for supported browser/application schemas; use read-only SQLite queries via Python sqlite3 on copies; manual for schema browsing.
- **CyberChef (`cyberchef`)** — MANUAL_ONLY; not completed analysis. Open: Paste/load copied data and apply decoding, parsing, hashing or regex recipes. Manual because operations are interactive and can transform data; record recipe and input hash. Inspect: Decode copied token/log fragments. Why/limits: GUI interactive data transformation; no verified CLI processing capability CLI/programmatic alternative: Use hashdeep, ExifTool, TrID, Strings, 7-Zip, oletools/PDFiD adapters for deterministic file processing; manual CyberChef for ad-hoc decoding/transforms.
- **HxD (`hxd`)** — MANUAL_ONLY; not completed analysis. Open: Open a copy of the binary/file; inspect headers, structures, embedded strings and offsets. Manual because it edits bytes; do not save over original evidence. Inspect: Inspect raw export fragments if needed. Why/limits: GUI hex editor; no verified CLI processing capability CLI/programmatic alternative: Use TrID, ExifTool, Strings, 7-Zip, hashdeep or Python read-only inspection for file identification/metadata; use HxD manual for byte-level editing/viewing (never edit originals).

## 12. Completion and Escalation Criteria

**Completion criteria**
- Blocked automated status, export gaps and manual next steps documented.
- No claim beyond reviewed exported evidence.

**Escalation criteria**
- Corroborated unauthorized cloud principal/API/IAM access or data access.
- Active attacker access or sensitive data impact -> escalate per cloud incident policy.

---

## 13. Phase 5D Investigation Intelligence Integration

**Initial investigative questions**
- Which offline identity/cloud logs are registered and what time range do they cover?
- What authentication, token, role or resource anomalies are evidenced?
- Which cloud telemetry is unavailable and limits scope?

**Relevant entity types**
- user account; IP address; URL; domain; logon session

**Correlation and confidence requirements**
- Preserve independent tool outputs; classify same-event multi-tool detections as duplicate representation rather than independent corroboration.
- Require host-aware identity and shared attributes for links; record rationale, limitations and rule version on every correlation group.
- Keep direct_observation, derived_observation, tool_generated_detection and analyst_inference distinct; a detection alone never yields confirmed_finding.
- Independent corroboration requires distinct root evidence (not duplicate tools parsing the same source); preserve contradictory observations.
- Gap handling: Record unavailable, uncollected and unsupported evidence separately; never convert a gap into a negative finding.

**Stopping conditions**
- Conclusions remain bounded to offline logs; no live cloud/API access is attempted.
- Unavailable cloud evidence is recorded and next data requests listed.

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

**Objective:** Investigate suspected cloud identity compromise using CloudTrail, Entra/Azure and IAM change logs

**Applicable evidence classes:** required `cloud_export`; optional `browser_profile, pcap`.

**Automation-ready tools:** `strings` (cloud_export, optional), `ripgrep` (cloud_export, optional). All applicable processing-validated tools are retained; overlapping tools are not silently replaced. Manual dependencies (pending analyst work, never automated): `db-browser-for-sqlite`, `cyberchef`, `hxd`.

**Execution dependencies:** ['validated offline evidence -> processing-validated adapter -> fixture-validated parser -> normalized DB -> intelligence index -> correlation/reconciliation -> report'].

**Investigation questions:**
- Which network connections are recorded and what payload/content evidence is missing?
- Which logging, service or execution-proxy changes are recorded?
- Which web requests/processes indicate compromise or exploitation?
- Is a web shell consistent across logs and filesystem?

**Correlation rules:** 5E-CR-001, 5E-CR-002, 5E-CR-003, 5E-CR-004, 5E-CR-005, 5E-CR-006, 5E-CR-007, 5E-CR-008, 5E-CR-009, 5E-CR-010, 5E-CR-011, 5E-CR-012, 5E-CR-013, 5E-CR-014.  
**Relevant hunts:** `web-server-compromise`, `command-and-control`, `defense-evasion`.  
**Allowed pivots:** `microsoft-365-compromise`, `data-exfiltration-investigation`, `initial-incident-triage`.

**Evidence interpretation requirements:** Preserve artifact-specific limitations; Amcache/Shimcache presence is not execution proof; network connection is not C2; archive creation is not exfiltration; remote authentication is not lateral movement; absence of evidence is not absence of activity.  
**Confidence criteria:** Cloud compromise claims require control-plane/identity/data-access corroboration and context; a single API event is not proof. Do not use offensive cloud methodology as defensive evidence.  
**Evidence gaps:** No cloud adapter/API access/credentials; offline exports only; no live cloud collection. Offline exports may be incomplete; cloud-k8s offensive skill must not be used for DFIR.  
**Manual review requirements:** Significant conclusions (initial access, malicious execution, credential theft, lateral movement, exfiltration, attribution, impact, root cause) require analyst review and are never auto-confirmed.

**Resource budgets:** quick_triage `{'max_queries': 20, 'max_results': 100, 'max_seconds': 60, 'optional_steps': 'omitted_explicitly'}`; standard `{'max_queries': 60, 'max_results': 500, 'max_seconds': 300}`; comprehensive `{'max_queries': 200, 'max_results': 2000, 'max_seconds': 1800}`; targeted `{'max_queries': 40, 'max_results': 300, 'max_seconds': 180}`.  
**Stopping conditions:** Blocked automated status, export gaps and manual next steps documented.; No claim beyond reviewed exported evidence.; Corroborated unauthorized cloud principal/API/IAM access or data access.; Active attacker access or sensitive data impact -> escalate per cloud incident policy.  
**Expected report sections:** `F01`–`F35` (canonical report schema selects relevant sections and preserves not-assessed/insufficient-evidence statuses).  
**Automation status retained:** `ROUTING_VALIDATED` — no automatic promotion to full automation is claimed.
