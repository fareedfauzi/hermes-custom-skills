# Investigation Lifecycle (Windows DFIR)

Phase 5D implementation: persistent state v2, hypotheses, hunts, pivots, contradictions, evidence gaps and stop decisions are implemented in `scripts/investigation/`; indexed search, unified timeline, entities and evidence-root correlation in `scripts/intelligence/`. See `references/phase5d-intelligence.md`.

## 0. Intake and authorization

- Identify requester, case ID (unique), purpose, time window, hosts, evidence available, offline vs live.
- Confirm authorization and scope in the case record. For offensive or external actions, stop — this skill is for defensive forensics only.
- Ask: what question must the investigation answer? Define falsifiable hypotheses and stop conditions.

## 1. Evidence inventory and preservation

- List available evidence; record path, size, SHA256, timestamps, acquisition source, chain-of-custody notes.
- Register evidence before analysis. Do not mount or collect live unless authorized.
- Confirm free space/workspace location; keep originals untouched; create case workspace per `schemas/contracts.md` §1 with `scripts/case-management/dfir_case.py`.

## 2. Artifact-driven planning

- Map each evidence item to artifact(s) using `references/artifact-index.md`.
- Select primary tool via `references/tool-index.md` and `references/skill-routing.md`; note readiness/privileges/dependency gaps.
- Remember: tool reference cards record installed help syntax and verification level; if a card marks a command unverified or you need another option, verify actual CLI usage on the workstation (`--help`) and record it; never guess flags. Check manual-only classification (`references/manual-only-tools.md`); manual-only tools are not automated — recommend alternatives or label manual work separately.
- Under the comprehensive investigation profile, run every applicable processing-validated tool; overlapping tools are not interchangeable alternatives and each retains independent raw/normalized outputs. Use the playbook catalog for artifact routing.

## 3. Execution (via dfir-pc)

- Load `dfir-pc` for SSH/execution safety. Prefer an allowlisted adapter through `scripts/execution/dfir_exec.py`/`dfir_remote.py` (see `execution-framework.md`); it verifies evidence, isolates outputs and registers provenance. Use uploaded `.ps1` files for complex commands outside the runner (per dfir-pc quoting rules).
- Capture command, tool version, host/user, start/end time, exit code, stdout/stderr paths, input and output hashes.
- Enforce timeouts; use runner job lifecycle, slots, cancel/recover/retry and the job contract (§2); no destructive ops or live/elevation actions without explicit recorded approval.
- If a tool is GUI-only, adapter-less, or untested over SSH, mark `INSTALLED_NOT_GUI_TESTED` / manual action; do not claim success from file presence.

## 4. Parsing and normalization

- Preserve raw outputs untouched in `output/tool/`; write parsed records under `parsed/` with pointer to raw output.
- Normalize fields (timestamps UTC + source time, hostname, SID/user, PID/GUID, path, hash, IP/domain) using contracts §3.
- Normalize all outputs to a common record shape; retain tool-specific extras in `attributes`. Do not drop raw values.

## 5. Timeline reconstruction

- Merge normalized records; preserve provenance, timestamp semantics, timezone quality and uncertainty. Phase 5D provides the bounded/keyset unified timeline in `scripts/intelligence/`.
- Mark gaps, clock skew/uncertainty, and timezone assumptions; untimed records remain explicit uncertainty.
- Validate ordering against anchor events (logon sessions, process start, file writes); temporal proximity alone is not causation.

## 6. Correlation and validation

- Correlate across artifacts via host, user/SID, process GUID/PID, path, hash, IP/domain, time proximity. Phase 5D correlation groups preserve evidence-root independence: duplicate tools on the same evidence are not independent corroboration.
- Distinguish `detection_result` from `confirmed_finding`. Require independent corroboration for confirmation; record alternative explanations and false-positive assessment.
- Document contradictions and unresolved evidence rather than forcing a narrative; preserve competing records and mark gaps `negative_proof=false`.
- Record hypotheses, support, gaps, pivots, checkpoints and stopping decisions in state v2; never auto-confirm a finding or expose private chain-of-thought.

## 7. Findings and reporting

- Each finding: ID, title, status, severity, confidence, description, evidence references (raw hash + raw output + parsed record), supporting timeline entries, impacted assets/identities, gaps/limitations, recommended actions.
- Report structure follows `templates/` (placeholder) and `schemas/contracts.md` §6; use `docs-generator` for final formatting if desired.
- Include scope, methodology, tools/versions, evidence manifest summary, timeline highlights, findings, IOCs, limitations, next steps.

## Gates and stop conditions

- Stop if evidence hash mismatch, missing authorization, unclear scope, risk of modifying evidence, or required elevation/collection approval not granted.
- Never claim a finding is confirmed from a single detection hit or file presence.
- Never process real evidence during validation/routing dry runs.

## Lifecycle contracts

Case/evidence §1 · execution/job §2 · parsing/normalization §3 · timeline §4 · correlation §5 · findings/reporting §6 — see `schemas/contracts.md`.
