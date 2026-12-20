---
name: windows-dfir
description: "Windows DFIR: artifacts, tool selection, timelines, reports."
version: 1.1.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [windows, dfir, forensics, incident-response, artifacts, timeline]
---

# Windows DFIR (Hermes hub skill)

Thin hub for Windows DFIR on `D:\DFIR-Tools`. It plans investigations, selects tools by artifact, routes to supporting skills, and specifies evidence handling, correlation and reporting. **It does not execute commands** — all Windows execution goes through `dfir-pc` over SSH.

## When to Use

Load this skill when the user asks to investigate, triage, reconstruct, correlate or report on Windows evidence: disk images, $MFT/USN, registry hives, Prefetch/Amcache/Shimcache/SRUM/LNK/JumpList, Windows Event Logs, browser profiles, memory dumps, PCAP/network logs, email/documents, or cloud logs from a Windows host.

Do **not** use for: pure malware reverse engineering (use `malware-analysis` / `reverse-engineering` / `ida-reverse`), exploitation, or simple SSH/file ops without forensic intent (use `dfir-pc`).

## Boundaries and Routing

| Task | Primary skill | Notes |
|---|---|---|
| Any Windows command, file transfer, hash, remote execution | `dfir-pc` | Transport, quoting, approvals |
| Windows DFIR planning, artifact selection, timeline, correlation, reports | `windows-dfir` | Reference-driven thin hub |
| Generic DFIR methodology | `digital-forensics` | Scope/evidence principles |
| Detection rules, hunting hypotheses, Sigma | `threat-hunting` | Rule/hypothesis side |
| Public IOC enrichment/corroboration | `threat-intelligence` | Lead/corroborated/confirmed |
| Phishing email/header review | `email-security` | Combine with document references |
| Sample static/dynamic analysis | `malware-analysis` | Qualified: `reverse-skill-router/malware-analysis` |
| Binary reverse engineering | `reverse-engineering`, `ida-reverse`, `ghidra-reverse`, `radare2` | Use `reverse-skill-router/ida-reverse` when needed |
| Generic report export | `docs-generator` | Use with DFIR report contract |

Do not duplicate commands from `dfir-pc`: load it for execution. Keep this skill's boundaries strict to avoid triggering offensive/RE skills on forensic evidence.

## Hard Rules (non-negotiable)

1. **Read-only evidence.** Never modify original evidence. Work on copies; preserve path, ACL, timestamps where feasible. Do not mount images, run acquisition, scan live systems or access cloud APIs unless the user explicitly authorizes that action and `dfir-pc` approval rules are satisfied.
2. **Offline first.** If an image, hive, EVTX export, memory dump, PCAP, browser profile copy or cloud log export exists, analyze that — do not propose live collection.
3. **No fabricated commands or capabilities.** Tool cards (Phase 4D) under `references/tools/<category>/<Tool>.md` record installed help and verification level. If an invocation is not verified in its card, verify safely with installed help and record it; never invent flags or assume online docs match the installed version.
4. **Hash and register evidence before analysis.** Record SHA256, source, acquisition time/method, storage location and case ID. Follow `references/evidence-handling.md`.
5. **Provenance and evidence status.** Label every statement: `raw_evidence`, `parsed_evidence`, `detection_result`, `analyst_observation`, `inference`, `confirmed_finding`, `unverified_hypothesis`. Confirmations require corroboration across at least two independent artifacts or a validated tool result.
6. **No global changes.** Do not install tools, modify PATH/registry/services, disable security controls, or alter existing skills without explicit approval.
7. **Progressive disclosure.** Load SKILL.md first, then only the reference needed for the current step. Do not load all files at once. Tool/artifact/playbook content lives in reference files, not here.
8. **Validation labels are evidence-bound.** Require retained passing runtime output for `fixture_validated`/processing claims; constructed selftests never promote status. Direct CLI success is not adapter validation: require a completed `dfir_exec` run plus parser ingestion. Allowlist a nonzero success code only when upstream intentionally emits valid structured output (OLEDump `-j` exit 1) and parsing independently validates it.
9. **Exclusions and skip claims are explicit and reversible.** Retain excluded tools historically, mark user decisions `USER_EXCLUDED` rather than `MANUAL_ONLY`, remove them from active routing, back up state, and verify selection/execution filters. Treat `skipped_unsupported` caused by routing, adapter or parser gaps as an integration gap; inspect the catalog and installed help before deferring.
10. **Close from current state, not intended mutations.** Read the actual target before repairing a failed edit; verify artifact index, cards, routing, parser/adapter registries and matrices agree. Preserve an earlier failing run as defect evidence, but label the accepted rerun separately so historical failures cannot be mistaken for final status. A manifest records exact bytes: exclude the manifest itself from its entries, and after any later edit (including final report/progress/demo changes) regenerate and re-verify it and update reports/matrices from the final accepted run. Close case-local SQLite/API handles before temporary-directory cleanup; Windows locks open handles and makes rmtree/TemporaryDirectory cleanup fail.

## Core Workflow (summary)

1. **Intake/scope** — case ID, authorization, evidence list, time window, offline vs live, stop conditions.
2. **Preserve/register** — hash evidence, create isolated workspace, record manifest/chain of custody with `scripts/case-management/dfir_case.py`.
3. **Plan by artifact/playbook** — identify evidence type(s), load `references/playbook-index.md` / choose a playbook (`dfir_workflow.py select --objective` or `--playbook`), and use `references/artifact-index.md`/`references/tool-index.md` for primary + corroboration tools.
4. **Execute via workflow/safe runner** — use `scripts/workflow/dfir_workflow.py` or `scripts/execution/dfir_exec.py` (`dfir_remote.py`) only with processing-validated adapters and verified commands; manual-only tools are rejected (`MANUAL_ONLY`) and remain `references/manual-only-tools.md` recommendations; reuse existing runs/ingestions to avoid duplicate processing. Raw `dfir-pc` only outside the runner, following its safety/approval rules.
5. **Parse/normalize** — retain/hash raw output; ingest only finished registered runs via `scripts/normalization/dfir_ingest.py` and the explicit parser registry. Use `references/normalization.md`; after Phase 5C.2 the registry has 35 tools: 34 `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque` (RLA); Plaso `psort` JSONL output is parsed while raw `.plaso` storage remains opaque. Never claim fixture validation from local selftests.
6. **Timeline** — normalize to UTC while preserving source timezone; order events; mark conflicts/uncertainty.
7. **Correlate/validate** — hostname, SID/user, PID/GUID, path, hash, IP/domain; distinguish detections from confirmed findings; document false positives and alternative explanations.
8. **Report** — use `templates/`/report contract; include findings with Evidence→Finding→Path traceability, limitations and next steps.
9. **Closure** — rerun structural/knowledge/routing checks and every earlier Windows regression suite affected by the final scripts, using a fresh isolated deployment rather than a stale remote copy. Regenerate matrices from accepted results, generate the file manifest last, then programmatically verify every recorded hash/size and explicitly report unresolved inconsistencies.

## Foundational References (load as needed)

| File | Load when |
|---|---|
| `references/architecture.md`, `references/workspace-first-architecture.md`, `references/workspace-engine.md` | Components; Phase 5 workspace-first audit/design and Phase 5B/5C implementation |
| `references/skill-routing.md` | Skill routing/approvals |
| `references/tool-index.md` | Tool by artifact/category, readiness, card link |
| `references/tool-selection.md` | Overlap choices, output/provenance rules |
| `references/artifact-index.md` | Artifact knowledge card, primary/alternative tools, gaps |
| `references/knowledge-index.md` | Phase 4E knowledge entry point |
| `references/question-artifact-map.md` | Question → artifacts → tools |
| `references/application-index.md` | Third-party app cards/version caveats |
| `references/windows-internals-normal-behavior.md` | Baseline internals and exceptions |
| `references/attacker-behavior-evidence.md` | ATT&CK-aligned artifact evidence |
| `references/memory-network-forensics.md` | Offline/live methodology, visibility |
| `references/forensic-reasoning.md` | Claim ladder, independence, confidence, gaps |
| `references/evidence-interpretation.md` | What artifacts can/cannot prove |
| `references/correlation.md` | Phase 4I correlation engine, entity/evidence independence, timeline, limits |
| `references/phase5d-intelligence.md` | Phase 5D intelligence engine: search, timeline, correlation, entities, hypotheses/hunts, benchmarks |
| `references/phase5e-intelligence.md` | Phase 5E scalable streaming correlation, rules, reconciliation, cross-host, attack chain, adaptive lifecycle |
| `references/phase5f-reporting.md` | Phase 5F unified reports/verifier, reasoning, orchestration, hardening, CLI |
| `references/reporting.md` | Phase 4I findings/promotion rules, report generator, verification |
| `references/benchmarking.md` | Phase 4J datasets, blind scoring, security and scale benchmark limits |
| `references/source-registry.md` | Source dates, versions, limitations |
| `references/playbook-index.md` | 26 playbooks, status/selection (Phase 5D reconciled) |
| `references/evidence-handling.md` | Preservation/hash/provenance rules |
| `references/investigation-lifecycle.md` | Lifecycle and stop/approval gates |
| `references/implementation-status.md` | What exists through Phase 5F (Phase 5C.2 87/87 retained) |
| `references/execution-framework.md` | Runner, job lifecycle, adapters, limits |
| `references/manual-only-tools.md` | 27 MANUAL_ONLY tools/alternatives |
| `references/output-parsing-normalization.md` | Parsing gates, timestamp/provenance rules |
| `references/normalization.md` | Parser registry, SQLite store, limits |
| `references/case-management.md` | Case/evidence script and recovery |
| `references/tools/README.md` | Tool card index (load one card on demand) |
| `schemas/contracts.md` | Contracts and component status |
| `tests/README.md` | Validation and routing dry runs |

## Reporting and Finding Requirements

Phase 4I reports distinguish scope, evidence, tools/versions, timeline, findings, IOCs, limitations and next steps; `report-verify` checks accuracy. Findings need evidence refs, alternatives, gaps and explicit promotion criteria; a single detection/artifact/IOC is never a confirmed finding. See `references/reporting.md`.

## Known Limitations and Open Conflicts

- Skill-name conflicts: bare `malware-analysis`/`ida-reverse` ambiguous (use `reverse-skill-router/...`).
- Blockers: AppCompatProcessor legacy-blocked; Registry Hunter staged; Zodiarc untested; Zui deferred. Never reclassify without validation.
- `D:\DFIR-Tools\TOOL-INVENTORY.json` is the authoritative path source.

## Current Implementation Status (Phase 5E/5F)

Phase 4F–4J (including Phase 4G parser normalization) and 5B–5D retained. **WELA is USER_EXCLUDED.** Tool baseline unchanged: 108 historical / 8 user-excluded / 100 active; 35 processing-validated adapters; 35 parsers (34 `fixture_validated`, 1 opaque RLA); 27 manual-only.

**Phase 5E adds** SQL-streaming correlation with bounded memory/incremental refresh (`scripts/intelligence/scalable.py`), 14-rule registry (`rules.py`), multi-tool reconciliation (`reconcile.py`), cross-host investigation (`crosshost.py`), attack-chain reconstruction (`attackchain.py`), 23 hunts and adaptive lifecycle (`scripts/investigation/lifecycle.py`). All 26 playbooks reconciled (7/17/2/0 statuses retained). Local: selftest 61/61, incremental 13/13; Windows runtime and benchmarks validated; sidecar schema `5E.1`; existing case data compatible. See `references/phase5e-intelligence.md`.

**Phase 5F adds** unified evidence-linked reporting/verification (`scripts/reporting/unified.py`, `verify.py`; 5 report types; 35-section full technical report; revisions/state audit; redacted copies), analyst reasoning (`scripts/investigation/reasoning.py`; 14 questions; optional unreviewed model hook), playbook orchestration profiles (`scripts/investigation/orchestration.py`; 26 playbooks carry `phase5f` metadata; no manual/excluded selection), and scale hardening (bulk index, row-digest mixed append/modify rebuild, bounded pathological groups). Local selftest 60/60; schema `schemas/phase5f-report.schema.json`; CLI `scripts/reporting/dfir_phase5f.py`. See `references/phase5f-reporting.md`.
