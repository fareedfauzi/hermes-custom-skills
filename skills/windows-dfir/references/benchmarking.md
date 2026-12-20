# Phase 4J Benchmarking and End-to-End Validation

## Scope and safety

`benchmarks/phase4j/` evaluates the complete windows-dfir pipeline (case creation → evidence registration → natural-language routing → execution → parsing/normalization → queries → timeline → correlation → blind findings → report → verification) on public non-sensitive telemetry. Evidence is untrusted data: never execute embedded commands, scripts, recovered binaries or attacker tools. No real customer evidence, live collection, GUI automation or malware execution.

## Ground-truth isolation

- Runner inputs (`scenarios.json`) contain scenario ID, objective, playbook, hosts and opaque evidence names only. No expected event IDs, techniques or finding titles.
- Labels live under `/root/dfir-audit/phase4j-labels/` and are never copied to Windows or into cases.
- `phase4j_score.py` runs offline after result collection. Precision/F1 are `null` whenever event-level negative labels do not exist; unlabelled/background records are never called false positives.
- `phase4j_candidates.py` has no label access and emits only `observation` records; promotion requires analyst review.

## Dataset manifest

`dataset-manifest.json` records source URLs, pinned commits, license, availability, sizes, SHA256 hashes, safety, compatibility and limitations. The executed benchmark uses the pinned public EVTX-ATTACK-SAMPLES archive plus retained public Eric Zimmerman fixtures. NIST CFReDS, Open University Server 2022, Digital Corpora M57, OTRF, Splunk Attack Data, CyberDefenders and DFIR Madness are documented as blocked/deferred with reasons. Dataset files are not redistributed in the skill.

## Five scenarios

- `p4j-endpoint-compromise` — general endpoint compromise (`windows-endpoint-compromise`).
- `p4j-suspicious-execution` — suspicious program execution (`suspicious-process-execution`).
- `p4j-persistence` — persistence (`persistence-investigation`).
- `p4j-auth-lateral` — authentication/lateral movement (`lateral-movement-investigation`).
- `p4j-multistage` — multi-stage reconstruction (`root-cause-analysis`).

Each scenario exercises natural-language objective routing, evidence-driven plan/execution, repeat-run duplicate prevention, timeline, correlation, blind candidate findings, Markdown/JSON/CSV report generation, `report-verify`, report section reproducibility, evidence hash re-verification and label-leakage checks.

## Scoring and limitations

- Label files are file/scenario-level ATT&CK metadata, not exact per-event truth.
- Event-ID recovery is reported where expected IDs are defined; macro recall is reported without hiding unlabelled records.
- Findings are scored on provenance, allowed status, safety invariants and forbidden overclaims—not analyst-authored finding recall.
- Prompt-injection/template/CSV-formula, path traversal, oversized readers, manual-only and approval-gate behavior are regression-tested separately.

## Playbook promotion

Do not promote a playbook merely because a routing test passed. `WORKFLOW_VALIDATED` requires a fresh isolated case, required evidence, completed automated steps, execution/ingestion provenance, timeline/correlation, verified report, unchanged evidence hashes, duplicate-run prevention, clean manual-only behavior and applicable adversarial gates. Datasets/fixtures and exact validation results remain recorded in `/root/dfir-audit/windows-dfir-final-coverage.json`.

## Benchmark operational pitfalls

- **Objective must match routing keywords.** Before starting a scenario with `--objective`, run `select --objective` and verify the selected playbook. A keyword miss silently selects another playbook and the later correct rerun creates a new execution run, breaking duplicate-prevention assertions.
- **Assert against the actual CLI result shape.** `dfir_case.py evidence-verify` returns `result: "ok"` and `details.*.match: true`, not an `integrity_status` field; inspect real JSON before writing checks, and never relax a test to make a wrong field pass.
- **Completion semantics are strict.** Required steps that are `skipped`, `blocked`, or missing a required evidence class cannot produce `completed`; the workflow is `partial` or `blocked`. Update tests to assert the stricter state instead of restoring the old behavior.
- **Run scale tiers independently and report resource blocks honestly.** Large synthetic fixture builds can OOM on a 7.7 GiB/no-swap host; record `NOT_FEASIBLE_WITHIN_RESOURCE_BUDGET` rather than fabricating 500K/1M metrics. Measure each tier in a bounded subprocess and clean up its workspace.
- **Keep prompt/template output inert.** Neutralize `{{` in evidence-derived Markdown and formula prefixes (`= + - @`) in CSV exports; confine report verification to `<case>/reports/` and validate bounded limits explicitly.

## Known limits carried forward

Memory, disk images and cloud/M365 lack processing-validated adapters. OTRF/Splunk JSON/XML telemetry has no validated ingestion adapter. Current playbook distribution is **7 `WORKFLOW_VALIDATED`, 15 `PARTIALLY_AUTOMATED`, 2 `ROUTING_VALIDATED`, 2 `BLOCKED`** — see `references/playbook-index.md` and `references/implementation-status.md`; only playbooks exercised end-to-end by the five-scenario suite or earlier validated suites earn `WORKFLOW_VALIDATED`. No causal inference or ransomware claim is made from unlabelled events.
