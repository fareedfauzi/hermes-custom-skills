---
name: efficient-skill-development
description: "Use for skill or infra development. Minimize token waste."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [skills, development, validation, context, efficiency]
---

# Efficient Skill Development

## When to Use

Apply this methodology to skill creation, installation, extension, audits, supporting tools/wrappers/adapters/parsers, knowledge or analysis infrastructure, regression work, and long multi-phase builds. Do not apply it to ordinary conversation or routine investigations with no development work.

Efficiency is subordinate to correctness, security, provenance, functionality, and every mandatory acceptance criterion. Never skip a required test or fabricate savings.

## Operating Rules

1. **Define scope first.** Record deliverables, exclusions, acceptance criteria, security requirements, evidence needs, and stop conditions.
2. **Discover before reading.** Prefer inventories, manifests, architecture indexes, file lists, symbol search, and targeted excerpts. Do not recursively ingest a repository unless the task justifies it.
3. **Reuse native mechanisms.** Inspect installed Hermes behavior and authoritative docs before proposing configuration, routing, tools, or services. Do not invent options.
4. **Keep context bounded.** Read each unchanged artifact once per relevant phase; retain concise working summaries and paths to verbose evidence. Load only the reference below needed for the current decision.
5. **Use deterministic execution.** Batch independent operations. Use scripts for inventories, hashes, fixtures, schema checks, counts, and regressions. Store verbose output on disk; return counts, errors, and small excerpts. In turns started by background notifications, approval gates block inline heredocs and `-c` one-liners — write the script to disk and execute the file path, or dispatch the command to a subagent, which runs under its own approval context.
6. **Validate by boundary.** Run focused tests while editing, then required comprehensive regression and security checks at designated boundaries. Reuse a verified baseline only when its identity and applicability are established.
7. **Checkpoint substantial work.** Persist enough state for a fresh session to resume without reconstructing the transcript.
8. **Measure honestly.** Distinguish total processed input from uncached input, cache-read input, cache-write input, and output where telemetry exposes them. Report tool calls and deterministic proxies separately. Never infer token savings from file bytes alone.
9. **Respect resources.** Verify live CPU, RAM, disk, and relevant limits before choosing concurrency, timeouts, benchmarks, or artifact retention.
10. **Constrain delegated builds at dispatch.** Give every implementation child the scope record, artifact ownership, validation boundary, checkpoint path, and this efficiency method before work starts; retrofitting the method after a child has explored broadly wastes context and duplicates work.
11. **Time-box edge-format scaffolding.** Make one bounded attempt at a non-core fixture, generator, or optional integration; if it still blocks, preserve an explicit gap and finish the smallest coherent implementation first, because exotic fixture engineering can consume the budget without improving the required path.
12. **Separate implementation from finalization.** Assign one owner for code, fixtures, and evidence and one owner for final audit/report artifacts; pass paths and hashes across the boundary instead of regenerating or rereading verbose evidence.
13. **Report concisely.** State changed artifacts, validation evidence, measured metrics, limitations, blockers, and the next authorized step.
14. **Build knowledge infrastructure by progressive disclosure.** Put always-needed routing in a compact master index and split topical depth into small references; keep capability states exact, link every claim to source evidence, preserve explicit gaps, and do not turn a knowledge/routing layer into an execution engine unless orchestration is separately approved.
15. **Distill exemplars; never redistribute them.** When a skill must reproduce a style or format defined by example documents, read each exemplar fully once, encode the measurable conventions (structure, section hierarchy, lengths, formats, phrasing patterns) into topical references, and write original illustrative examples instead of copying exemplar content — exemplars are often confidential and must not travel inside the skill. Validate standalone sufficiency by dispatching a subagent that receives only the skill files plus synthetic input and must produce the deliverable; whatever it lacks or gets wrong is missing context in the skill, not subagent error. When further exemplars arrive, batch-extract them, read every one end to end (the most authoritative directly, the rest via parallel readers contracted to return only verbatim-quoted findings), and fold in only what is genuinely new — later samples mostly restate the first.
16. **Audit capabilities without exposing secrets.** In pre-implementation and environment audits, inspect credential stores by variable name and presence only; never print, log, or persist secret values. For credentialed API validation, read keys inside the process, emit only variable names/status/response-schema summaries, scrub exception strings (HTTP clients embed query-string secrets in error URLs), and strip key-echo fields from responses. Probe content/schema rather than HTTP status alone; distinguish authentication failure (401/403) from entitlement or quota failure (402/422/429) and health-gate the provider instead of retrying or bypassing. Label every capability `verified` (safe read-only probe), `documented`, `unavailable`, or `unsupported`; never treat reachability as verified capability. Never use credentials exposed by a public endpoint or service — report them as a redacted exposure instead.
17. **Treat structured LLM proposals as stateful transactions.** When a proposal fails deterministic caps, citation, or policy validation, restore the previous accepted state (including any auxiliary fields changed during application), revalidate the restored record, then store the rejected proposal and errors separately. Restoring only the main assessment pointer without revalidation lets partially applied fields survive behind the rejection record.
18. **Separate recommended defaults from required fields.** When auto-selecting a profile or methodology bundle, record recommendations in metadata without injecting them into the caller-declared “used” set if content requirements would then reject a minimal valid request; only fill defaults the caller opted into. Validate declared methods against supplied content, not against auto-recommendations.

## Workflow

1. Scope and acceptance criteria.
2. Targeted pre-implementation audit.
3. Recoverable workstream decomposition.
4. Implementation.
5. Targeted validation.
6. Persistent checkpoint.
7. Final regression and security validation.
8. Concise completion report.

Autonomous execution is allowed inside the approved scope. Preserve recoverable boundaries between workstreams and stop for approval before configuration, routing, model, external-service, or other out-of-scope changes.

## Reference Routing

Load references only when needed:

- `references/context-management.md` — discovery, selective reads, compaction, token accounting.
- `references/tool-execution.md` — batching, deterministic scripts, logs, background work.
- `references/validation-efficiency.md` — targeted tests, baselines, regression and security gates.
- `references/session-recovery.md` — checkpoint schema, resume protocol, read-only inspection.
- `references/resource-management.md` — live limits, concurrency, storage, benchmarks.
- `references/development-workflow.md` — phase gates, workstreams, completion report.
- `references/skill-tree-consolidation.md` — merging overlapping skills in the shared tree: symlink topology, deep-link-preserving stubs, generated-index and coherence gates.

For a small change, use only the applicable rules above. For substantial work, load the workflow and session-recovery references first, then other references at their phase boundary.
