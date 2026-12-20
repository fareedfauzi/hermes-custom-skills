# Development Workflow

## 1. Scope and acceptance criteria

Produce a scope record containing deliverables, exclusions, mandatory tests, security/provenance requirements, evidence format, resource constraints, and approval boundaries. Convert vague goals into observable acceptance criteria. Do not optimize away any criterion.

## 2. Targeted pre-implementation audit

Inspect native discovery, routing, loading, caching/compaction, extension points, tests, and existing adjacent implementations using manifests and indexes first. Identify what can be reused and what must not be changed. Record authoritative docs and code paths consulted.

For Hermes work, prefer the live installed source, CLI help, and current official docs. New skill bodies normally need no global configuration: the compact index supplies routing and `skill_view` supplies on-demand loading. Configuration changes require separate justification and approval.

## 3. Workstream decomposition

Split by independently verifiable boundaries, not arbitrary file counts. For each workstream record inputs, outputs, dependencies, owner/executor, targeted tests, checkpoint boundary, and merge order. Keep concurrency within verified limits.

## 4. Implementation

Read only the dependency cone needed for the workstream. Reuse established interfaces and helpers. Batch deterministic preparation and save verbose generation logs. Make the smallest coherent change that satisfies the criterion; avoid unrelated cleanup.

### Knowledge and capability registries

When the deliverable is a reusable knowledge layer, create one compact index that routes by observed task attributes, then split depth by stable topic rather than phase or session. Record each capability as processing-validated, invocation-verified, installed/available, deferred, unsupported, or unavailable; never infer a stronger state from installation alone. Preserve complementary-tool disagreements and accepted gaps, and validate the layer with schema checks, index-target checks, baseline hashes, and benign reasoning scenarios that exercise routing and evidence-versus-inference decisions. Label those scenarios as documentation/routing validation rather than runtime-engine validation.

## 5. Targeted validation

Run syntax/schema checks and focused tests immediately after the relevant change. Test error paths and security boundaries. Save full results and summarize only pass/fail counts, failures, and evidence paths.

## 6. Persistent checkpoint

Write the checkpoint defined in `session-recovery.md`. Verify that a reader can identify current phase, changed files, completed and pending work, validation state, blockers, deliverables, and one exact next step without the conversation transcript.

## 7. Final regression and security validation

At the designated convergence boundary, run every mandatory integration, regression, compatibility, and security check. Reuse baselines only under the integrity rules in `validation-efficiency.md`. Record incomplete or unsupported checks instead of implying success.

## 8. Concise completion report

Report:

- artifacts created or changed;
- discovery/activation approach and whether configuration changed;
- validation commands or methods and results;
- measured request/token/tool metrics, with field definitions, or an explicit telemetry limitation;
- deterministic proxy comparison if used;
- security/provenance status;
- known limitations and blockers;
- recommended follow-up requiring approval.

Do not replay the implementation chronology. Do not claim completion until every required acceptance criterion is either verified or explicitly reported as incomplete/unsupported.

## Approval boundaries

Stop and request approval before changing global instructions, Hermes configuration, model or provider routing, auxiliary models, MCP servers, external services, messaging surfaces, or unrelated installed skills/tools. A proposal should identify the exact change, why native on-demand discovery is insufficient, expected context/token impact, rollback, and validation plan.
