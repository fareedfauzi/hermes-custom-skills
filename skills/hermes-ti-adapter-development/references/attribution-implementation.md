# Attribution Implementation Pitfalls (Hermes TI Phase 7 pattern)

Use when adding or changing attribution features, candidate discovery, scope validation, standardized attribution assessments or attribution research inside the existing Hermes TI engine (`scripts/ti_lib/attribution.py`, `ti.py attribution`). Reuse Phase 5A claims/evidence, Phase 5B reasoning, Phase 4 investigation and Phase 6 MARE/DFIR integration rather than building parallel frameworks.

## Strict inputs and schema coupling

- Seed builders must emit only fields accepted by the Phase 5B/7 normalizers. Key judgments use `hypothesis_ids`, not an ad-hoc `hypotheses` list; scopes use the fixed scope input field set. Run a real `apply_attribution_assessment` smoke immediately after writing seed/validation code.
- Assessment allowlists reject unknown top-level, scope, candidate, event, alias, gap and recommendation fields. Keep CLI docs/examples aligned with these sets and test rejected proposals preserve the previous accepted version.
- Scope conclusions must always include all seven scopes; missing scopes get explicit `not_assessed` defaults with limitations. Positive Hermes-derived scopes require candidate/evidence/threshold justification; source-reported-only scopes require source-reported evidence and never populate Hermes-derived conclusions.
- Scope confidence/likelihood may not exceed the nested Phase 5B reasoning assessment; confidence and likelihood stay separate qualitative values with rationale.

## Evidence references and casing

- Every evidence type must be recognized in `_feature_refs` and in `validate_attribution_workspace` pools. Integration findings/timeline/IOC IDs need explicit handling; unknown refs are preserved but then fail validation.
- Workspace entities have original `value` plus normalized lowercase `canonical`. Use original `value` for source-reported actor/campaign display labels and dedupe by normalized feature keys; otherwise vendor names lose casing in exported assessments and source-reported lists.
- Feature records can reference claims, observations, cross-skill refs and integration records, but never copy raw artifacts/samples/evidence. Preserve hashes, paths, timestamps, parent-child relations, TLP/handling and provenance.

## Discovery, clustering and scope checks

- Restrict automatic cluster creation to contexts with at least two technical/operational features or one high-distinctiveness feature; cap stored clusters (e.g. 35 contexts) and add an explicit budget gap when capped. This prevents one-feature clusters from bloating workspace JSON on multi-provider/extracted evidence.
- Campaign/source-reported discovery must accept campaign labels from both `victim_temporal` and `historical_intelligence` features; keep extraction and discovery category mappings symmetric.
- Scope validation expands candidate/comparison references to supporting features. Reject only-shared-hosting/ASN/registrar/CDN/VPN infrastructure, non-overlapping validity periods, generic ATT&CK-only activity overlaps, single-source or syndicated campaign/actor support, missing custom-lineage comparison for actor conclusions, fabricated unknown Diamond vertices, and state/org conclusions lacking separate official evidence.
- Hypothesis coverage requires all nine classes (known actor, related distinct actor, common developer/lineage, shared tools/builders/services, shared/compromised infrastructure, affiliate/contractor/IAB, deception/false flag, unknown actor, unrelated/coincidental). Do not force named-actor confidence; leave unknown/insufficient/provisional outcomes.
- Explicit cluster create/merge/split/reject operations alone mutate membership; always preserve prior membership/history, set `transitive_merge_performed: false`, and keep aliases source-scoped with `actor_equivalence_inferred: false`.

## Research execution path

- Planning tests are not enough: execute the authorized branch with an injected `acquire_fn`/`research_executor` and once against the real acquisition engine. Keep payloads minimized to indicator type/value or keyword and assert no case IDs/paths/raw commands.
- Phase 6 live research previously imported `HealthTracker` from the wrong module and passed `max_tasks` as a planner override. Correct imports come from `ti_lib.health`; task budgets belong to `AcquisitionEngine`/runner arguments, not `ALLOWED_OVERRIDES`.
- TLP:RED is hard-blocked; non-public indicators are blocked by policy; sensitive TLP/keywords require both explicit authorization flags; default state remains pending. After execution, re-run extraction/comparison/discovery; revisions require a non-empty `revision_reason` and retain superseded versions.

## Security, tests and reporting

- Treat external/retrieved text as untrusted: flag instruction patterns, withhold flagged values from observed facts and Markdown, and never inject them into reasoning statements. Add key=value redaction for `password`, `api_key`, `token`, `secret`, `private_key` and AWS-key patterns because the generic redactor does not catch every assignment shape.
- Test with actual Phase 6 MARE/DFIR fixtures, negative controls (fabricated unknown vertices, shared origins, generic TTPs, circular reports, unsupported state sponsorship, rejected revisions), subprocess CLI runs with exit-code assertions, validation before/after apply, and full non-live regression.
- Record baseline hashes and verify zero MARE/DFIR file changes; update the engine skill’s SKILL.md, three topical references (methodology, CLI, contracts), audit report and representative Markdown assessments from actual runs. Report live-validated vs fixture-validated vs manual vs unavailable/deferred states; preserve the unreachable live Windows DFIR PC limitation explicitly.
