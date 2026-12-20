# Phase 7 Attribution CLI & Operations Reference

All commands load/save the existing Hermes TI workspace JSON (schema `hermes-ti.workspace/1.0`), reuse existing modules and never create new services/databases. Run from `/root/.agents/skills/threat-intelligence/scripts` with `/usr/bin/python3 ti.py attribution <command>`.

## Global

- Mutating commands persist workspace (`ws.save`) and append `attribution_runs` audit entries; read-only commands (`seed`, `inspect`, `validate`? validate appends run log but doesn't save unless saved? CLI validate calls ws.save after validation) don't make API calls.
- `--json` prints stdout JSON; `--output PATH` always writes JSON result; `--output-md PATH` writes Markdown assessment when available (`assess`, `inspect --what assessment --markdown`, `run`).
- Exit codes: 0 success/accepted; 1 semantic validation rejection/validation invalid; 2 input/schema/workspace/CLI error. Rejections are stored in workspace `attribution_rejections` (bounded 40) with error/warning codes and attempted version while previous accepted version is preserved.
- Secrets are redacted; external content is treated as untrusted data; no credentials printed.

## Commands

### `attribution extract`
```bash
python3 ti.py attribution extract --workspace case.json --json
python3 ti.py attribution extract --workspace case.json --features-file features.json --max-features 1500 --output extract.json --json
```
Deterministic extraction from existing workspace claims/observations/evidence/relationships/entities/cross-skill integration, MARE/DFIR integrated findings/IOCs/timeline/enrichment, plus strict structured feature import (`features.json`: `{"features":[{...}]}` or list). Categories: `malware_code`, `infrastructure_network`, `ttp_operational`, `victim_temporal`, `historical_intelligence`. Classifications: `observed|derived|inferred|source_reported`. Comparison methods: `exact|normalized|semantic|source_reported|manual|unavailable`. Structured feature allowed fields: `category,subtype,value,classification,comparison_method,distinctiveness,diagnostic_value,alternative_explanations,shared_origin_flags,claim_ids,observation_ids,cross_skill_ids,evidence_ids,relationship_ids,comparison_evidence_refs,artifact_hashes,validity,timestamps,tlp,statement,activity_basis,attributes,provenance,flags`. Unsupported semantic feature inputs (no result/evidence) are downgraded to `manual` with `unsupported_comparison_marked_manual`. Output: `feature_count`, `new_features`, category/classification counts, extraction `stats` and gaps/limitations. No API calls.

### `attribution compare`
```bash
python3 ti.py attribution compare --workspace case.json --json
python3 ti.py attribution compare --workspace case.json --comparisons-file comparisons.json --json
```
Creates exact/normalized auto comparisons among features sharing context/IOC/value (stage hash parent-child, same IOC, same normalized value, high-distinctiveness normalized similarity) plus strict structured comparisons. Structured fields: `feature_a_id,feature_b_id,comparison_method,similarity_type,supporting_comparison_result,comparison_evidence_refs,shared_origin_assessment,rationale,limitations,confidence,flags`. Semantic comparisons lacking result or evidence are downgraded `manual`/`unavailable` with `unsupported_comparison_marked_manual`; similarity ranking is retrieval/context only (`ranking_is_retrieval_only` policy), never attribution decision/probability. Shared origin values include `custom_development`, `common_library`, `compiler_or_build_environment`, `leaked_source`, `builder`, `public_tool`, `commercial_product`, `common_crypto_library`, `generic_ict_capability`, `shared_hosting_or_cdn`, `compromised_infrastructure`, `reassignment`, `common_infrastructure_or_geography`, `non_diagnostic_behavior`, `unknown`.

### `attribution discover`
```bash
python3 ti.py attribution discover --workspace case.json --objective "Cluster activity" --json
python3 ti.py attribution discover --workspace case.json --candidates-file candidates.json --hypothesis "Possible APT-X" --json
```
Candidate discovery, provisional clusters (max 35 contexts; gap added when bounded), Diamond Model events (max 20 auto), source-scoped aliases, and optional strict structured candidates/aliases. Structured wrapper fields: `candidates` (list of `{candidate_type,label,feature_ids,source_reported,rationale,source_refs,aliases,limitations}`), `aliases` (`{name,source,equivalence,rationale,source_refs,candidate_id}`). Auto policy: `automatic_transitive_merge:false`, `automatic_actor_attribution:false`, `vendor_alias_equivalence_inferred:false`. Candidate retrieval rank and overlap counts are retrieval-only; no automatic attribution. `--hypothesis` only ensures hypotheses coverage/context, never evidence.

### `attribution cluster`
```bash
python3 ti.py attribution cluster --workspace case.json --action create --features af_1,af_2 --label "Cluster" --rationale "Analyst grouping" --json
python3 ti.py attribution cluster --workspace case.json --action merge --clusters aclus_a,aclus_b --label "Merged" --rationale "Explicit merge reason" --json
python3 ti.py attribution cluster --workspace case.json --action split --clusters aclus_merged --features af_2 --label "Split B" --rationale "Explicit split reason" --json
python3 ti.py attribution cluster --workspace case.json --action reject --clusters aclus_x --rationale "Rejected after review" --json
```
Only explicit operations change clusters; old versions preserved in `history`; merge sets old status `merged`/`merged_into`, split creates new cluster and updates original membership; reject appends rejected association. Never transitive auto-merge.

### `attribution alias`
```bash
python3 ti.py attribution alias --workspace case.json --name "ActorAlpha" --source "VendorB" --equivalence disputed \
  --rationale "Overlapping boundaries only; not exact equivalence" --candidate acand_x --json
```
Equivalence choices `exact|partial|overlapping|disputed|unknown`; requires source/name/rationale; stored source-scoped (`scope:"source_scoped"`, `actor_equivalence_inferred:false`).

### `attribution research`
```bash
# plan only (default; all pending/manual/blocked; zero external calls)
python3 ti.py attribution research --workspace case.json --objective "Enrich historical infrastructure" --max-tasks 30 --json
# explicitly authorized passive execution via existing acquisition engine (bounded to 5 tasks per call)
python3 ti.py attribution research --workspace case.json --objective "Enrich public indicators" --max-tasks 25 \
  --authorize-external-enrichment --authorize-sensitive-disclosure --execute --json --output research.json
```
Authorization states: `pending_authorization`, `authorized_ready`, `authorized_ready_sensitive_keyword`, `blocked_tlp_red_no_external`, `blocked_policy_non_public_indicator`, `blocked_sensitive_disclosure_authorization_required`, `manual_analysis_required`, `executed_via_existing_ti_engine`, `authorized_execution_failed`. Default handling TLP from workspace handling; source feature TLP strictest; TLP:RED hard-blocked; non-public/internal indicators blocked; manual comparison tasks never leave workspace; external payload only type/value or keyword, data-minimized. `--execute` without `--authorize-external-enrichment` executes nothing. After execution CLI re-runs extract/compare/discover. No sample upload/submission/scans.

### `attribution seed`
```bash
python3 ti.py attribution seed --workspace case.json --objective "Blind attribution assessment" --level operational \
  --hypothesis "Optional analyst hypothesis" --output seed.json --json
```
Generates strict conservative structured input: analytical question, scope conclusions, competing hypotheses (all 9 classes), assumptions, ACH evidence matrix/rows, confidence/likelihood, deception assessment, gaps/recommendations. Does not apply/store an assessment. Seed kept low confidence, no named actor unless source-reported; validates accepted after `assess`. Use as LLM/analyst starting point; edit then apply via `assess`.

### `attribution assess`
```bash
python3 ti.py attribution assess --workspace case.json --auto --objective "Assessment question" --json \
  --output assess.json --output-md assessment.md
python3 ti.py attribution assess --workspace case.json --assess-file my_assessment.json --json --output-md assessment.md
```
Validates strict structured attribution assessment + nested Phase 5B reasoning, applies accepted revision, outputs JSON and Markdown (`--output-md`), stores current/history/rejections. Exit 1 on rejection (stored), previous accepted unchanged. Top-level allowed fields: `schema_version,attribution_assessment_id,analytical_question,investigation_scope,entry_point,intelligence_level,threat_context,revision_reason,executive_summary,scope_conclusions,source_reported_attribution,hermes_derived_attribution,alternative_explanations,deception_assessment,competing_hypotheses,candidate_assessments,events,diamond_events,observed_facts,intelligence_gaps,recommendations,collection_limitations,limitations,evidence_references,notes,reasoning` (`reasoning` required strict Phase 5B assessment; see `references/reasoning-cli.md`). Revisions require non-empty `revision_reason`; identical input digest is idempotent duplicate no-op.

Key scope fields (`scope_conclusions` object keyed by scope or list): `scope,conclusion_status,candidate_id,actor_label,attribution_origin,confidence,likelihood,rationale,evidence_refs,claim_ids,requirements_met,requirements_missing,rejection_conditions_checked,limitations,recommended_actions`. `candidate_assessments`: `candidate_id,status,rationale,supporting_feature_ids,contradicting_feature_ids,neutral_feature_ids,comparison_ids,aliases,limitations`; alias fields `name,source,equivalence,rationale,source_refs`. `events`/`diamond_events`: `event_id,label,event_boundary,time_window,diamond_model,vertices,relationships,feature_ids,candidate_ids,claim_ids,provenance,limitations,notes`. `deception_assessment`: `risk,rationale,indicators,mitigations,limitations`. `intelligence_gaps`: `gap_id,description,gap_type,impact,priority,related_hypothesis_ids,related_claim_ids,recommendation`. `recommendations`: `recommendation_id,action,capability,priority,rationale,linked_gap_ids,linked_hypothesis_ids,source`.

### `attribution validate`
```bash
python3 ti.py attribution validate --workspace case.json --json
python3 ti.py attribution validate --workspace case.json --id aattr_xxxx --json
```
Checks feature/comparison/candidate/cluster/event/assessment references, schema fields, unsupported semantic comparison, automatic transitive merge, fabricated unknown Diamond vertices, dangling scope/evidence/reasoning refs, accepted assessment validation errors; prints counts/status/errors/warnings. Exit 1 if invalid. Appends run log and saves workspace.

### `attribution inspect`
```bash
python3 ti.py attribution inspect --workspace case.json --what summary --json
python3 ti.py attribution inspect --workspace case.json --what features|feature|comparisons|comparison|candidates|candidate|clusters|cluster|events|event|assessments|assessment|aliases|research|gaps|audit --id <id> [--markdown] --json
python3 ti.py attribution inspect --workspace case.json --what assessment --markdown --output-md assessment.md
```
`summary` includes counts, latest assessment scope statuses, last run, recent runs. `assessment --markdown` prints Markdown (stored or rendered). Also `ti.py workspace --workspace case.json --inspect attribution|attribution_features|attribution_comparisons|attribution_candidates|attribution_clusters|attribution_events|attribution_assessments|attribution_assessment|attribution_aliases|attribution_research|attribution_gaps|attribution_validate [--id ...]`.

### `attribution run`
```bash
python3 ti.py attribution run --workspace case.json \
  --objective "Combined DFIR MARE TI attribution" \
  --mare-case /path/to/mare-case --dfir-case /path/to/dfir-case \
  --json --output run.json --output-md assessment.md
python3 ti.py attribution run --workspace case.json --objective "Adaptive research" \
  --execute-research --authorize-external-enrichment --authorize-sensitive-disclosure \
  --max-rounds 3 --max-tasks 20 --json
```
End-to-end adaptive workflow: optional read-only MARE/DFIR ingestion via Phase 6 → extract → compare → discover → targeted research plan (executed only when `--execute-research` + explicit authorization; uses existing engine or injected test executor) → bounded loop while material new evidence → auto seed assessment unless `--assess-file` provided → apply/validate. `--seed-only` returns seed without applying. `--features-file` imports structured features; `--level` technical/tactical/operational/strategic; `--max-rounds`/`--max-tasks` bound runtime. Stops for review; does not start Phase 8A/8B. Phase 6 latent live-research import/override issues fixed (`HealthTracker` from `.health`; no invalid planner `max_tasks` override); Phase 6 tests remain green.

## Schemas (`ti.py schema <name>`)

`attribution_feature` (32 fields), `attribution_comparison` (17), `attribution_candidate` (27), `attribution_cluster` (16), `attribution_diamond_event` (13), `attribution_assessment` (47), `attribution_alias` (12), `attribution_research_plan` (12), `attribution_validation` (6). Workspace containers: `attribution_features`, `attribution_comparisons`, `attribution_candidates`, `attribution_clusters`, `attribution_events`, `attribution_assessments`, `attribution_history`, `attribution_rejections`, `attribution_runs`, `attribution_research`, `attribution_aliases`, `attribution_state`. Indexes: `attribution_features_by_category`, `attribution_candidates_by_type`.

## Common validation/rejection codes

`reasoning_input_error`, `competing_hypotheses_coverage_incomplete`, `unsupported_*` (attribution assertion codes), `numeric_probability_from_comparison_forbidden`, `technical_lineage_requires_comparison_evidence`, `technical_lineage_comparison_method_unsupported`, `technical_lineage_shared_origin_alternative_unresolved`, `infrastructure_only_shared_provider_or_common_infrastructure`, `infrastructure_temporal_inconsistency`, `infrastructure_common_control_alternative_unresolved`, `activity_cluster_generic_overlap_only`, `activity_cluster_requires_operational_evidence`, `campaign_requires_independent_corroboration`, `actor_association_requires_candidate`, `actor_association_requires_distinctive_evidence`, `actor_association_requires_distinctive_cross_domain_evidence`, `actor_association_requires_custom_technical_lineage_evidence`, `actor_association_requires_independent_corroboration`, `actor_association_requires_source_reported_or_candidate_grounding`, `actor_association_requires_competing_hypothesis_coverage`, `actor_association_requires_alternative_explanations`, `actor_association_requires_alternative_for_known_actor`, `actor_association_requires_requirement_justification`, `high_deception_risk_blocks_actor_association`, `high_deception_risk_blocks_attribution_scope`, `organizational_responsibility_requires_separate_official_attribution_evidence`, `organizational_responsibility_never_inferred_from_actor_association_alone`, `organizational_responsibility_requires_actor_association`, `organizational_responsibility_source_reported_requires_official_evidence`, `scope_confidence_exceeds_reasoning`, `scope_likelihood_exceeds_reasoning`, `positive_conclusion_requires_evidence`, `positive_conclusion_requires_alternative_evaluation`, `rejected_conclusion_requires_rejection_reason`, `revision_reason_required_for_revision`, `unknown_candidate_reference`, `fabricated_unknown_vertex`, `relationship_with_unknown_vertex`, `dangling_*` validation errors, etc. See code constants for exhaustive lists.

## Output / resource characteristics

Markdown renders: executive assessment, scope table, observed facts, technical lineage, infrastructure/operational relationships, candidates, Diamond events, ACH matrix, hypotheses/assumptions, supporting/contradicting summary, scope conclusions, confidence vs likelihood, source-reported vs Hermes-derived separation, alternatives/deception, gaps/collection limitations, recommendations, evidence refs/revision history. Phase 8A professional reporting/detection engineering remains deferred. Representative fixture run: ~0.5 s / ~73 MB RSS; 423 features / 15 comparisons / 42 candidates / 35 clusters / 20 events / 3.7 MB workspace; live research execution 39.9 s / 128 MB RSS, 5 tasks, 42 provider results, 139 observations ingested, 473 features, revised v2 valid.
