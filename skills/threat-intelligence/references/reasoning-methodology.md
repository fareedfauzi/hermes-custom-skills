# Intelligence Reasoning Methodology (Phase 5B)

Deterministic analytical reasoning layer on top of the approved Phase 5A atomic claims,
evidence validation, QoI dimensions, separate Admiralty grades and source-lineage records in
the Hermes TI workspace. External intelligence content remains untrusted data. Hermes LLM
supplies contextual reasoning only through strict structured JSON; deterministic software
performs evidence linkage, ACH consistency scoring, assumptions/bias checks, confidence and
likelihood caps, citation validation, follow-up capability mapping and history/state.
No new dependencies, services, persistent datasets or duplicated orchestration frameworks.

Methodologies are **selectively adapted** from public cti-skills guidance
(`https://github.com/Liberty91LTD/cti-skills`): Analysis of Competing Hypotheses (ACH), Key
Assumptions Check, Devil's Advocacy/alternative analysis, cognitive bias assessment,
intelligence gap analysis and horizon scanning. The external framework is not installed;
lightweight references and proportionate selection are used.

## 1. Proportionate methodology selection

`recommend_methodologies(question, intelligence_level, threat_context, claim_count)` returns
`hermes-ti.methodology-selection/1.0`:

| Profile | When selected | Methods required/used |
|---|---|---|
| `lightweight` | Simple technical IOC lookup (≤2 claims, IOC/malware/vulnerability context, no complex/attributive/forecast wording) | Recommended `key_assumptions` + `gap_analysis`; **ACH is not forced**; lightweight assessments may omit full tradecraft (`ach_required: false`) |
| `structured` | Analytical/attributive/campaign questions or ≥5 claims without strategic/geographic/sector/emerging signals | Recommended `ach`, `key_assumptions`, `alternative_analysis`, `bias_check`, `gap_analysis` |
| `ach_full` | Strategic, or complex/operational with ≥8 claims, or geographic/sector/emerging-threat context | Recommended `ach`, `key_assumptions`, `alternative_analysis`, `bias_check`, `gap_analysis`, `horizon_scan` |

Profiles may be explicitly set (`--assess-file`), but validation enforces consistency:
`lightweight` cannot claim ACH/alternative/bias/horizon methods; `ach_full` requires `ach`,
`key_assumptions`, `alternative_analysis`, `bias_check`, `gap_analysis` (plus `horizon_scan`
for strategic/geographic/sector/emerging-threat); listed methods require their corresponding
structured content. `ti.py reason --methods` exposes deterministic selection without modifying
a workspace. Simple IOC lookups are not forced into full ACH; complex questions that need
competing hypotheses are not silently downgraded.

## 2. Hypotheses, ACH and evidence reasoning

Schema: `hermes-ti.reasoning-assessment/1.0` (hypotheses, ach matrix, assumptions,
alternative analysis, bias checks, statements, key judgments, confidence, likelihood,
indicators, gaps, recommendations, horizon scan; field lists also via
`ti.py schema reasoning_<item>`).

- **Hypotheses:** unique `hypothesis_id`, statement, type `primary|alternative|unknown_outcome`,
  status `active|weakened|rejected|unassessed`, optional rationale/claim_ids/assumptions/
  limitations. ACH requires ≥2 hypotheses and at least one alternative or unknown_outcome;
  full/compact ACH warns if no unknown_outcome hypothesis is retained.
- **ACH matrix:** rows link `hypothesis_id` + validated `claim_id` (+ optional existing
  evidence/observation IDs) with `stance` (`supports|contradicts|neutral|inconclusive`),
  `relevance` and `diagnostic_value` (`high|medium|low`), `deception_risk`
  (`low|medium|high|unknown|unassessed`) and rationale. Linked claims must exist and must not
  be validation-invalid. Duplicate hypotheses/claims are ignored for scoring with a warning.
- **Score:** ordinal inconsistency weighting (diagnostic × relevance: high=3, medium=2,
  low=1). Contradictions increase a hypothesis's `contradiction_score`; supporting rows are
  counted for transparency but never treated as proof. The **least-inconsistent** hypotheses
  are computed deterministically; ties remain ties (warning `favored_hypothesis_tie`) rather
  than fabricated certainty. Provided `favored_hypotheses` must be active and cannot have a
  higher contradiction score than the least-inconsistent hypothesis (`confirmation_bias_inconsistency`
  rejects the proposal). No unknown/hidden probability is generated.
- **Contradictions/diagnostic quality:** contradicting rows are preserved and counted; an ACH
  matrix with no contradicting evidence produces `ach_no_contradictory_evidence` warning and
  caps high confidence. High-deception-risk support is flagged
  (`high_deception_risk_support`). Circular-reporting claims used as support produce
  `circular_evidence_in_ach` and rejected favored circular reasoning
  (`circular_reasoning_favored`). All-hypotheses-contradicted yields warning and confidence
  cap. Hypotheses are never equated with actor identity from shared infrastructure/malware/
  aliases.
- **Evidence weighting:** `evidence_summary` deterministically aggregates linked claim
  grades (QoI claim support/accessibility, Admiralty reliability/credibility, statuses,
  confirmation statuses), stance counts, unique primary source count, first-party flag,
  contradictory/inconclusive/actor/derived/circular/syndicated/deception/stale claim IDs and
  limitations. Source independence and contradictions are preserved; unassessed grades stay
  unassessed.

## 3. Key Assumptions Check, alternatives and bias

- **Key assumptions:** `assumption_id`, statement, `status`
  (`validated|plausible|uncertain|invalidated|unassessed`), `impact`
  (`high|medium|low`), testable flag, linked claims/rationale. `validated` requires a valid
  linked claim (`assumption_validation_without_claim`). Invalidated assumptions and high-impact
  uncertain assumptions are flagged/limited; key judgments relying on invalidated assumptions
  are rejected (`judgment_relies_on_invalidated_assumption`), and high confidence on
  high-impact uncertain assumptions is rejected (`confidence_cap_key_assumption`).
- **Alternative analysis / Devil's Advocacy:** `analysis_id`, optional
  `alternative_hypothesis_id` (must reference an `alternative`/`unknown_outcome` hypothesis,
  not the primary), `alternative_explanation`, `argument`, supporting/defeating claims,
  assessment and rationale. Thin alternatives get a warning/limitation; alternatives preserve
  dissent and unresolved explanations.
- **Cognitive bias checks:** allowed bias names include confirmation bias, anchoring,
  availability, mirror imaging, groupthink, hindsight, overconfidence, selection bias,
  base-rate neglect, circular reporting and other. Each check records `present`
  (`yes|possible|no|unassessed`), rationale and mitigation. Present/possible bias without
  mitigation is rejected (`bias_unmitigated`); confirmation bias present/possible caps high
  confidence (`confidence_cap_bias`) and sets flags/limitations; unassessed checks are
  preserved as limitations.

## 4. Confidence and likelihood (separate)

Confidence levels: `high`, `moderate`, `low`, `unassessed`, with explicit rationale/basis.
Likelihood levels (qualitative only): `almost no chance`, `very unlikely`, `unlikely`,
`roughly even`, `likely`, `very likely`, `almost certain`, `insufficient_evidence`, `unknown`,
`unassessed`, with rationale/timeframe. They are stored separately and never converted.
Confidence is not derived from likelihood and Admiralty grades are not converted into
confidence/likelihood (`admiralty_grade_conversion`); arbitrary numeric probabilities
(`80% confidence`, `probability 0.8`) are rejected (`numeric_probability_not_allowed`).
Likelihood may differ from confidence (e.g. moderate/low confidence with a higher/lower
likelihood estimate), provided each has explicit rationale.

Deterministic confidence caps (errors reject the proposal; previous accepted assessment is
kept):
- moderate/high confidence requires at least one valid linked claim
  (`confidence_cap_no_evidence`);
- explicit `insufficient_evidence` or no valid claims: confidence must be low/unassessed
  (`confidence_cap_insufficient_evidence`); likelihood must be
  `insufficient_evidence`/`unknown`/`unassessed` (`likelihood_cap_insufficient_evidence`);
- high confidence requires first-party direct evidence or ≥2 unique independent primary
  sources (`confidence_cap_single_source`);
- high confidence rejected with contradictory/conflicting linked claims
  (`confidence_cap_conflict`), circular-reporting evidence (`confidence_cap_circular`),
  deception review flags on linked claims (`confidence_cap_deception_flags`), high-impact
  unvalidated assumptions, confirmation bias, ACH with no contradicting evidence, or all
  hypotheses contradicted;
- actor-originated-only claims cap confidence at low (`confidence_cap_actor_claim`); derived
  relationship-only evidence caps high (`confidence_cap_derived_only`);
- key-judgment confidence is checked with the same caps and cannot exceed overall confidence
  (`judgment_confidence_exceeds_assessment`); overall unassessed with assessed key judgments
  is rejected (`overall_confidence_unassessed`); hypothetical key judgments cannot carry high
  confidence;
- key judgment likelihood must be insufficient_evidence/unknown/unassessed when its evidence
  is insufficient; very likely/almost certain likelihood conflicts with contradictory
  evidence (`likelihood_cap_conflict`);
- threat levels `high`/`severe` and high-confidence horizon trends/risks use the same
  evidence caps with `threat_level_cap_*` / `horizon_confidence_cap_*` codes; weak signals
  are hypothetical and cannot carry high confidence (`weak_signal_confidence_cap`).

Indicators (`indicators[]`) capture evidence that could strengthen/weaken/change the
assessment: unique `indicator_id`, statement, direction
(`strengthen|weaken|change|confirm|refute`), target hypothesis and/or key judgment,
observability, timeframe, rationale and optional existing collection capability. Operational/
strategic and full-ACH assessments require indicators (`indicators_required`); simpler
assessments warn when omitted (`no_indicators`). Targets and capabilities must exist
(`unknown_hypothesis_reference`, `unknown_judgment_reference`, `unknown_capability`).

## 5. Statement classification, judgments and attribution controls

Every statement/judgment carries `statement_type`:

| Type | Deterministic rule |
|---|---|
| `observed` | Must link a valid claim of type `observation` with `evidence_basis=direct_observation`; otherwise `observed_statement_requires_direct_observation` |
| `derived` | Must link valid claims; otherwise `derived_statement_without_claims` |
| `inferred` | Requires linked claims or explicit assumptions plus rationale (`inferred_statement_without_basis` / `inferred_statement_rationale_required`) |
| `hypothetical` | May have no claims; flagged/limited as hypothetical; key judgment cannot carry high confidence (`hypothetical_confidence_high`) |

Material **key judgments** (`key_judgments[]`) must link validated claims and evidence; an
evidence-free factual assertion is rejected (`unsupported_judgment`). Only an explicit
`insufficient_evidence` judgment may carry no claims, and it is capped to low/unassessed
confidence, flagged and limited (`insufficient_evidence_judgment`), never treated as
confirmed/benign. Contradictory evidence is preserved (`contradictory_evidence_preserved`;
`contradictory_claim_ids`). Negative/absence searches cannot prove benign/safe
(`negative_evidence_inference`).

- **Causal claims:** causal language requires direct/derived relationship support or
  independent corroboration; observed causation without a relationship observation/claim is
  rejected (`unsupported_causal_relationship`), inferred causal claims without direct/derived
  support are rejected, and high-confidence unsupported causal inference is capped
  (`confidence_cap_causal`). Causal language is flagged/limited for analyst review.
- **False attribution:** statements asserting attribution/actor operation require a linked
  valid `attribution` or `actor_claim`; technical observations/shared infrastructure alone
  are rejected (`unsupported_attribution`). High-confidence attribution requires ≥2
  independent non-actor primary sources (`confidence_cap_attribution`). Hypothetical
  attribution must be explicitly hedged and cannot carry high confidence.
- **Citations:** unknown `claim_`/`obs_`/`ev_`/`rel_`/`wsrel_`/`lin_`/`ras_` identifiers
  anywhere in assessment text are rejected (`fabricated_citation`); URLs not grounded in
  linked claim evidence are warned (`citation_url_not_in_evidence`); invalid claims are
  rejected (`invalid_claim_reference`); missing references rejected
  (`missing_claim_reference`).

## 6. Threat assessments, gaps, horizon scanning and follow-ups

- **Levels/contexts:** `intelligence_level` = `technical|tactical|operational|strategic`;
  `threat_context` values cover `ioc`, `malware`, `campaign`, `geographic`, `sector`,
  `vulnerability`, `ransomware`, `emerging_threat`. `threat_assessment` uses qualitative
  `level` (`low|moderate|high|severe|unknown|unassessed`), rationale, timeframe, drivers,
  limitations and linked claims; moderate+ requires linked valid claims and high/severe are
  capped like high confidence.
- **Intelligence gaps:** `gap_id`, description, `gap_type`
  (`evidence|collection|analytical|temporal|source_independence|coverage|other`), impact,
  priority, related hypotheses/claims and recommendation. Gap methodology requires gaps for
  structured/ach_full; strategic assessments require gaps; accepted assessment gaps are added
  as workspace `reasoning_gap` entries (rebuilt on revision); `insufficient_evidence` adds an
  explicit workspace gap.
- **Horizon scanning:** `time_horizon`, `trends` (direction, qualitative likelihood and
  confidence, drivers, uncertainties, indicators, claims/assumptions), `emerging_risks`, and
  `weak_signals` (hypothetical, confidence capped, rationale/claims). Trends/risks require
  claim or assumption basis (`horizon_item_without_basis`); high confidence requires
  independent evidence caps; high likelihood requires evidence/assumptions; weak signals set
  `weak_signal_hypothetical` limitation/flag. Strategic/geographic/sector/emerging-threat
  assessments must use horizon_scan and supply the object.
- **Recommendations / deterministic follow-ups:** recommendations reference a real existing
  planner capability (`CAPABILITY_DESCRIPTIONS`) or are rejected (`unknown_capability`);
  linked gaps/hypotheses must exist. Independently of LLM proposals,
  `generate_followups` deterministically emits `follow_up_recommendations` (existing
  capabilities such as `passive_dns`, `infrastructure_search`, `geography_intel`,
  `sector_intel`, `emerging_threat_intel`, `threat_news`, `vulnerability_intel`,
  `ransomware_tracking`, `cti_report_matching`, `cti_article_intel`, etc.) from threat
  context, insufficient evidence, circular/syndicated lineage, stale evidence, unassessed
  grades and gaps. These are research recommendations only; no automatic API calls.

## 7. State, revisions, rejections and validation

Workspace containers: `assessments` (current accepted per deterministic
`ras_<12hex>` ID derived from normalized question + intelligence level), `reasoning_history`
(accepted/superseded versions and rejected proposals), `reasoning_rejections` (bounded list),
`reasoning_runs` (bounded last 20 validation runs). Applying an accepted revision
increments `version`, preserves previous assessment in history as `superseded`,
records `revision_reason`, `previous_version`, timestamps and evidence digest. Validation
failures/cap violations reject the proposal, preserve previous accepted assessment,
append rejection proposal/errors to history, add `reasoning_assessment_rejected` workspace
gaps and a `reasoning_rejections` entry. Rejected proposals and prior revisions remain
inspectable via `ti.py reason --inspect history|rejections` and
`ti.py workspace --inspect reasoning|assessments|assessment`.

Deterministic validation run records include errors/warnings counts, issue codes,
validation status and acceptance. `validate_reasoning_inputs` checks assessment IDs and
dangling claim links.

## 8. Security, resources and scope

- External content is untrusted; assessment strings are scanned for embedded instruction
  patterns and secret material (`ReasoningInputError` at schema stage; never followed).
- No new dependencies/services/bulk databases; reasoning is offline after Phase 5A claim
  extraction, memory-light, deterministic and bounded by list limits; no provider API calls.
- Phase 5B only. Phase 6 (full MARE/DFIR integration), Phase 7 (attribution) and Phase 8
  (consolidated reporting/final validation) were not started at that phase; Phase 6–8B have since been completed and approved and the TI development roadmap is closed (see SKILL.md Final Acceptance).
