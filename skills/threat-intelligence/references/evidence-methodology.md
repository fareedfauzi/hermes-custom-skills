# Evidence Quality & Validation Methodology (Phase 5A)

Deterministic claim validation and grading layer for Hermes TI, built on the existing
investigation workspace (`observations`, `evidence`, `relationships`, `gaps`), acquisition
provenance, extraction utilities and correlation components. External intelligence content is
always untrusted data. Secrets are never stored or emitted; source URLs are checked offline
(no fetching/DNS); no new services, persistent warehouses, dependencies or duplicated evidence
storage.

Methodology is **selectively adapted** from the public cti-skills Quality of Information
(QoI), source-provenance/source-assessment, claim-extraction and TLP/quality-control guidance
(`https://github.com/Liberty91LTD/cti-skills`), not installed as a framework. Hermes TI keeps
its own deterministic schemas, CLI and lightweight references.

## 1. Atomic claims and evidence links

Module: `scripts/ti_lib/evidence.py`; schema `hermes-ti.claim/1.0`.
Claims live in the existing workspace under `claims` (plus `lineage`,
`handling`, `validation_runs`). Evidence remains in `observations` / `evidence` /
`relationships`; an atomic claim only links to existing IDs, stores a supporting excerpt and
provenance metadata. No article bodies, raw credentials or duplicate evidence caches.

- **Stable identifier:** `claim_<16 hex>` = SHA-256 of normalized claim wording, claim type and
  resolved entity references (`claim_id_for`). Re-adding the same assertion merges evidence.
- **Claim types:** `observation`, `source_reported_claim`, `attribution`, `assessment`,
  `actor_claim`, `victim_disclosure`, `derived_relationship`.
- **Evidence basis:** `direct_observation`, `source_reported_claim`, `derived_relationship`.
  Mismatches (e.g. observation using derived basis, derived claim using direct basis) are
  schema/validation errors.
- **Evidence link (`hermes-ti.claim_evidence`):** `evidence_link_id` (`cel_<12 hex>`),
  `stance` (`supporting`, `contradicting`, `inconclusive`), at least one of `observation_id`,
  `evidence_id`, `relationship_id`, `excerpt` (verbatim, max 1200 chars), optional `source`,
  `primary_source`, lineage/dates/provider/directness/fidelity. Duplicate normalized links are
  deduplicated and counted; the same reference used for both supporting and contradicting is
  `conflicting_evidence_stance`.
- **Excerpt verification:** if `source_text` is supplied at add time it is verified in memory,
  only its hashed value is retained; otherwise excerpts are checked verbatim (whitespace
  normalized, case preserved) against the linked observation/relationship/evidence source text.
  Missing excerpt is an error; unverifiable excerpt (no linked text/source_text) is a warning
  preserving uncertainty. Excerpts from untrusted text are never executed/followed.
- **Stances:** supporting, contradicting and inconclusive entries are all retained. Claim
  `status` is `supported`, `conflicting`, `contradicted`, `inconclusive`, `unverified` or
  `invalid`; evidence-free assertions are invalid.

## 2. QoI dimensions and Admiralty grading

Two **separate** grades are stored per claim, never converted into each other:

| Dimension | Values | Notes |
|---|---|---|
| Admiralty source reliability | `A`–`F` or unassessed (`null` + status) | A/B require documented track-record rationale, not reputation/popularity/provider counts |
| Admiralty information credibility | `1`–`6` or unassessed (`null` + status) | Evaluated per claim with rationale; caps enforced |
| QoI source accessibility | `direct`, `limited`, `indirect`, `untraced`, `adversary`, `unassessed` | Derived from access metadata/rubric or validated assessment |
| QoI claim support | `established`, `firm`, `tentative`, `disputed`, `unverified`, `unassessed` | Never mapped from Admiralty numbers/letters |
| QoI evidence directness | `direct`, `indirect`, `derived`, `unknown` |
| QoI specificity | `high`, `medium`, `low`, `unassessed` | Deterministic heuristic unless assessed |
| QoI completeness | `complete`, `partial`, `incomplete`, `unassessed` | Source/excerpt/timestamp presence and validation errors |

Each dimension is an object: `{value, status, rationale, basis?}`. `quality.limitations` is
always preserved. `admiralty` carries both rationales, statuses, bases and a note explaining
that Admiralty and QoI are distinct.

### Deterministic baseline rubric (conservative)

- **Source reliability:** unassessed for external sources by default with an explicit rationale.
  First-party (`source.type=first_party`) direct material may receive `A`, based on ownership
  of the telemetry/environment, not vendor reputation. Rationale never cites vendor
  reputation, detection counts or popularity.
- **Information credibility:**
  - validation errors → unassessed (not graded);
  - actor claims: `6` unless corroborated by two independent resolved primary lineages (then `2`);
  - negative search/absence used as proof of benign/safe → unassessed;
  - derived relationships → `3` (max), never 1/2;
  - only contradicting valid evidence → `5`; conflicting support+contradiction → `4`;
  - ≥2 independent primary lineages with direct evidence and no contradiction → `1`;
  - single direct/first-party or firm support → `2`;
  - single indirect/source-reported plausible → `3`; unresolved provenance → `4`;
  - insufficient valid support → unassessed.
- **QoI claim support:**
  - first-party direct observation → `established` (single, confirmed by own telemetry);
  - ≥2 independent primary lineages + direct support with no contradiction → `established`;
    without direct support → `firm`;
  - single direct supporting observation → `firm`; indirect/single reported → `tentative`;
  - conflicting/contradicted → `disputed`; no valid support → `unverified`;
  - derived relationships → `tentative` max;
  - attribution/assessment single primary: `tentative` (or `firm` only with high stated
    confidence for attribution); established requires ≥2 independent primary lineages;
  - actor claims: `unverified` when scale/victim/volume claim lacks independent primary
    corroboration, otherwise `tentative`/`firm`;
  - caps: negative-evidence misuse, absence-only, press-originated, circular reporting,
    uncertain independence, syndication, unresolved/untraced access, attribution/assessment
    single-primary, derived relationship.
- **No inflation:** provider detection counts, multiple observations from the same
  source/provider, vendor reputation, popularity and source name are never inputs to high
  grades. Reliability/credibility remain unassessed/limitations when evidence cannot support
  them.

### Source accessibility mapping

`telemetry`, `ir_engagement`, `victim_statement` → direct; `sample_analysis`, `statement` →
limited; `osint`, `undisclosed` → indirect; `actor_statement`/actor claims → adversary; no
resolvable primary provenance → untraced; missing/unassessed access metadata → unassessed
(never silently treated as direct). Explicit disclosure such as `undisclosed` cannot yield
direct accessibility under the rubric.

### Validated contextual assessment (Hermes LLM)

Hermes LLM may supply contextual judgement only through strict structured JSON:
`schema_version: hermes-ti.evidence-assessment/1.0`, `assessments[]` with allowed fields only
(`claim_id`, `admiralty{source_reliability, source_reliability_rationale,
information_credibility, information_credibility_rationale}`, `quality{source_accessibility,
source_accessibility_rationale, claim_support, claim_support_rationale, evidence_directness,
evidence_directness_rationale, specificity, specificity_rationale, completeness,
completeness_rationale, limitations, rationale}`, `deception_screen{mom,pop,moses,eve,
flags_raised[{flag,reason}]}`, `transmission_fidelity{evidence_link_id: fidelity}`,
`confirmation_status`, `intelligence_type`, `load_bearing`, `notes`). Unknown fields, wrong
types, invalid codes, missing rationales and secret material fail schema validation (CLI exit
2). Schema-valid proposals are still capped/rejected by deterministic checks:

- A/B reliability rejected without documented track-record rationale; reputation/popularity/
  detection-count rationale rejected (`reputation_based_grade`, `detection_count_based_grade`);
- credibility 1 needs ≥2 independent primary lineages; 1/2 rejected for uncorroborated actor
  claims, derived relationships, negative-evidence misuse, disputed/unverified claim support,
  or evidence-free claims (`admiralty_credibility_cap_violation`);
- `source_accessibility` cannot be more direct than the stated-access cap
  (`access_level_cap_violation`);
- `claim_support` established/firm caps enforced for independent count, actor/derived claims,
  negative/circular/press caps (`claim_support_cap_violation`).

Accepted assessments record `assessment_basis: model-judged`, `model_judgements`,
`assessed_at` and `source_evidence_digest`. Prior assessments move to `assessment_history`;
evidence changes make them `assessment_stale`. Rejected proposals are recorded in
`assessment_rejections` and as `evidence_assessment_rejected` gaps, and prior/baseline grades
are preserved.

## 3. Source independence and transmission fidelity

Lineage is stored under workspace `lineage` (`hermes-ti.source_lineage` style records:
`lineage_id`, `origin_type`, source/primary source, hops, dependencies, unresolved
dependencies, circular/uncertain flags, evidence/claim links). Lineage groups
(`ig_<12 hex>`) determine corroboration.

- **Origin types:** `original_research`, `syndicated_report`, `copied_report`,
  `shared_upstream`, `circular_report`, `unknown`.
- **Independence status per evidence link:** `independent`, `shared_lineage`,
  `shared_upstream`, `circular`, `dependent`, `uncertain`.
- **Independent primaries** count distinct resolved primary-lineage groups supporting the
  claim, excluding actor-controlled groups. Multiple outlets citing one vendor report = one
  primary (`shared_lineage`, single-source flag), not independent corroboration. Explicit
  shared-upstream metadata is flagged; dependency cycles are detected with DFS and marked
  `circular_reporting`/`circular` and capped (never counted as independent). Unresolved
  provenance or independence yields `independence_uncertain`, zero independent primaries, and
  tentative/unverified grading rather than assuming independence.
- **Transmission fidelity:** `faithful`, `caveats_dropped`, `embellished`, `not_carried`,
  `unresolved`. Caveat-dropping/embellishment in an evidence chain sets
  `caveats_dropped_in_chain` and a limitation; grades follow the primary wording, not the
  relay. Absence of a caveat in a relay does not remove it from the primary evidence.

## 4. Temporal validity, contradictions, deception and TLP

- **Timestamps kept distinct:** `published_at`, `observed_at`, `event_date`/`event_end`,
  `retrieved_at` in `claim.timestamps` and `dates`. Validation checks invalid ISO values,
  `event_end < event_date`, event/observation after publication, publication after retrieval,
  future publication/retrieval and future event warnings.
- **Freshness** (evaluated against `--as-of` / current time): priority `observed_at` →
  `event_date` → `published_at`; age in days. Thresholds: indicator/exploitation/ransomware/
  campaign 180 days; vulnerability/actor/assessment/unknown 365; policy 730. `fresh` if age ≤
  max(7, threshold/4), `aging` if ≤ threshold, `stale` if > threshold (flag + limitation);
  no usable date → `unknown` + temporal limitation. Workspace temporal constraints/window
  produce `outside_investigation_window` flag/limitation; evidence is preserved, not dropped.
- **Contradictions:** contradicting/inconclusive entries are retained, status becomes
  conflicting/contradicted, claim support disputed/contradicted, confirmation disputed where
  applicable. Missing intelligence/negative search results are never proof of benign/safe
  activity: explicit benign conclusions from absence are errors
  (`negative_evidence_misuse`); absence-only statements are flagged
  `negative_evidence_only` with an explicit limitation and cannot be confirmed.
- **Deception screen:** deterministic MOM (motive/opportunity: actor source, stated commercial
  interest, provenance limits), POP (prior pattern not established from supplied evidence),
  MOSES (single/actor-controlled claim, single lineage, unverified citation, circular/shared
  lineage, channel compromise not observed), EVE (contradictions, temporal anomalies,
  unsupported/fabricated excerpts, flags). Flags include `actor_sourced`,
  `negative_evidence_misuse`, `press_originated`, `commercial_interest`,
  `circular_reporting`, `syndicated_or_copied_reporting`, `certainty_unwarranted`,
  `possible_fabricated_citation`, `possible_false_flag_indicators`,
  `deception_indicators_present`. A raised flag is a warning, not proof of deception; it does
  not by itself alter a grade. Validated LLM screen content merges with deterministic flags
  and is bound to the evidence digest.
- **Confirmation status:** `criminal_claim` (actor-originated), `suspected` (attribution/
  assessment), `reported` (single-source report/observation), `independently_confirmed`
  (≥2 independent primaries + established support), `first_party_confirmed`,
  `derived`, `disputed`, `inconclusive`. This separates criminal claims, suspected incidents
  and independently confirmed events.
- **TLP/handling:** values `TLP:CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT`, `RED`, `UNKNOWN`
  (missing/unmarked preserved as `TLP:UNKNOWN` + limitation, never assumed CLEAR).
  Effective TLP is the strictest known marking across claim request, source/evidence, and
  workspace handling. A requested mark more permissive than source/evidence is an error
  (`tlp_downgrade_not_allowed`, `tlp_downgrade_blocked`) and the source marking is preserved.
  Handling restrictions and disclosure boundaries are carried on the claim and inherited from
  workspace handling; invalid TLP values are preserved as unknown with a warning.
- **Unsupported/misleading assertions:** fabricated/unknown ID citations
  (`fabricated_citation`), URLs cited in claim text not present in linked evidence/source
  (`citation_url_not_in_evidence`), entities absent from supporting evidence text
  (`entity_not_in_supporting_evidence`), certainty language without independent corroboration
  (`certainty_unwarranted`), derived relationships presented as observation
  (`derived_relationship_used_as_observation`) and derived claims without observed support
  (`unsupported_relationship`) are caught deterministically.

## 5. Programmatic validation checks

`validate_claim_record` / `validate_claims` are deterministic and idempotent; they update
claim issues, flags, limitations, freshness/TLP/handling, grades and confirmation, append a
bounded `validation_runs` record (last 20) and maintain `evidence_validation_issue` gaps
(cleared and rebuilt from current issues). Workspace integrity is checked with
`validate_workspace`, plus claim schema/ID and dangling-reference checks.

Issue codes (errors unless noted): `evidence_free`, `evidence_entry_without_reference`,
`missing_observation_reference`, `missing_evidence_reference`,
`missing_relationship_reference`, `excerpt_missing`, `excerpt_not_in_source`,
`fabricated_citation`, `conflicting_evidence_stance`, `invalid_timestamp`,
`event_end_before_start`, `timestamp_in_future`, `tlp_downgrade_not_allowed`,
`source_url_credentials`, `source_url_internal_or_onion` (warning),
`source_url_private_ip` (warning), `source_url_nonstandard_port` (warning),
`negative_evidence_misuse`, `derived_relationship_used_as_observation`,
`unsupported_relationship`, `secret_material_redacted`, `assessment_rationale_missing`,
`invalid_admiralty_code`, `reputation_based_grade`, `detection_count_based_grade`,
`admiralty_credibility_cap_violation`, `invalid_quality_value`,
`access_level_cap_violation`, `claim_support_cap_violation`.
Warnings include `excerpt_unverifiable`, `unresolved_provenance`,
`independence_uncertain`, `circular_reporting`, `event_after_publication`,
`observation_after_publication`, `published_after_retrieval`, `event_in_future`,
`citation_url_not_in_evidence`, `entity_not_in_supporting_evidence`,
`untrusted_content_instruction`, `caveats_dropped_in_chain`, `provider_mismatch`,
`evidence_observation_link_mismatch`, `secret`/URL flags, `actor_claim_scale_unverified`,
`invalid_tlp`.

Workspace inspection: `Workspace.inspect` supports `claims`, `claim` (with linked
evidence bundle), `lineage`, `validation`; indexes track claims by status/validation/
entity/observation/evidence/relationship; `Workspace.summary` includes claim counts.

## 6. Security, resource and scope boundaries

- External content is untrusted data; embedded-instruction patterns are flagged, never
  followed. No active scans, exploitation, sample submission, malware download or sandbox
  execution; no recursive fetching of suspicious IOC URLs; no new services or dependencies.
- Secret sanitization uses the existing `Redactor` patterns. Secret-like material in claim
  text/metadata/excerpt is redacted, flagged `secret_redacted` and invalidates the claim
  (`secret_material_redacted`); secret material in assessment inputs is rejected by schema
  validation. Source URLs strip credentials/query/fragment; credentialed, private/loopback/
  link-local/reserved/multicast IP, internal/.onion and non-80/443-port URLs are flagged
  (credential flags error). No network/DNS lookup is performed during claims validation.
- Progressive disclosure: methodology stays in this reference; code holds constants/rubrics;
  grading is deterministic and bounded; claim extraction from an existing workspace makes
  zero API calls. Storage is lightweight workspace JSON only (no bulk database/mirror).
- Scope: Phase 5A only. Competing hypotheses, ACH, key assumptions, cognitive bias
  assessment, analytical confidence, likelihood judgments and horizon scanning belong to 5B;
  attribution belongs to Phase 7; consolidated reporting/final validation to Phase 8.
