# Intelligence Reasoning CLI & Structured Inputs (Phase 5B)

`ti.py reason` validates and stores structured analytical reasoning on an existing Hermes TI
workspace containing Phase 5A claims (and optionally evidence validation results). No new
services, dependencies or API calls; deterministic software handles evidence linkage, ACH
scoring, caps, citations, capability validation, follow-ups and history.

## Commands

```bash
cd /root/.agents/skills/threat-intelligence/scripts

# Proportionate methodology selection (no workspace writes)
python3 ti.py reason --methods --question "Is evil.example.com malicious?" \
  --intelligence-level technical --threat-context ioc --claim-count 1 --json
python3 ti.py reason --workspace case.json --methods \
  --question "Assess Malaysia healthcare threat landscape" --intelligence-level strategic \
  --threat-context geographic --threat-context sector --json

# Apply structured reasoning assessment (single object, list or envelope)
python3 ti.py reason --workspace case.json --assess-file assessment.json --json

# Inspect
python3 ti.py reason --workspace case.json --inspect summary
python3 ti.py reason --workspace case.json --inspect current
python3 ti.py reason --workspace case.json --inspect assessment --id ras_0123456789ab --json
python3 ti.py reason --workspace case.json --inspect assessments --json
python3 ti.py reason --workspace case.json --inspect history --id ras_0123456789ab --json
python3 ti.py reason --workspace case.json --inspect rejections --json
python3 ti.py reason --workspace case.json --inspect methods --json
python3 ti.py workspace --file case.json --inspect reasoning --json
python3 ti.py workspace --file case.json --inspect assessments --json
python3 ti.py schema reasoning_assessment
```

| Option | Meaning |
|---|---|
| `--workspace PATH` | Existing workspace JSON (required unless `--methods`) |
| `--methods` | Recommend proportionate method profile/methods (no mutation) |
| `--question TEXT`, `--intelligence-level {technical,tactical,operational,strategic}`, `--threat-context VALUE` (repeatable), `--claim-count N` | Inputs for `--methods`; `--claim-count` defaults to workspace claims if `--workspace` given |
| `--assess-file PATH` | Strict structured reasoning assessment: single object, list, or `{"schema_version":"hermes-ti.reasoning-assessment/1.0","assessments":[...]}` |
| `--inspect {summary,current,assessments,assessment,history,rejections,methods}` | View mode (default summary); `--id` selects assessment for `current`/`assessment`/`history` |
| `--json`, `--output PATH` | JSON output / write output JSON |

Exit codes: `0` accepted successfully (warnings allowed) or read-only inspect/methods; `1`
semantic validation/caps rejected one or more proposals (rejection preserved in
history/rejections/gaps; previous accepted version retained); `2` schema/input/workspace/JSON/
CLI error (no state saved for schema error).

Output of `--assess-file --json`: `{results:[{assessment_id, accepted, version,
validation_status, errors:[{code,message}], warnings:[...], follow_up_recommendations}],
accepted, rejected, summary}`. `summary` is `hermes-ti.reasoning-summary/1.0` with counts by
level/profile/confidence/likelihood/context, history versions, rejections and last run.

## Strict assessment input

Allowed top-level fields only (`unknown field` → exit 2):
`schema_version`, `assessment_id` (optional; must match deterministic `ras_<12hex>`),
`analytical_question` (required), `intelligence_level` (default `technical`),
`threat_context[]`, `method_profile`, `methodologies_used[]`, `claims[]` (valid Phase 5A
`claim_...` IDs), `hypotheses[]`, `assumptions[]`, `ach`, `alternative_analysis[]`,
`bias_checks[]`, `confidence` (required), `likelihood` (required), `statements[]`,
`key_judgments[]`, `threat_assessment`, `indicators[]`, `gaps[]`, `recommendations[]`,
`horizon_scan`, `limitations[]`, `insufficient_evidence` (bool), `notes`, `revision_reason`.

Methods: `ach`, `key_assumptions`, `alternative_analysis`, `bias_check`, `gap_analysis`,
`horizon_scan`; profiles: `lightweight`, `structured`, `ach_full`. Level `technical` +
`ioc` simple lookups default to `lightweight` and do not require ACH; complex/strategic
questions default to `structured`/`ach_full`. Explicit methods require corresponding content.
All text is scanned for embedded-instruction and secret material; such input is rejected.

### Lightweight simple example

```json
{
  "schema_version": "hermes-ti.reasoning-assessment/1.0",
  "analytical_question": "Simple IOC triage: what does the available record establish about evil.example.com?",
  "intelligence_level": "technical",
  "threat_context": ["ioc"],
  "claims": ["claim_0123456789abcdef"],
  "confidence": {"level": "low", "rationale": "Single observation with unassessed source access; no independent corroboration."},
  "likelihood": {"level": "roughly even", "rationale": "Record does not clearly establish malicious operational role."},
  "statements": [{
    "statement_id": "s1",
    "text": "The linked observation reports DNS attributes for evil.example.com.",
    "statement_type": "observed",
    "claim_ids": ["claim_0123456789abcdef"],
    "rationale": "Directly linked observation claim."
  }],
  "key_judgments": [{
    "judgment_id": "j1",
    "statement": "The record documents DNS attributes but does not establish malicious intent.",
    "statement_type": "derived",
    "confidence_level": "low",
    "claim_ids": ["claim_0123456789abcdef"],
    "rationale": "Single-source limited observation."
  }],
  "indicators": [{
    "indicator_id": "ind1",
    "statement": "Independent passive DNS or reputation evidence linking the domain to malicious infrastructure.",
    "direction": "strengthen",
    "target_judgment_id": "j1",
    "observability": "medium",
    "timeframe": "0-30d",
    "rationale": "Would strengthen the malicious-infrastructure judgment.",
    "collection_capability": "passive_dns"
  }],
  "gaps": [{"gap_id": "g1", "description": "No independent historical infrastructure or reputation evidence.",
            "gap_type": "evidence", "impact": "medium", "priority": "medium",
            "recommendation": "Correlate passive DNS and infrastructure history."}],
  "limitations": ["Single provider observation only"]
}
```

### Structured / full-ACH fields

```json
{
  "analytical_question": "Which explanation best fits the infrastructure overlap?",
  "intelligence_level": "tactical",
  "threat_context": ["campaign"],
  "method_profile": "ach_full",
  "methodologies_used": ["ach", "key_assumptions", "alternative_analysis", "bias_check", "gap_analysis", "horizon_scan"],
  "claims": ["claim_...", "claim_..."],
  "confidence": {"level": "moderate", "rationale": "Multiple observations; unresolved alternatives keep confidence moderate."},
  "likelihood": {"level": "roughly even", "rationale": "Competing hypotheses remain plausible."},
  "hypotheses": [
    {"hypothesis_id": "H1", "statement": "Shared service compromise explains the overlap.", "hypothesis_type": "primary", "status": "active", "rationale": "Fewer actor assumptions."},
    {"hypothesis_id": "H2", "statement": "One actor operates both nodes.", "hypothesis_type": "alternative", "status": "active"},
    {"hypothesis_id": "H3", "statement": "Insufficient evidence to distinguish.", "hypothesis_type": "unknown_outcome", "status": "active"}
  ],
  "assumptions": [
    {"assumption_id": "a1", "statement": "Observations cover the same time window.", "status": "plausible",
     "impact": "high", "testable": true, "claim_ids": ["claim_..."], "rationale": "Collection scope not independently audited."}
  ],
  "ach": {
    "matrix": [
      {"hypothesis_id": "H1", "claim_id": "claim_...", "stance": "supports", "relevance": "high", "diagnostic_value": "high", "deception_risk": "low", "rationale": "Consistent with H1."},
      {"hypothesis_id": "H2", "claim_id": "claim_...", "stance": "contradicts", "relevance": "high", "diagnostic_value": "high", "deception_risk": "low", "rationale": "Weakens direct actor control."},
      {"hypothesis_id": "H3", "claim_id": "claim_...", "stance": "inconclusive", "relevance": "medium", "diagnostic_value": "high", "deception_risk": "unassessed"}
    ],
    "favored_hypotheses": ["H1"],
    "notes": "Least-inconsistency selection, not support count."
  },
  "alternative_analysis": [
    {"analysis_id": "alt1", "alternative_hypothesis_id": "H2", "alternative_explanation": "One actor operates both nodes.",
     "argument": "Shared infrastructure can reflect one operator.", "supporting_claim_ids": ["claim_..."],
     "defeating_claim_ids": ["claim_..."], "assessment": "Weakened but not eliminated.", "rationale": "Devil's advocacy."}
  ],
  "bias_checks": [
    {"bias": "confirmation_bias", "present": "possible", "rationale": "Overlap tempts premature attribution.",
     "mitigation": "Contradicting rows and unknown-outcome hypothesis included."}
  ],
  "statements": [
    {"statement_id": "s1", "text": "Vendor X observed resolution to 203.0.113.10.", "statement_type": "observed",
     "claim_ids": ["claim_..."], "rationale": "Direct observation."}
  ],
  "key_judgments": [
    {"judgment_id": "j1", "statement": "Shared-service compromise is more consistent with evidence than direct actor operation, but the question is not resolved.",
     "statement_type": "inferred", "confidence_level": "moderate", "claim_ids": ["claim_...", "claim_..."],
     "assumption_ids": ["a1"], "hypothesis_ids": ["H1", "H2", "H3"], "rationale": "Least-inconsistent hypothesis; no actor attribution."}
  ],
  "threat_assessment": {"level": "moderate", "rationale": "Suspicious overlap; identity/intent unresolved.",
                        "timeframe": "current", "drivers": ["Shared infrastructure"], "limitations": ["Limited observations"],
                        "claim_ids": ["claim_..."]},
  "indicators": [
    {"indicator_id": "ind1", "statement": "Independent telemetry showing direct actor control of both nodes.",
     "direction": "weaken", "target_hypothesis_id": "H1", "observability": "medium", "timeframe": "0-30d",
     "rationale": "Would favor H2.", "collection_capability": "passive_dns"}
  ],
  "gaps": [
    {"gap_id": "g1", "description": "No historical passive DNS/certificate timeline.", "gap_type": "evidence",
     "impact": "high", "priority": "high", "related_hypothesis_ids": ["H1", "H2"], "related_claim_ids": ["claim_..."],
     "recommendation": "Collect historical passive DNS and certificate linkage."}
  ],
  "recommendations": [
    {"recommendation_id": "r1", "action": "Correlate passive DNS history.", "capability": "passive_dns",
     "priority": "high", "rationale": "Tests H1 vs H2.", "linked_gap_ids": ["g1"], "linked_hypothesis_ids": ["H1", "H2"]}
  ],
  "horizon_scan": {
    "time_horizon": "3-12m",
    "trends": [{"trend_id": "t1", "statement": "Shared-service compromise may be misattributed to a single actor.",
                "timeframe": "3-12m", "direction": "emerging", "likelihood": "roughly even", "confidence": "low",
                "drivers": ["Attribution pressure"], "uncertainties": ["Limited data"], "indicators": ["New incident reports"],
                "claim_ids": ["claim_..."], "assumption_ids": ["a1"], "rationale": "Provisional horizon inference."}],
    "emerging_risks": [{"risk_id": "rsk1", "statement": "Premature attribution could misdirect response.",
                        "timeframe": "0-30d", "likelihood": "unlikely", "confidence": "low",
                        "rationale": "Ambiguity risk.", "claim_ids": ["claim_..."], "assumption_ids": ["a1"]}],
    "weak_signals": [{"signal_id": "ws1", "statement": "Single unverified mention of shared hosting compromise.",
                      "rationale": "Hypothetical weak signal only.", "claim_ids": [], "confidence": "low"}],
    "limitations": ["Horizon items provisional."]
  },
  "limitations": ["Limited independent corroboration"]
}
```

## Field rules (strict)

- **Hypotheses:** `hypothesis_id`, `statement`, `hypothesis_type` (`primary|alternative|unknown_outcome`), `status` (`active|weakened|rejected|unassessed`), optional `rationale`, `claim_ids`, `assumptions`, `limitations`. ACH requires ≥2 hypotheses and an alternative/unknown_outcome.
- **ACH rows:** `hypothesis_id`, `claim_id` (required); optional `evidence_id`, `observation_id`, `stance` (required: `supports|contradicts|neutral|inconclusive`), `relevance`, `diagnostic_value` (`high|medium|low`), `deception_risk` (`low|medium|high|unknown|unassessed`), `rationale`.
- **Assumptions:** `assumption_id`, `statement`, `status` (`validated|plausible|uncertain|invalidated|unassessed`), `impact` (`high|medium|low`), `testable` (bool), optional `claim_ids`, `rationale`.
- **Alternative analysis:** `analysis_id`, optional `alternative_hypothesis_id` (must be alternative/unknown), `alternative_explanation`, optional `argument`, `supporting_claim_ids`, `defeating_claim_ids`, `assessment`, `rationale`.
- **Bias checks:** `bias` (`confirmation_bias|anchoring_bias|availability_bias|mirror_imaging|groupthink|hindsight_bias|overconfidence|selection_bias|base_rate_neglect|circular_reporting|other`), `present` (`yes|possible|no|unassessed`), `rationale`, optional `mitigation` (required for yes/possible).
- **Confidence:** `{level: high|moderate|low|unassessed, rationale, basis?}`; **Likelihood:** `{level: almost no chance|very unlikely|unlikely|roughly even|likely|very likely|almost certain|insufficient_evidence|unknown|unassessed, rationale, timeframe?}`. No numeric probabilities; no Admiralty→confidence conversion.
- **Statements:** `statement_id`, `text`, `statement_type` (`observed|derived|inferred|hypothetical`), optional `claim_ids`, `assumption_ids`, `hypothesis_id`, `rationale`, `limitations`. Observed requires a direct-observation claim; derived requires valid claims; inferred requires claims/assumptions + rationale; hypothetical may be claim-free but is flagged/limited.
- **Key judgments:** `judgment_id`, `statement`, `statement_type`, `confidence_level`, optional `likelihood_level`, `claim_ids`, `assumption_ids`, `hypothesis_ids`, `limitations`, `rationale`, `insufficient_evidence` (bool; permits no claims only with low/unassessed confidence), `change_indicators`.
- **Threat assessment:** `level` (`low|moderate|high|severe|unknown|unassessed`), `rationale`, optional `timeframe`, `drivers`, `limitations`, `claim_ids`.
- **Indicators:** `indicator_id`, `statement`, `direction` (`strengthen|weaken|change|confirm|refute`), optional `target_hypothesis_id`/`target_judgment_id`, `observability`, `timeframe`, `rationale`, `collection_capability` (must be an existing planner capability). Required for operational/strategic/full-ACH.
- **Gaps:** `gap_id`, `description`, `gap_type` (`evidence|collection|analytical|temporal|source_independence|coverage|other`), `impact` (`high|medium|low`), optional `priority` (`high|medium|low`), `related_hypothesis_ids`, `related_claim_ids`, `recommendation`.
- **Recommendations:** `recommendation_id`, `action`, optional `capability` (must exist in existing planner `CAPABILITY_DESCRIPTIONS`), `priority`, `rationale`, `linked_gap_ids`, `linked_hypothesis_ids`, `source`. Deterministic `follow_up_recommendations` are always computed and stored separately.
- **Horizon scan:** `time_horizon`, `trends[]` (`trend_id`, `statement`, `timeframe`, `direction` (`increasing|decreasing|stable|uncertain|emerging`), `likelihood`, `confidence`, `drivers`, `uncertainties`, `indicators`, `claim_ids`, `assumption_ids`, `rationale`), `emerging_risks[]` (`risk_id`, `statement`, `timeframe`, `likelihood`, `confidence`, `rationale`, `claim_ids`, `assumption_ids`), `weak_signals[]` (`signal_id`, `statement`, `rationale`, `claim_ids`, `assumption_ids`, `hypothesis_id`, `confidence`), `limitations`.
- **Citations/security:** unknown IDs in any text are rejected (`fabricated_citation`); unsupported URLs warn; embedded instructions and secret material cause schema error (exit 2).

## Schemas & workspace additions

`ti.py schema reasoning_assessment|reasoning_hypothesis|reasoning_ach|reasoning_ach_row|reasoning_assumption|reasoning_alternative_analysis|reasoning_bias_check|reasoning_confidence|reasoning_likelihood|reasoning_statement|reasoning_key_judgment|reasoning_threat_assessment|reasoning_indicator|reasoning_gap|reasoning_recommendation|reasoning_horizon_scan|reasoning_validation_run|reasoning_rejection`.

Workspace additions: `assessments`, `reasoning_history`, `reasoning_rejections`,
`reasoning_runs`; indexes `assessments_by_id`, `assessments_by_level`,
`assessments_by_profile`; `Workspace.inspect` supports `reasoning`, `assessments`,
`assessment`; `summary()["counts"]` includes `assessments`, `reasoning_rejections`,
`reasoning_runs`.

## Limits / negative controls

- No provider network calls, scans, exploitation, downloads or new persistence beyond
  lightweight workspace JSON; reasoning runs offline on extracted claims.
- Low confidence/unassessed/insufficient_evidence and unknown_outcome hypotheses are preserved
  rather than forced into false certainty; proposals violating caps/citations/attribution/
  causal/evidence rules are rejected and retained in history/rejections/gaps.
- Existing Phase 5A claim validation remains the source of truth for claim grades, lineage and
  excerpt integrity; reasoning does not mutate claims/evidence storage.
