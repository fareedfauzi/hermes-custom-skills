# Evidence CLI & Structured Inputs (Phase 5A)

Commands operate on an existing Phase 4 investigation workspace JSON; no new services or
dependencies. All execution is offline/deterministic for claims/validation; extraction reads
observations/relationships already in the workspace (zero API calls).

## `ti.py claims`

```bash
cd /root/.agents/skills/threat-intelligence/scripts

# Extract atomic claims deterministically from existing observations (limit = max observations/claims)
python3 ti.py claims --workspace case.json --extract --limit 25 --tlp TLP:AMBER --validate --json

# Add strict structured claims and validate
python3 ti.py claims --workspace case.json --add-file claims.json --validate --json

# Apply structured contextual evidence assessment (Hermes LLM proposal, deterministic capped)
python3 ti.py claims --workspace case.json --assess-file assessments.json --json

# Inspect
python3 ti.py claims --workspace case.json --inspect summary
python3 ti.py claims --workspace case.json --inspect claims
python3 ti.py claims --workspace case.json --inspect claim --id claim_0123456789abcdef
python3 ti.py claims --workspace case.json --inspect lineage --id lin_0123456789
python3 ti.py claims --workspace case.json --inspect validation
python3 ti.py claims --workspace case.json --inspect gaps
python3 ti.py workspace --file case.json --inspect claims --json
python3 ti.py schema claim
python3 ti.py schema evidence_validation_run
```

Options:

| Option | Meaning |
|---|---|
| `--workspace PATH` | Existing investigation workspace (required) |
| `--extract` | Extract/link claims from existing observations/relationships; skips observations with no verifiable excerpt |
| `--limit N` | Max observations/claims extracted (default 25, 1..500) |
| `--entity VALUE` | Extraction filter: entity id/value (no API calls) |
| `--provider ID` | Extraction filter: provider id |
| `--add-file PATH` | Claims JSON list or `{ "claims": [...] }` (strict fields; schema errors exit 2) |
| `--assess-file PATH` | Assessment envelope `{schema_version, assessments:[...]}` (strict; schema errors exit 2) |
| `--validate` | Run deterministic validation and save workspace |
| `--tlp {CLEAR,GREEN,AMBER,AMBER+STRICT,RED}` | Explicit TLP marking; applied to workspace handling and extracted claims |
| `--handling-restrictions TEXT` | Append handling restriction (repeatable) |
| `--disclosure-boundaries TEXT` | Append disclosure boundary (repeatable) |
| `--as-of ISO` | Reference time for freshness/temporal checks (default now) |
| `--inspect {summary,claims,claim,lineage,validation,gaps}` | Output view (default summary) |
| `--id ID` | Claim/lineage/validation-run ID for inspect |
| `--json` | JSON output |
| `--output PATH` | Write selected view JSON |

Exit codes: `0` success (warnings do not fail); `1` validation errors for add/extract/validate
commands, or a proposed assessment was rejected/capped by deterministic checks; `2` invalid
workspace/JSON/schema/CLI usage.

Status values: `validation_status` = `valid`, `valid_with_warnings`, `invalid`;
`status` = `supported`, `conflicting`, `contradicted`, `inconclusive`, `unverified`,
`invalid`; `confirmation_status` = `criminal_claim`, `suspected`, `reported`,
`independently_confirmed`, `first_party_confirmed`, `derived`, `disputed`, `inconclusive`.

## Claims input (`--add-file`)

Strict allowed fields only; unknown fields → exit 2. `claim` (or `claim_text`) required;
`claim_type` in `observation`, `source_reported_claim`, `attribution`, `assessment`,
`actor_claim`, `victim_disclosure`, `derived_relationship`. `evidence` is a list of entries
each requiring `excerpt` and at least one `observation_id` / `evidence_id` /
`relationship_id`. Excerpts must be verbatim in the linked source text (whitespace normalized)
or in optional transient `source_text` (not stored; hash retained). `evidence_basis` defaults:
observation → `direct_observation`; derived_relationship → `derived_relationship`; else
`source_reported_claim`.

```json
{
  "claims": [{
    "claim": "Vendor X observed evil.example.com resolving to 203.0.113.10 on 2026-12-10.",
    "claim_type": "observation",
    "evidence_basis": "direct_observation",
    "entities": ["evil.example.com"],
    "intelligence_type": "indicator",
    "load_bearing": true,
    "dates": {"published_at": "2026-12-10", "observed_at": "2026-12-10", "retrieved_at": "2026-12-20T10:00:00Z"},
    "source": {"org": "Vendor X", "type": "vendor", "access": "telemetry",
               "url": "https://vendorx.example/report", "title": "Report",
               "published_at": "2026-12-10", "interest": "independent", "tlp": "TLP:AMBER"},
    "evidence": [{
      "stance": "supporting",
      "observation_id": "obs_0123456789abcdef",
      "evidence_id": "ev_0123456789abcdef",
      "excerpt": "Vendor X observed evil.example.com resolving to 203.0.113.10 on 2026-12-10.",
      "dates": {"observed_at": "2026-12-10"}
    }],
    "tlp": "TLP:AMBER",
    "handling_restrictions": ["case handling only"],
    "disclosure_boundaries": ["customer and SOC"]
  }]
}
```

Additional input fields: `claim_id` (must match deterministic ID if supplied), `source`,
`lineage{origin_type, primary_source, derived_from[], upstream_url, ...}`, `excerpt` (optional
claim-level excerpt), `handling_restrictions`, `disclosure_boundaries`, `stated_confidence`,
`notes`. Evidence entries allow `stance`, `observation_id`, `evidence_id`,
`relationship_id`, `excerpt`, `source`, `primary_source`, `lineage`, `origin_type`,
`derived_from`, `published_at`/`observed_at`/`event_date`/`event_end`/`retrieved_at`/`dates`,
`directness`, `fidelity`, `tlp`, `provider`, `source_url`, `notes`, transient `source_text`.

- Supporting/contradicting/inconclusive entries are preserved; contradictory entries yield
  `conflicting`/`contradicted` statuses.
- An `actor_claim` with actor source (`type: actor`, `access: actor_statement`, `interest:
  actor`) is graded adversary access, credibility 6 unless independently corroborated, and
  confirmation `criminal_claim`.
- `derived_relationship` claims require a derived/tentative relationship with observed
  support in the workspace; otherwise `unsupported_relationship` error and `derived_only`
  flag. Observed claims cannot rely on derived relationships as direct observations.
- Source URLs with credentials are errors; private/loopback/internal/non-standard-port URLs are
  warnings (`url_flags`). Secret-like text is redacted and makes the claim invalid.
- Negative search/absence conclusions (“no malware found, therefore benign”) are errors;
  absence-only observations are flagged/limited.

## Assessment input (`--assess-file`)

`schema_version` must be `hermes-ti.evidence-assessment/1.0` (or omitted envelope key).
Every item requires `claim_id` existing in workspace. Allowed top-level keys:
`claim_id`, `admiralty`, `quality`, `deception_screen`, `transmission_fidelity`,
`confirmation_status`, `intelligence_type`, `load_bearing`, `notes`. Unknown fields, wrong
types, invalid codes, missing rationales for assessed grades, or secret material → schema
invalid (exit 2). Valid proposals may still be rejected/capped by deterministic validation
(exit 1; `assessment_rejections` + `evidence_assessment_rejected` gap, prior grades kept).

```json
{
  "schema_version": "hermes-ti.evidence-assessment/1.0",
  "assessments": [{
    "claim_id": "claim_0123456789abcdef",
    "admiralty": {
      "source_reliability": "B",
      "source_reliability_rationale": "Documented track record and audit of this source; no retractions in supplied record.",
      "information_credibility": 2,
      "information_credibility_rationale": "Single direct telemetry observation consistent with supplied evidence."
    },
    "quality": {
      "source_accessibility": "direct",
      "source_accessibility_rationale": "Source reports its own telemetry.",
      "claim_support": "firm",
      "claim_support_rationale": "Single direct observation; not independently corroborated.",
      "evidence_directness": "direct",
      "evidence_directness_rationale": "Direct telemetry observation.",
      "specificity": "high",
      "specificity_rationale": "Entity, IP and date are specified.",
      "completeness": "complete",
      "completeness_rationale": "Source, excerpt and timestamps present.",
      "limitations": ["single source lineage"],
      "rationale": "Grades follow the rubric caps; reliability is unassessed elsewhere."
    },
    "deception_screen": {
      "mom": "Vendor has commercial interest in the product cited.",
      "pop": "Not established from supplied evidence.",
      "moses": "Single source; no channel compromise observed.",
      "eve": "Timestamps consistent; excerpt verified.",
      "flags_raised": [{"flag": "commercial_interest", "reason": "Commercial interest stated."}]
    },
    "transmission_fidelity": {"cel_0123456789": "faithful"},
    "load_bearing": true,
    "notes": "Contextual model judgement; deterministic validation applied."
  }]
}
```

Admiralty reliability may be `A`–`F` or null/`unassessed`; credibility `1`–`6` or null/
`unassessed`. QoI values: accessibility `direct|limited|indirect|untraced|adversary|unassessed`;
support `established|firm|tentative|disputed|unverified|unassessed`; directness
`direct|indirect|derived|unknown`; specificity `high|medium|low|unassessed`; completeness
`complete|partial|incomplete|unassessed`. For each non-unassessed value a `*_rationale` is
required. A/B reliability needs documented track-record/audit rationale; credibility 1 needs
≥2 independent primary lineages; caps reject unsupported grades. Accepted assessments carry
`assessment_basis: model-judged`, `model_judgements`, `assessed_at`,
`source_evidence_digest`; old ones go to `assessment_history` and evidence changes mark
`assessment_stale`.

## Inspect output shape (summary)

`claims` CLI `--inspect summary --json` returns `hermes-ti.claims-summary/1.0`: claim counts,
by status, by validation status, Admiralty reliability/credibility histograms, lineage record
count, validation runs, last validation summary (`run_id`, `errors`, `warnings`, `status`,
`workspace_errors`), handling, unassessed counts and `assessment_rejections`.
`--inspect claim --id claim_...` returns `{claim, linked_evidence}` where linked evidence
bundles are resolved from existing workspace evidence without duplication.

## Schema field names

`ti.py schema claim` prints the atomic claim field list. Other keys:
`claim_evidence`, `claim_quality`, `admiralty_grade`, `source_lineage`,
`evidence_validation_issue`, `evidence_validation_run`, `evidence_assessment`,
`evidence_handling`, `workspace` (now includes `claims`, `lineage`, `handling`,
`validation_runs`).

## Limits / negative controls

- No network requests, scanning, fetching, sample submission, or persistent bulk storage.
- `--extract` skips observations with no verifiable excerpt; no fabricated excerpts are
  generated.
- Missing intelligence/negative results never confirm benign activity; derived claims are at
  best tentative; actor claims remain criminal claims; unknown/unassessed grades are
  preserved with status and rationale.
