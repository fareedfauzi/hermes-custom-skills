# Normalized Schemas and Provenance (Hermes TI Phase 2A)

All normalized objects carry `schema_version: "hermes-ti/1.0"`. Implementations live in `scripts/ti_lib/schemas.py`; `ti.py schema` prints these field lists.

## Query

| Field | Meaning |
|---|---|
| `query_id` | Deterministic `q_<hash>` of provider + canonical indicator + options |
| `provider` | Registry provider id |
| `indicator` | Normalized Entity object |
| `options` | Provider-independent query options (limit, time window, pivots) |
| `created_at` | UTC retrieval/creation timestamp |

## Entity

`{schema_version, type, value, canonical, valid, reason}`

Supported types: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `cve`, `asn`. Normalization: refang (`hxxp`, `[.]`, `[:]`, `[@]`), lowercase domains/hashes, IDNA ASCII domains, strip trailing dot, canonical URL scheme/host/path (fragment removed), uppercase CVE, `AS<number>` for ASN. Invalid values return `valid: false` with a reason; never silently coerced.

## Observation

| Field | Meaning |
|---|---|
| `observation_id` | Deterministic `obs_<hash>` of provider + entity + attribute + value + type + verdict |
| `query_id`, `provider` | Query and source provenance |
| `entity` | Normalized Entity |
| `attribute`, `value` | Finding attribute (e.g., `reputation`, `asn`, `registrar`, `last_analysis_stats`) and value |
| `observation_type` | e.g., `enrichment`, `resolution`, `verdict`, `sighting` |
| `verdict`, `confidence` | Provider-reported verdict and confidence language (do not average) |
| `first_seen`, `last_seen`, `retrieved_at` | ISO-8601 UTC timestamps; missing source timestamps stay `null` |
| `provider_fields` | Provider-specific fields preserved verbatim (e.g., VT analysis stats, Etugen risk score) |
| `evidence_refs` | List of evidence references; at least one is created when absent |

### Deduplication and conflicts

`dedupe_observations` merges only exact duplicates on `(provider, entity.type, entity.canonical, attribute, canonical value, observation_type, verdict)`. On merge it:

- increments `_merged_count`
- unions `provider_fields` (first value preserved; unique added keys kept)
- unions `evidence_refs`
- keeps earliest `first_seen` and latest `last_seen`

Different values for the same entity+attribute are **retained** as distinct observations. `merge_provider_results` emits `findings[]` grouped by entity+attribute; `conflict: true` when more than one distinct value exists. Providers are listed rather than averaged. Unique provider fields and `retrieved_at` timestamps are never discarded.

## Relationship

`{schema_version, relationship_id, query_id, provider, source, relation, target, confidence, retrieved_at, provider_fields, evidence_refs}`

Deterministic `relationship_id` from provider + source + relation + target. Dedup key matches those fields; evidence refs are unioned.

## ProviderResult

`{schema_version, provider, query_id, status, observations, relationships, raw_ref, error, started_at, finished_at, provider_meta}`

`status` values: `ok`, `partial`, `error`, `quota_blocked`, `unsupported`. `raw_ref` points to a case-scoped temporary raw payload path/identifier; raw bodies are not stored persistently by this layer.

## Error

`{schema_version, provider, query_id, code, message, retryable, status_code, details}`

`message` must already be redacted (`Redactor.truncate_error`). Codes include `rate_limited`, `quota_exhausted`, `auth_failed`, `permission_denied`, `network_timeout`, `malformed_response`, `partial_failure`, `truncated_response`.

## Evidence reference and MARE/DFIR alignment

`{provider, query_id, observed_at, raw_ref, digest, contract: "hermes-ti.evidence.v1 (embed as MARE/DFIR evidence reference; no skill schema changes)"}`

Alignment without modifying existing skills:

- **MARE AI-Workspace:** ProviderResult/Observation objects can be written to a case-scoped temp workspace; `evidence_refs[].raw_ref` and `query_id` map to MARE `indicators.json`/`provenance.json` conventions. MARE schemas remain untouched.
- **DFIR:** `evidence_refs` carry provider, query, observation time and digest so DFIR `Evidence→Finding→Path` products can cite them directly; no DFIR skill files are edited.
- **Reporting:** confidence/TLP/defanging rules stay in the existing reporting skills (`apt-report-writing`, `grounded-citations`); normalized findings feed them.

## Investigation plan schema (Phase 2B)

`hermes-ti.plan/1.0` fields are listed in `references/orchestration.md` and `ti.py schema investigation_plan`. Key objects:

- **Plan:** `plan_id`, `request`, `profile`, `intent` (`types`, `primary`, `compound`, `detection`), `entities`, `keywords`, `constraints` (`geography`, `sector`, `temporal`, `expected_outputs`, `explicit_skill_mentions`), `steps`, `skills`, `references`, `capability_coverage`, `gaps`, `unresolved_steps`, `scope_warnings`, `completion_criteria`, `budgets`, `recursion_policy`, `execution_mode` (`plan_only_phase2b`), `context_optimization`.
- **PlanStep:** `step_id`, `intent`, `title`, `objective`, `capabilities`, `providers` (id/role/status/credential/capabilities/warnings), `blocked_providers`, `deferred_providers`, `excluded_providers`, `external_tools`, `methods`, `skills`, `expected_outputs`, `completion_criteria`, `status` (`planned`/`partial`/`blocked`), `budget`, `capability_coverage`.
- **Gap:** `step_id`, `intent`, `type`, `capability`/`capabilities`, `provider`, `status`, `reason_category`, `reason`, `impact`, `source`.
- **SkillRoute:** `contract_id`, `skill`, `mode`, `role`, `contract`, `reason`, `availability`, `prerequisites`.

Plans contain no provider observations/results; they are deterministic planning metadata. Provider results use the normalized schemas above.

## Acquisition result schema (Phase 3A)

`hermes-ti.acquisition/1.0`: `schema_version`, `plan_id`, `plan_schema`, `profile`, `started_at`, `completed_at`, `execution_mode` (`read_only_acquisition`), `budgets`, `tasks_planned`, `tasks_executed`, `cache_hits`, `elapsed_ms`, `provider_results[]` (ProviderResult schema), `merged` (deduped observations/relationships/findings with counts), `provider_summary`, `gaps[]`, `stats`. See `references/adapters-phase3a.md` and `ti.py schema acquisition_result`.

## Example normalized bundle

See `scripts/tests/fixtures/provider_results_sample.json` for a two-provider fixture and `ti.py normalize --input <file> --summary` for deterministic merge output. Phase 2B representative requests are in `scripts/tests/fixtures/requests_phase2b.json`.
