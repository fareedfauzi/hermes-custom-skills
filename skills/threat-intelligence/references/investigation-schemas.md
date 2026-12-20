# Phase 4 Investigation Schemas

All Phase 4 objects are plain JSON, versioned, deterministic and bounded. They extend the
Phase 2A–3C normalized observation/relationship/evidence schemas without changing existing
skill schemas. There is no graph database, vector store, persistent bulk dataset or new service.

Show field lists at runtime:

```bash
cd /root/.agents/skills/threat-intelligence/scripts
python3 ti.py schema                      # all definitions
python3 ti.py schema workspace --json
python3 ti.py schema lead
```

## Schema identifiers

| Schema | Meaning |
| --- | --- |
| `hermes-ti.workspace/1.0` | Per-case lightweight investigation workspace (JSON file, stable IDs, deterministic indexes) |
| `hermes-ti.workspace-summary/1.0` | Compact summary returned by `Workspace.summary()` / CLI summary |
| `hermes-ti.lead/1.0` | Investigative lead with provenance, score, depth, status and capabilities |
| `hermes-ti.llm-lead/1.0` | Validated structured contextual lead proposed by Hermes LLM |
| `hermes-ti.contradiction/1.0` | Unresolved/partially resolved conflicting observation group |
| `hermes-ti.investigation/1.0` | `ti.py investigate` / `InvestigationEngine.run()` result envelope |
| `hermes-ti.investigation-summary/1.0` | Summary embedded in investigation result |
| `hermes-ti.evidence.v1` | Existing Phase 2A evidence reference contract (embedded/bounded, no schema change) |

## Workspace (`hermes-ti.workspace/1.0`)

Top-level fields: `schema_version`, `workspace_id`, `case_id`, `created_at`, `updated_at`,
`request`, `profile`, `budgets`, `status`, `stop_reason`, `completion`, `constraints`,
`intents`, `keywords`, `entities`, `observations`, `evidence`, `relationships`,
`acquisition_history`, `leads`, `contradictions`, `gaps`, `cycles`, `events`,
`attribute_history`, `activity_clusters`, `visited_queries`, `queried_entity_capabilities`,
`entity_expansion_counts`, `initial_plan`, `initial_plan_executed`, `lead_overflow`,
`llm_lead_intake`, `iterations`, `adaptive_state`, `checkpoint`, `stats`, `policy_notes`,
`alias_claims`, `aliases`.

Deterministic indexes (rebuilt on load, not authority):

- `entities_by_id`, `entities_by_type`, `entities_by_canonical`
- `observations_by_entity`, `observations_by_provider`, `observations_by_event`
- `evidence_by_id`, `relationships_by_id`, `leads_by_id`

### Stable identifiers

| Object | ID format | Seed |
| --- | --- | --- |
| Workspace | `ws_<16 hex>` | request + plan_id + creation timestamp prefix |
| Entity | `ent_<16 hex>` | SHA-256 of `type\|canonical` |
| Observation | `obs_<...>` | Provider + query + entity + attribute + normalized value; conflicting same ID gets hash suffix while unique observations are preserved |
| Evidence | `ev_<16 hex>` | provider + query_id + digest/raw_ref |
| Relationship | `wsrel_<16 hex>` | `source.type\|canonical\|relation\|target.type\|canonical` |
| Lead | `lead_<16 hex>` | `kind:type:canonical` (LLM leads include validated `llm_id`) |
| Contradiction | `con_<16 hex>` | entity_id + semantic attribute |
| Gap | deterministic content-key dedupe | step/type/provider/operation/capability/category/reason/status |
| Checkpoint | `seq` integer + saved_at | Incremented each atomic workspace save |

### Entity resolution

- Technical indicator types (`ipv4`, `ipv6`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email`,
  `cve`, `asn`) are canonicalized/refanged (case, defanging, URL normalization, hash case) via
  existing `normalize_entity`; same-type variants collapse into one entity and retain original
  aliases. Same label with different types never merges (notably `keyword` vs `actor`).
- Provider infrastructure hosts (base URLs of registered providers) and invalid indicators are
  refused as entities.
- Extended types (`actor`, `campaign`, `malware_family`, `tool`, `ttp`, `article`, `incident`,
  `victimology`, `keyword`) use casefold/refang without automatic cross-entity merging.
- Alias/aka claims are stored as observed `alias_claims` with provider provenance; they never
  merge two actor entities and never create actor identity/attribution edges.

### Observation

Wraps normalized provider observation with workspace metadata:

- `observation_id`, `provider`, `query_id`, `entity_id`, lightweight `entity` reference
  (type/value/canonical), `attribute`, `value`, `observation_type`, `verdict`, `confidence`,
  `first_seen`, `last_seen`, `retrieved_at`, `provider_fields`, `evidence_refs`, `evidence_ids`,
  `iteration`, `depth`, optional `lead_id`, `ingested_at`.
- Exact identical observations (provider/query/attribute/value/type/verdict/timestamps/
  provider_fields) collapse and increment `stats.duplicate_observations`. Same observation ID
  with different content is preserved under a suffixed ID rather than overwritten.
- Source URLs are preserved in provider fields/excerpts where supplied. Raw provider bodies
  are not stored; observation values are bounded.

### Evidence

- `evidence_id`, `provider`, `query_id`, `observed_at`, `first_ingested_at`, `raw_ref`, `digest`,
  `contract` (`hermes-ti.evidence.v1`), `observation_ids`, `providers`.
- Evidence is created once per provider/query/digest and referenced from observations,
  relationships (where supplied) and contradictions. Credentials/secrets are never stored;
  observations are normally redacted upstream and workspace extraction skips sensitive keys.

### Relationship

- `relationship_id`, `source_entity_id`, `target_entity_id`, `source {type, canonical}`,
  `relation`, `target {type, canonical}`, `origin` (`observed` | `derived` | `tentative`),
  `tentative` boolean, `provider_records[]` (`provider`, `relation`, `confidence`,
  `evidence_refs`, `provider_fields`), `providers[]`, `evidence_ids[]`,
  `supporting_source_count`, `validation` (`single_source` | `cross_provider_supported` |
  `derived_tentative` | `conflicting_evidence` | `rejected`), `basis`, `first_seen`,
  `last_seen`, `tentative_attributes`.
- Observed relationships from provider outputs are preserved and merged by canonical endpoints
  + relation; provider records preserve source independence. Derived co-occurrence/cluster links
  are always marked `origin=derived`/`tentative=true`.
- Negative controls: derived/automatic edges named `same_actor`, `same_as`, `actor_identity`,
  `equivalent_actor`, `alias`, `alias_of`, `has_alias`, `aka` or `attributed_to` are refused.

### Lead (`hermes-ti.lead/1.0`)

`lead_id`, `kind`, `type`, `value`, `canonical`, `entity_id`, `query`, `capabilities[]`,
`depth`, `score`, `relevance`, `priority_score`, `status`, `status_reason`, `source` (kind,
provider, observation_id/observation_type, relation, llm_id, excerpt, source_url, parent lead),
`provenance` (evidence_ids, observation_ids, providers), `rationale`, `attempts`, `created_at`,
`updated_at`.

Lead statuses: `pending`, `in_progress`, `completed`, `deferred`, `blocked`, `filtered_out`,
`duplicate`. Unresolved leads are `pending`/`deferred`/`blocked` (finalization converts leftover
`pending` to explicit `deferred`); `filtered_out` and `duplicate` are retained for inspection but
are not unresolved.

### Contradiction (`hermes-ti.contradiction/1.0`)

`contradiction_id`, `type`, `entity_id`, `entity`, `semantic_attribute`, `attribute`, `values[]`
(`value`, `provider_values[]` preserving each provider/observation/timestamp/original scalar),
`providers[]`, `supporting_source_count`, `evidence_ids[]`, `status`
(`unresolved` | `resolved`), `resolution`, `first_detected`, `last_detected`.

### Events and attribute history

- Events group observations by `(entity, semantic attribute, value)` into deterministic event
  IDs (`evt_<hash>`), retaining `observation_ids`, `providers`, `observation_count`,
  `deduplicated_sources`, `source_independence` and first/last observed timestamps. Values in
  event/attribute-history indexes are bounded; full detail remains addressable via observation IDs.
- Attribute history keeps up to 50 timestamp-ordered entries per `(entity, attribute)` with
  `distinct_values` hashes and `historical_change` flag; original claims remain in observations.

### Cycle / activity cluster

- `cycles[]`: `cycle_id`, `path`, `node_values`, `relations`, `evidence_ids`, `tentative`,
  `basis`; derived from observed graph traversal and bounded (≤20). Cycles do not imply identity.
- `activity_clusters[]`: `cluster_id`, `cluster_type`, `basis` (shared infrastructure/malware/
  tool/TTP/campaign or temporal co-occurrence), `entity_ids`, `observation_ids`, `providers`,
  `temporal`, `tentative: true`, `identity_inference: false`. Clusters are evidence-supported
  activity groupings only — never an attribution assertion.

### Acquisition history / iterations / adaptive state

- `acquisition_history[]`: one bounded record per acquisition run: `run_id`, `iteration`,
  `source`, `plan_id`, timestamps, `elapsed_ms`, `tasks_planned`, `tasks_executed`, `cache_hits`,
  `provider_summary`, `gaps[<=200]`, `gap_count`, `stats` (including retained-after-budget counts).
- `iterations[]`: per iteration `iteration`, `phase`, `leads[]` attempted, task/observation/
  entity counts, `gaps`, `budget_limited`, `completed_at`.
- `adaptive_state`: `iteration`, `batch_size`, `effective_max_depth`, `max_depth`,
  `novelty_ratio`, `completeness`, `gaps`, `avg_lead_score`, `reason`.

### LLM lead (`hermes-ti.llm-lead/1.0`)

Allowed fields only: `schema_version` (must equal `hermes-ti.llm-lead/1.0` when present),
`id`, `type`/`kind` (workspace entity type or `keyword`), `value` (≤300 chars, normalized/
validated; internal/provider/invalid rejected), `query` (≤300), `capabilities[]` (≤12 canonical
`CAPABILITY_DESCRIPTIONS`), `rationale`/`reason` (≤800), `confidence`
(`low|medium|high`), `parent_entity`, `source`, `depth` (1..10). Unknown fields, identity-
equivalence fields (e.g. `same_actor`), bogus types/capabilities and internal domains are rejected
and recorded as `llm_lead_rejected` gaps; only accepted leads enter the lead ledger.

## Investigation result (`hermes-ti.investigation/1.0`)

Fields: `schema_version`, `workspace_id`, `workspace_path`, `status`, `stop_reason`,
`completion` (below), `already_completed`, `summary` (compact counts/gaps/unresolved top),
`unresolved_leads[<=100]`, `contradictions[<=100]`, `gaps[<=200]`, `lead_overflow`,
`adaptive_state`, `iterations`, `llm_lead_intake`, `elapsed_ms`, `workspace_schema`.

### Completion block

`status`, `stop_reason`, `complete` (true only for `completed`), `budget_exhausted`,
`interrupted`, `unresolved_relevant_leads` (stored unresolved + overflow candidates),
`deferred_leads`, `blocked_leads`, `lead_budget_overflow_candidates`, `open_gaps`,
`contradictions`, `tasks_planned`, `tasks_executed`, `criteria`.

## Gap object (extended Phase 4)

Preserves Phase 3 gap fields plus `occurrences`, `status` (`open`/`resolved`), `samples` (for
lead overflow), `lead_overflow_candidates`, and acquisition budget detail
(`observations_available`/`retained`, `relationships_available`/`retained`). Phase 4 adds gap
types such as `observation_budget`, `relationship_budget`, `lead_budget_overflow`,
`llm_lead_rejected`, `phase4_engine_error`, and per-lead `capability_gap`.

## Checkpoint

`checkpoint: {seq, saved_at, last_iteration, resumable, reason}`. Atomic temp-file + rename
write on initial completion, each iteration, interruption/error, and finalization. Workspace
JSON is the only persisted state; no background service is started.
