# Phase 4 Recursive Investigation & Correlation Methodology

Deterministic software owns execution, state, budgets, deduplication, correlation and
validation. Hermes LLM owns contextual investigation decisions (what to ask, what lead
matters, how to interpret evidence) and may submit validated structured leads; it never
receives raw bulk feeds or controls network access directly.

## Pipeline

1. **Plan** — reuse Phase 2B `build_plan` (or accept a prepared structured plan), yielding
   intents, constraints (geography/sector/temporal/language), top-level entities, capabilities,
   providers and explicit gaps. Workspace is created with a stable `ws_` ID and atomic
   checkpoint.
2. **Initial acquisition** — reuse Phase 3 `AcquisitionEngine` with Phase 4 budgets. The
   `feed`, `article` and `ioc_feed` adapters are excluded from automatic recursion because
   they require explicit trusted URLs/presets (`policy_notes` records exclusions). `knowledge`
   is allowed automatically only for an ATT&CK/technique ID lookup. Initial plan providers are
   executed once; initial plan gaps are preserved.
3. **Workspace ingestion** — observations and relationships are ingested with stable IDs,
   evidence references, provider summary/history and explicit gaps. Observation/relationship
   budgets select **provider-fair** (round-robin across providers) so one large provider cannot
   starve others; retained counts vs available counts are recorded as `observation_budget` /
   `relationship_budget` gaps. Relationship endpoints create entities only for selected
   relationships. Workspace refresh builds events, attribute history, contradictions,
   cross-provider validation, cycles, alias claims and tentative activity clusters.
4. **Lead extraction** — deterministic extraction candidates from ingested observations and
   selected observation relationships (bounded), plus validated LLM contextual leads.
   Extraction is bounded and filters raw-record text (whois/RDAP/banner/headers) to avoid
   narrative noise, rejects file-like/generic tokens, ignores sensitive keys
   (secret/token/password/...) and provider infrastructure hosts. Lead candidates are scored,
   prioritized and stored with provenance. `max_leads` caps actionable leads; a small filtered
   allowance is retained for inspection; further actionable candidates are summarized once in
   `lead_overflow` and a `lead_budget_overflow` gap (explicit, never silent).
5. **Recursive follow-up planning** — each pending lead is mapped to capabilities by entity
   type; existing Phase 2B `route_providers_for_capabilities` selects complementary providers
   (respecting profile, overrides, health, credentials, explicit gaps). Technical entity leads
   become entity steps; narrative/keyword/actor/campaign leads become query steps. Every step
   inherits workspace constraints (e.g. Malaysia/healthcare/finance/last 30 days) for
   provider-specific filtering. `prepare_plan` validates providers/operations; blocked
   capability gaps are explicit.
6. **Execute, ingest, expand** — runs use Phase 3 pagination/narrow-query/cache/health with
   configured concurrency, timeout, retries, max bytes/pages, task cap. New observations are
   ingested fairly, correlation is refreshed, leads are extracted to `depth+1`, adaptive state
   is updated and a checkpoint is saved.
7. **Finalize** — explicit completion state and completion criteria; unresolved leads remain
   inspectable; no budget/interruption can be reported as successful completion.

## Lead prioritization

Deterministic score in `[0,1]` (`_score_candidate`):

- Base by entity type: CVE/hashes/infrastructure/actor/campaign/malware highest; article/
  victimology/keyword lower.
- Context bonuses: IOC/DFIR intents for technical indicators; malware/actor/campaign intents
  for relevant narrative/technical types; vulnerability intent for CVEs; ransomware/geographic/
  sector intents for relevant actors/campaigns/infrastructure; small open-ended/CTI bonus.
- Constraint match bonus for narrative/incident/victimology values containing geography/sector
  terms.
- Confidence: provider confidence (`high` +0.06, `medium` +0.02, `low` -0.05); LLM confidence
  (`high` +0.10, `medium` +0.05, `low` -0.05).
- Evidence quality: editorial/unverified/syndicated penalty; multi-provider corroboration
  bonus; depth penalty (beyond depth 1, capped -0.12).
- Threshold: profile `relevance_threshold` (quick 0.45 / standard 0.35 / deep 0.25). Below
  threshold → `filtered_out` (stored as irrelevant lead up to the filtered allowance, then
  counted in `stats`/omitted without affecting actionable budget).

Pending leads are ordered by score descending, then depth, then stable lead ID. Batch size is
`min(adaptive.batch_size, max_leads_per_iteration, max_leads)`.

## Visited state, duplicate prevention, cycles

- `visited_queries` keyed by SHA-256 of `(kind, type, canonical, query, sorted capabilities)`;
  recorded after successful acquisition (initial plan steps recorded once executed). Budget-
  limited queries are not marked visited so resume/cache can retry; completed/duplicate queries
  are never re-executed. Initial plan entity capabilities are tracked in
  `queried_entity_capabilities`, so returning to the seed entity only schedules genuinely
  unqueried capabilities (normally none → `duplicate` lead).
- `duplicate` leads record `capabilities_already_queried`; `max_followups_per_entity` bounds
  per-entity expansion rounds (`entity_expansion_counts`).
- Relationship graph cycles are detected by DFS with a bounded count and recorded as evidence
  of circular reporting/shared infrastructure, never as identity.
- Exact duplicate observations collapse; conflicting observations with the same ID are kept
  under a suffixed ID; conflicting categorical values are preserved in contradictions.

## Adaptive breadth/depth

`adaptive_state` is updated after each acquisition iteration from task completeness, gap
count, novelty ratio (`new entities / observations`) and average lead score:

- Zero executed tasks → batch size 1, effective depth ≤ current iteration (reduce).
- Gaps, incomplete acquisition or novelty <0.15 → reduce batch by 1; if completeness <0.5 and
  novelty <0.15 also cap effective depth at current iteration.
- High relevance (avg score ≥0.6) and high novelty (≥0.4) → increase batch by 1 up to 2× base,
  restore depth.
- Otherwise steady. Planned/deferred leads beyond effective depth are marked explicit
  `deferred` (`adaptive_depth_limit`/`max_depth`), never dropped.

## Budgets & completion states

Budget settings are passed to both planner/acquisition and engine:

- `max_depth` (0–10), `max_entities` (unique lead entity expansions), `max_leads` (actionable
  leads), `max_leads_per_iteration`, `max_iterations`, `max_tasks` and
  `max_tasks_per_iteration`, `time_budget_seconds` (per run session; resume starts a new
  session budget while preserving completed history), `max_observations`,
  `max_relationships`, `concurrency`, `max_pages`, `page_limit`, `timeout`, `max_retries`,
  `max_bytes`, `max_followups_per_entity`, `window_days`, `max_llm_leads`.
- Exhaustion signals:
  - time → `stop_reason=time_budget` (checked before initial plan/iterations; pending leads
    deferred; zero API calls if exhausted at start).
  - task/operation truncation → result acquisition gap `budget_limited`; active leads deferred
    with `task_budget` and query not marked visited (cache prevents duplicate API work).
  - observation/relationship budget → provider-fair ingestion truncation gap
    (`observation_budget` / `relationship_budget`) and deferred leads; stop reason set.
  - lead overflow → `lead_budget_overflow` gap + `lead_overflow` count/examples; final status
    cannot be `completed`/`partial` success; becomes `deferred` (`lead_budget` unless another
    higher-priority stop reason).
  - depth/entity/followup/iteration/max-leads caps → leads explicitly `deferred` with reason;
    final status `deferred` because unresolved relevant leads remain.

Final states (`Workspace.data["status"]` / result):

| State | Meaning |
| --- | --- |
| `completed` | All leads resolved (completed/duplicate/filtered), no deferred/blocked/pending leads, no overflow, no open gaps, no budget/time/interruption stop. |
| `partial` | Some acquisition occurred and evidence exists, but unresolved gaps or blocked leads remain (and no budget/overflow force deferral). |
| `blocked` | No tasks executed/observations acquired and gaps/blocked leads prevent progress (e.g. all providers unavailable). |
| `deferred` | Time/task/observation/relationship/lead/iteration/depth/entity budget hit, interrupted, acquisition error, or unresolved deferred leads remain. Resumable. |

`completion` contains `complete`, `budget_exhausted`, `interrupted`, unresolved counts,
`lead_budget_overflow_candidates`, open gaps, contradictions, tasks planned/executed and the
criteria string. Leftover `pending`/`queued`/`in_progress` leads are converted to explicit
`deferred` at finalization with reason (`interrupted`/stop reason/traversal stopped).

## State & recovery

- Atomic workspace save (`tmp` + `os.replace`) at: initial plan completion, every iteration,
  budget-limited iteration, interruption/error, and finalization; `checkpoint.seq` increments,
  `checkpoint.last_iteration` reflects progress, `resumable` true while work remains.
- On `--resume`: load workspace; restore stored profile/settings unless overrides provided;
  sync effective profile/budgets; preserve `initial_plan_executed`, observations, evidence,
  completed acquisition history and completed/duplicate/filtered leads; reset
  `in_progress`/`queued` to `pending`; reset resumable `deferred` reasons
  (interrupted/acquisition_error/time/task/iteration/lead/batch/entity/observation/relationship/
  max_depth if depth allowed/adaptive/followup) to `pending`. Completed workspaces are
  idempotently returned with no calls.
- `KeyboardInterrupt` during initial or follow-up acquisition reverts that run's `in_progress`
  leads to `pending` (or keeps initial not-executed), saves an interrupted checkpoint and
  returns `deferred`; unexpected exceptions record `phase4_engine_error` gap, mark active leads
  deferred (`acquisition_error`), save and return deferred.
- Bounded temporary Phase 3 cache is reused on retries/resume where queries match; history
  records `cache_hits` (observed 10/10 cache hits on a live resumed iteration). No persistent
  acquisition warehouse or background service.

## Entity resolution, correlation and negative controls

- Technical canonicalization: same type/canonical collapse and keep original aliases; invalid
  or provider infrastructure hosts rejected; different types never merge. Extended names are
  casefolded/refanged but not automatically equated.
- Observed relationships merged by endpoints/relation with per-provider `provider_records`;
  validation:
  - one source → `single_source`
  - ≥2 distinct providers → `cross_provider_supported`
  - derived/tentative → `derived_tentative`
  - contradictory categorical observations → contradiction with all values and providers, and
    conflicting evidence marked on the relationship.
- Derived `tentative_co_occurrence` links are created only from shared entity involvement in
  evidence/activity clusters, temporary, with `tentative=true` and basis recorded; they never
  become actor identity or attribution edges.
- Contradictions aggregate semantic attributes (verdict, country, status, classification,
  malware_family, actor_claim, campaign, role), normalize separators/case only for comparison
  while preserving original values/providers/observations/timestamps; contradiction status is
  `unresolved` unless evidence later resolves it.
- **Negative controls:** automatic/derived relationship origins are refused for
  `same_actor`, `same_as`, `actor_identity`, `equivalent_actor`, `alias`, `alias_of`,
  `has_alias`, `aka`, `attributed_to`. Shared infrastructure, malware, tools or aliases may
  create tentative activity clusters (`identity_inference: false`), but never merge actor
  entities or attribute activity to an actor. Alias claims are evidence, not identity equations.
- Observed-only source URLs: extracted candidate URLs keep provenance; recursive engine never
  directly fetches suspicious IOC URLs during extraction/research. Automatic feed/article/IOC-
  feed adapters are disabled in recursion; explicit Phase 3C acquisition remains guarded by
  `safe_public_url`/redirect-hop validation and trusted-source inputs.

## LLM contextual leads (structured validation)

Hermes may pass `--llm-leads` with validated fields only. Validation enforces allowed
keys/types/capabilities, non-empty bounded values, workspace normalization/internals rejection,
confidence/depth bounds and max count. Accepted leads are scored with LLM confidence modifier
and added at parent depth+1 (or depth 1); rejected entries produce `llm_lead_rejected` gaps and
are recorded in `llm_lead_intake`. LLM cannot inject raw tool commands, provider URLs,
credentials, duplicate identity fields or unknown capabilities; execution remains deterministic
through planner/acquisition.

## Resource & storage economy

- Omit raw bulk feeds/provider bodies; observations keep normalized fields and bounded
  provider fields; workspace event/attribute-history indexes store bounded representations and
  reference observation IDs.
- Provider-fair observation/relationship caps prevent both starvation and unbounded storage;
  lead caps + overflow summary prevent lead explosion from noisy articles/feeds; entity
  expansion budget bounds follow-up breadth.
- Namespace dictionaries in memory at larger scale (workspace JSON is the only case state);
  no graph DB/vector DB/new dependency/service. Deterministic indexes rebuild on load for
  navigation.
- LLM context receives the compact summary/navigation; full workspace JSON is only read by
  CLI/inspect on demand; default CLI prints concise text rather than full JSON.
- Phase 2A–3C regression suite remains green; no existing MARE/DFIR/reporting/detection skill
  was modified.
