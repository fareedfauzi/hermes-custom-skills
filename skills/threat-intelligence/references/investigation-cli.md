# Phase 4 Investigation CLI

`scripts/ti.py` adds two subcommands on top of the existing deterministic CLI:
`investigate` (run/resume a recursive investigation) and `workspace` (inspect/checkpoint
navigation). All requests remain passive, authorized, read-only; credentials are loaded
in-process from `~/.hermes/.env` (or `--env-path` / `HERMES_TI_*`); no secret values are
printed or written to workspaces.

Run from `/root/.agents/skills/threat-intelligence/scripts`.

## `ti.py investigate`

```text
ti.py investigate --request TEXT
                  [--request-file FILE]
                  [--plan-file FILE]
                  [--workspace PATH]
                  [--case-id ID]
                  [--profile {quick,standard,deep}]
                  [--override KEY=VALUE]...
                  [--llm-leads FILE]
                  [--resume]
                  [--as-of ISO_TIME]
                  [--no-health]
                  [--no-cache]
                  [--json]
                  [--output FILE]
```

Inputs:

- `--request`: natural-language investigation request. The Phase 2B planner produces the
  initial structured plan (intents, constraints, entities, capabilities, providers).
- `--request-file`: same, read from a UTF-8 text file.
- `--plan-file`: optional prepared planner plan or structured plan JSON
  (`entities`, `steps`, `providers`, `capabilities`, `operations`/`options`). Providers
  requiring explicit input (`feed`, `article`, `ioc_feed`; `knowledge` unless a TTP/ATT&CK ID
  lookup is requested) are removed from automatic recursion and recorded in `policy_notes`.
- `--workspace PATH`: case workspace JSON. On a new run, omit to auto-create under
  `<cache_dir>/workspaces/<case_id>.json`; `--case-id` names it. On resume, this path is
  required. A workspace is written atomically after the initial plan, every iteration,
  interruption/error and finalization.
- `--resume`: load an existing workspace, restore its stored profile/settings unless
  `--profile`/`--override` are supplied, reset resumable `deferred`/`in_progress` leads,
  preserve completed acquisitions/results, skip the initial plan if already executed, and
  continue pending work. Resuming a `completed` workspace without new LLM leads returns
  `already_completed: true` and makes **zero** acquisition calls. A `deferred` workspace with
  no pending leads still returns its stored status (use a new request or new LLM leads).
- `--profile`: `quick` (default overrides for new runs), `standard` or `deep`.
- `--override KEY=VALUE` (repeatable): explicit investigation/profile overrides (see table).
- `--llm-leads FILE`: JSON list (or `{"schema_version":"hermes-ti.llm-lead/1.0","leads":[...]}`)
  of validated structured contextual leads proposed by Hermes LLM. See schema rules in
  `references/investigation-schemas.md`; invalid entries are rejected and recorded as
  `llm_lead_rejected` gaps; only accepted leads are scheduled.
- `--as-of`: optional planning reference timestamp (UTC ISO-8601) for temporal constraints.
- `--no-health`: accepted for CLI consistency; provider health is still used by routing unless
  you pass a fresh/injected health object programmatically.
- `--no-cache`: disable the bounded temporary acquisition cache; by default Phase 3 cache is
  reused where query/options match (resume shows `cache_hits` in history).
- `--json`: print the full investigation result envelope (can be large when unresolved lead
  provenance is included; use `--output` and the concise default text otherwise).
- `--output FILE`: write the result envelope JSON atomically to file regardless of stdout mode.

### Overrides

Investigation/profile keys: `max_depth`, `max_entities`, `max_iterations`, `max_tasks`,
`max_tasks_per_iteration`, `max_leads`, `max_leads_per_iteration`, `max_observations`,
`max_relationships`, `time_budget_seconds`, `relevance_threshold`, `max_followups_per_entity`,
`window_days`, `max_llm_leads`.

Planner/acquisition keys forwarded to Phase 2B/3: `max_pages`, `page_limit`, `timeout`,
`max_retries`, `concurrency`, `max_nodes`, `cache_ttl`, `max_bytes`, `providers_per_capability`,
`include_providers` (comma list), `exclude_providers` (comma list).

Unknown keys, negative/non-numeric values and out-of-range thresholds fail with exit code 2.
Examples: `--override max_depth=2 --override max_leads=25 --override max_pages=3`.
`max_entities` bounds **lead-entity expansions** (unique lead entities); workspace evidence
entities are bounded by `max_observations`/`max_relationships`.

### Exit codes

- `0`: investigation ran/resumed and a result envelope was produced (including `deferred`,
  `partial`, `blocked`).
- `2`: invalid input/plan/workspace/override or missing file; error message on stderr.

### Examples

```bash
# Single IOC, bounded quick recursion
python3 ti.py investigate \
  --request "Investigate 162.243.103.246" --profile quick \
  --workspace case_ioc.json \
  --override max_depth=1 --override max_tasks=14 --override max_tasks_per_iteration=8 \
  --override max_leads=20 --override max_observations=300 --override max_relationships=450 \
  --output case_ioc_result.json

# Bulk IOC enrichment
python3 ti.py investigate \
  --request "Enrich these IOCs in bulk: 162.243.103.246, 50.16.16.211" --profile standard \
  --workspace case_bulk.json --override max_depth=1 --override max_tasks=24

# Geographic/sector/temporal landscape (constraints extracted by planner)
python3 ti.py investigate \
  --request "Research the Malaysia threat landscape for healthcare and finance over the last 30 days using CTI reports, RSS feeds and historical web archives" \
  --profile standard --workspace case_my.json \
  --override max_observations=450 --override max_relationships=600 \
  --override max_tasks=28 --override max_tasks_per_iteration=20

# Resume after budget/partial stop with larger budgets; initial plan is not repeated
python3 ti.py investigate --workspace case_my.json --resume \
  --override max_observations=800 --override max_tasks=40 --output case_my_resumed.json

# Contextual LLM-proposed leads (strict validation)
cat > llm_leads.json <<'JSON'
{"schema_version":"hermes-ti.llm-lead/1.0","leads":[
  {"type":"actor","value":"ContextActor","query":"ContextActor Malaysia",
   "capabilities":["threat_actor_intel","cti_article_intel"],
   "rationale":"Analyst context linking actor to prior reporting","confidence":"medium"}
]}
JSON
python3 ti.py investigate --request "Investigate 162.243.103.246" \
  --llm-leads llm_leads.json --workspace case_ctx.json
```

## `ti.py workspace`

```text
ti.py workspace --file WORKSPACE.json
                [--inspect {summary,leads,unresolved,gaps,contradictions,cycles,
                            entities,evidence,acquisitions,plan}]
                [--id OBJECT_ID]
                [--json]
                [--output FILE]
```

- `summary` (default): counts, unresolved lead top list, gaps, checkpoint, completion.
- `leads`: all leads with status/score/depth; `unresolved`: pending/deferred/blocked only.
- `gaps`: gaps with category/provider/reason; `contradictions`: conflicting values/providers.
- `cycles`: detected relationship cycles (negative cycles do not imply identity).
- `entities`: bounded entity index sample/all (use `--id ent_...` for detail via JSON output).
- `evidence`: evidence list or, with `--id ev_...`, evidence bundle (evidence + linked
  observations + entity + source URL/provenance).
- `acquisitions`: acquisition history, budgets, provider summaries, cache hits and gaps.
- `plan`: stored initial plan and constraints.

`--id` navigation supports entity/lead/evidence/contradiction IDs where applicable. Output is
plain text by default or JSON with `--json`; `--output FILE` writes JSON.

## Profiles and defaults

| Setting | quick | standard | deep |
| --- | ---: | ---: | ---: |
| max_depth | 1 | 2 | 3 |
| max_entities (lead expansion) | 8 | 25 | 80 |
| max_iterations | 3 | 6 | 12 |
| max_tasks / per iteration | 16 / 8 | 64 / 20 | 200 / 40 |
| max_leads / per iteration | 16 / 4 | 40 / 8 | 120 / 15 |
| max_observations | 300 | 1500 | 5000 |
| max_relationships | 600 | 3000 | 10000 |
| concurrency | 4 | 4 | 6 |
| max_pages / page_limit | 1 / 20 | 3 / 50 | 10 / 100 |
| timeout / max_retries | 10s / 1 | 30s / 2 | 60s / 3 |
| max_bytes | 500 KB | 1.5 MB | 3 MB |
| time_budget_seconds | 120 | 300 | 900 |
| relevance_threshold | 0.45 | 0.35 | 0.25 |
| max_followups_per_entity | 1 | 2 | 3 |
| window_days | 30 | 30 | 60 |

`--override` wins over profile defaults. Budgets are enforced before calls where possible and
on ingestion/extraction where not (provider response oversized); exhaustion produces explicit
deferred/partial states and gaps, never a false `completed`.

## Configuration / cache / files

- Env: `HERMES_TI_ENV_PATH`, `HERMES_TI_CACHE_DIR`, `HERMES_TI_CACHE_TTL`,
  `HERMES_TI_CONCURRENCY`, `HERMES_TI_TIMEOUT`, `HERMES_TI_MAX_RETRIES`,
  `HERMES_TI_MAX_BYTES`, `HERMES_TI_MAX_PAGES`, `HERMES_TI_PAGE_LIMIT`,
  `HERMES_TI_RECURSION_DEPTH`, `HERMES_TI_MAX_NODES` (see `references/execution-layer.md`).
- Default workspace directory: `<cache_dir>/workspaces/`; workspace files are per-case JSON.
  They are intentionally not a bulk intelligence store; delete/unlink when the case is closed
  if not needed. Bounded temporary acquisition cache lives under `<cache_dir>` with TTL cleanup.
- Exit status / errors use redacted messages; REDACtor continues to sanitize URLs, tokens and
  credentials in output.
