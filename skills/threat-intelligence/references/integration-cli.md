# Phase 6 Integration CLI — `ti.py integrate`

Run from `/root/.agents/skills/threat-intelligence/scripts`. All commands operate on an existing Hermes TI workspace JSON (created by `ti.py investigate`, or any existing Phase 4/5A/5B workspace). Mutating commands save atomically (workspace checkpoints). `--json` prints structured output; `--output FILE` writes the same JSON.

## Command overview

```bash
python3 ti.py integrate --help
python3 ti.py integrate ingest --workspace ws.json --skill mare --path /path/to/mare-case --json
python3 ti.py integrate ingest --workspace ws.json --skill dfir --path /path/to/dfir-case --json
python3 ti.py integrate correlate --workspace ws.json --objective "Correlate sample stage with TI" --json
python3 ti.py integrate route --workspace ws.json --objective "Combined MARE DFIR investigation" --json
python3 ti.py integrate research --workspace ws.json --objective "Enrich public C2 indicators" --json
python3 ti.py integrate reason --workspace ws.json --objective "Assess combined findings" --json
python3 ti.py integrate handoff --workspace ws.json --to both --objective "Combined assessment" --out-dir ./handoffs --json
python3 ti.py integrate validate --workspace ws.json --rehash --json
python3 ti.py integrate inspect --workspace ws.json --what summary --json
python3 ti.py integrate run --workspace ws.json --objective "Combined investigation" \
  --mare-case /path/to/mare-case --dfir-case /path/to/dfir-case --handoff-to both --json
```

## `ingest`

```bash
python3 ti.py integrate ingest --workspace ws.json --skill mare \
  --path /opt/security-tools/hermes-engine/work/val-chain-case \
  --tlp TLP:AMBER --max-findings 200 --max-bridge-claims 60 --json --output ingest_mare.json
python3 ti.py integrate ingest --workspace ws.json --skill dfir \
  --path /path/to/dfir-case --max-records 300 --json
```

- `--path`: existing MARE workspace (`investigation/evidence.json` or `engine/artifact-graph.json`) or DFIR case directory (`case.json`/`evidence/`/`findings/`/`parsed/case.sqlite3`/`workspace/`/`reports/phase5f/`).
- `--tlp`: optional explicit source handling (CLEAR/GREEN/AMBER/AMBER+STRICT/RED); default conservative `TLP:AMBER` with basis recorded. Does not lower workspace handling by default; external research uses strictest source/workspace TLP.
- `--max-findings`: cap normalized findings (default 200); overflow recorded as gap/limitation.
- `--max-bridge-claims`: cap Phase 5A bridge claims per source (default 60); overflow gap `integration_claim_budget`.
- `--max-records`: DFIR timeline/record extraction cap (default 300).
- Read-only over MARE/DFIR files; writes `integration_sources`, `cross_skill_evidence`, `integrated_findings`, `integration_iocs`, `integration_enrichment`, timeline refs, bridge observations/claims, gaps/contradictions. Raw artifacts/evidence/scripts are not copied.

Exit codes: 0 ingested (even if source status `partial`, which is reported); 2 invalid path/workspace/input.

## `correlate`

```bash
python3 ti.py integrate correlate --workspace ws.json --objective "Malware stage ↔ TI overlap" --max-matches 300 --json
```

Correlates imported indicators/keywords/TTPs against valid existing TI claims/observations/entities/relationships. Output includes `summary` (`correlations`, `matched_ti_records`, `leads_created`, explicit negative controls) and correlation records. All records set `attribution_inference: false`; shared infrastructure/malware/TTP never becomes actor identity; leads created as `pending`. Does not call external providers.

## `route`

```bash
python3 ti.py integrate route --workspace ws.json \
  --objective "Analyze recovered malware and hunt host persistence" \
  --available-evidence sample --available-evidence timeline \
  --level tactical --json
```

Returns a planned route (`planned_not_executed`) with selected skills/roles/entrypoints, flows, reuse flags (`existing_workspace_reuse`, `duplicate_execution_prevented`), `recursion_loop_prevented`, budgets/checkpoint ref, `methodology_recommendation` (Phase 5B) and `planner_plan_summary` (existing planner, plan only). Repeating the exact route prevents duplicate/recursive execution and records `integration_recursion_loop_prevented`.

## `research`

```bash
# Plan only (default; no external calls)
python3 ti.py integrate research --workspace ws.json --objective "Public enrichment" --max-tasks 30 --json

# Plan with explicit authorizations (still no calls unless --execute)
python3 ti.py integrate research --workspace ws.json \
  --authorize-external-enrichment --authorize-sensitive-disclosure --max-tasks 30 --json

# Execute only authorized ready tasks through existing passive TI acquisition/ingestion
python3 ti.py integrate research --workspace ws.json \
  --authorize-external-enrichment --authorize-sensitive-disclosure --execute --max-tasks 3 --json
```

States: `pending_authorization`, `blocked_tlp_red_no_external`, `blocked_sensitive_disclosure_authorization_required`, `blocked_policy_<reason>`, `authorized_ready`, `authorized_ready_sensitive_keyword`, `executed_via_existing_ti_engine`, `failed`/`completed_partial_ingest`. Payload is minimized to indicator type/value or sanitized keyword; no case IDs/paths/hostnames/users/raw evidence/artifacts/samples are sent. Execution reuses existing `build_plan` + `AcquisitionEngine` + `InvestigationEngine._ingest_result`; tests inject an acquire function.

## `reason`

```bash
python3 ti.py integrate reason --workspace ws.json --objective "Assess combined evidence" --level tactical --json
python3 ti.py integrate reason --workspace ws.json --objective "Assess" --no-apply --json
```

Builds a strict Phase 5B assessment seed from integrated findings/bridge claims preserving observed/derived/inferred/hypothetical classification, assumptions, gaps, indicators, low confidence/provisional likelihood, and applies it via `apply_reasoning` (unless `--no-apply`). Uses proportionate lightweight/structured methods (no fabricated ACH hypotheses); `--level strategic` adds provisional horizon scan. Exit code 1 if deterministic validation rejects the seed (result preserved in output); 0 accepted.

## `handoff`

```bash
python3 ti.py integrate handoff --workspace ws.json --to both --objective "Combined" \
  --out-dir ./handoffs --json

python3 ti.py integrate handoff --workspace ws.json --to mare --objective "Route recovered script" \
  --authorize-artifact-routing --json
```

- `--to mare|dfir|both`; writes handoff package(s) into workspace `integration_handoffs` and optional `--out-dir` (`<handoff_id>-<target>-handoff.json`).
- MARE handoff: malware context (families/tools/campaigns/samples/hashes/infrastructure/technical claims), recommendations, controlled routes.
- DFIR handoff: hunting leads (indicators, suspicious processes/commands/scripts, persistence, exploitation/CVEs, TTPs, correlated claims), recommendations, controlled MARE routes.
- Controlled routes: default `blocked_authorization_required` without `--authorize-artifact-routing`; with authorization verified files become `ready_for_existing_mare_workflow` (command template only, `executed: false`), missing/mismatched files `blocked_unverified_artifact`, duplicate hashes already in MARE `reuse_existing_analysis` (`duplicate_execution_prevented: true`).
- Data minimization/TLP: package excludes raw samples/evidence/memory/dumps/credentials/raw catalogs; records strictest TLP/restrictions and excludes raw excerpts.

## `validate`

```bash
python3 ti.py integrate validate --workspace ws.json --json
python3 ti.py integrate validate --workspace ws.json --rehash --json
```

Checks source refs, cross-skill links, finding evidence/label linkage, IOC syntax claims, correlation refs (`attribution_inference: false`), handoff authorization for ready routes, integrity mismatches, and optional rehash of present artifact/evidence files. Returns `valid`, `valid_with_warnings`, or `invalid` (exit 1 for invalid); JSON includes errors/warnings/counts and a validation run is retained.

## `inspect`

```bash
python3 ti.py integrate inspect --workspace ws.json --what summary --json
python3 ti.py integrate inspect --workspace ws.json --what sources --id xsrc_... --json
python3 ti.py integrate inspect --workspace ws.json --what findings --json
python3 ti.py integrate inspect --workspace ws.json --what iocs --json
python3 ti.py integrate inspect --workspace ws.json --what timeline --json
python3 ti.py integrate inspect --workspace ws.json --what enrichment --id xsrc_... --json
python3 ti.py integrate inspect --workspace ws.json --what correlations --json
python3 ti.py integrate inspect --workspace ws.json --what handoffs --json
python3 ti.py integrate inspect --workspace ws.json --what routes --json
python3 ti.py integrate inspect --workspace ws.json --what research --json
python3 ti.py integrate inspect --workspace ws.json --what contradictions --json
python3 ti.py integrate inspect --workspace ws.json --what audit --json
python3 ti.py workspace --workspace ws.json --inspect integrations --json
```

`--what` accepts `summary|sources|findings|iocs|timeline|enrichment|correlations|handoffs|routes|research|contradictions|audit`; `--id` selects a source/finding/correlation/handoff/route/research-plan ID where supported. Workspace inspect aliases: `integrations`, `integration_sources`, `cross_skill_evidence`, `integrated_findings`, `integration_iocs`, `integration_timeline`, `integration_enrichment`, `integration_correlations`, `integration_handoffs`, `integration_routes`, `integration_research`, `integration_contradictions`, `integration_validate` (`workspace` accepts `--file` or `--workspace`).

## Combined `run`

```bash
python3 ti.py integrate run --workspace ws.json --objective "Combined DFIR MARE TI investigation" \
  --mare-case /path/to/mare-case --dfir-case /path/to/dfir-case \
  --level tactical --handoff-to both --handoff-out ./handoffs --json
```

Sequence: ingest MARE (if given) → ingest DFIR (if given) → correlate → route → optional research (only when authorization/execute flags supplied) → reasoning seed (unless `--no-reason`) → handoff (if `--handoff-to`). Saves workspace after completion; output contains step summaries, `summary` counts and IDs.

Authorization flags (all default off):
`--authorize-artifact-routing`, `--authorize-external-enrichment`, `--authorize-sensitive-disclosure`, `--execute-research`.

## Schema and exit codes

- `python3 ti.py schema integration_source|cross_skill_evidence|integrated_finding|integration_ioc|integration_enrichment|integration_correlation|integration_handoff|integration_route|integration_validation` after schemas registered; `python3 ti.py schema workspace` includes new containers.
- General exit codes: 0 success/planned/valid; 1 validation invalid or reasoning seed rejected; 2 CLI/input/workspace/integration error.
