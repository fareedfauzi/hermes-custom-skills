# Validation Efficiency

## Validation ladder

Use the cheapest sufficient check at each implementation step, without weakening final acceptance:

1. Syntax, format, schema, and static checks for changed artifacts.
2. Focused unit tests for changed behavior and adjacent failure paths.
3. Integration or smoke tests across the modified boundary.
4. Required security checks and negative tests.
5. Comprehensive regression at the designated release or completion boundary.

A failed lower layer blocks promotion until explained or fixed. A passing focused test does not replace a mandatory broader gate.

## Baseline reuse

Reuse a prior verified result only when all are recorded and still applicable:

- exact code/artifact identity or covered content hashes;
- test command, tool and dependency versions;
- environment and relevant configuration identity;
- covered acceptance criteria;
- timestamp or sequence position;
- no intervening change in the tested dependency cone;
- original result and evidence path.

Otherwise rerun. Never reuse a baseline because a full suite is expensive if applicability is uncertain.

## Avoid redundant regressions

Define validation boundaries before implementation. Run targeted tests during a workstream. Run the full required suite once after all workstreams that can affect it converge, unless a failure, merge, environmental change, or acceptance criterion requires another run.

If a comprehensive run fails, rerun the smallest diagnostic subset first. After repair, rerun the failed boundary and then any mandatory final gate whose validity the change invalidated. A behavior change invalidates every test that encodes the old behavior, including tests that passed earlier in the build — after such a change, re-run the full affected suite at the boundary; a targeted `-k` rerun of the previously-failing subset is not a green suite.

## Security and acceptance controls

Efficiency never overrides required controls. Preserve:

- provenance and integrity verification;
- trust boundaries and least privilege;
- secret handling and redaction;
- input validation and safe parsing;
- authorization and scope restrictions;
- negative tests for unsafe or unsupported behavior;
- every user-specified acceptance criterion.

Report unsupported, skipped, incomplete, flaky, or failed validation explicitly with reason and impact.

## Skill validation matrix

For a new or changed Hermes skill, validate as applicable:

- discovery in the installed skill index;
- successful `skill_view` loading;
- concise description matches intended development prompts;
- description does not match representative unrelated prompts;
- supporting files appear as linked files and load individually;
- no unsupported auto-load, routing, global prompt, model, MCP, or external-service change;
- checkpoint template can reconstruct state from disk alone;
- coexistence with relevant installed skills through unique naming and unchanged neighbor content;
- model-independent wording and no provider-specific requirement unless declared;
- security scan or authoring checks available in the installed Hermes build.

Selection/non-selection tests based only on description matching are routing proxies unless exercised through a live model. Label them accordingly.

## Natural-language agent validation

Schema/fixture acceptance does not prove an agent-driven workflow works. For Hermes skills, exercise representative requests through a live one-shot Hermes process and verify resulting artifacts:

```bash
cd "$WORKSPACE"
/usr/bin/time -o "$SESSION/time.txt" -f 'elapsed=%e rss_kb=%M' \
  timeout 300 hermes --yolo --usage-file "$SESSION/usage.json" chat \
  --query-file "$SESSION/prompt.txt" --format stream-json --quiet --max-turns 20 \
  > "$SESSION/stream.jsonl" 2> "$SESSION/stderr.log"
```

- Keep one prompt file, stream JSONL, stderr, usage JSON and exit status per scenario; work in an isolated workspace directory. The global `--usage-file` precedes the subcommand. Use `--yolo` only for non-interactive tool use inside an authorized sandbox.
- Bound wall time externally with `timeout`; do not assume a CLI budget flag exists (`--run-budget` has been rejected as an unsupported gateway CLI option — use shell timeout or a checked config/CLI equivalent).
- Usage JSON reports `api_calls`, input/output/cache-read/reasoning tokens, model/provider and duration; stream JSONL contains `tool_use`, `tool_result`, `text` and final `result` events. Report cached input separately from uncached input; never infer token savings from file bytes.
- Prompt for economy: name the skill/CLI and allowed directories, restrict to the smallest relevant reference set, prohibit new tools/permanent scripts, require verbose JSON to be redirected to files and summarized as small excerpts, and require exact commands/state/counts/gaps. Without this, agents often read large skill references, help output and fixtures and burn many calls.
- A live session can take minutes and millions of cached input tokens because the model loads skill context and uses tools; run at most two concurrently on a 2-vCPU workstation and timebox with `--max-turns`.
- Judge success from postcondition artifacts/workspace state, not final prose: parse the workspace/result JSON and verify real observations/evidence, state (`completed|partial|blocked|deferred`), stop reason, gaps and unresolved leads. Record the Hermes process exit code separately. Never accept `deferred`, budget exhaustion or a zero-observation no-op as completed live validation.
- Expect commercial live-provider scenarios to end partial/deferred with explicit gaps; include negative-control fixtures and at least one genuinely completable narrow workflow when acceptance requires a completed live demonstration.

## Comparative measurement

For baseline-versus-optimized comparisons, use the same task, code identity, environment, model/provider, cache state policy, and acceptance checks. Repeat enough times to expose noise when measuring latency or model usage. Report raw samples and aggregation method.

If live request telemetry is unavailable, compare deterministic proxies only—such as files read, bytes loaded, commands/tool operations, wall time, and regression invocations—and state that token improvement was not measured.
