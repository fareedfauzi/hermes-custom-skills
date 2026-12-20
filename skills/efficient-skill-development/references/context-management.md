# Context Management

## Inventory-first discovery

Use the cheapest authoritative map before opening implementation files:

1. Project manifest, package metadata, lockfile, or existing inventory.
2. Architecture/index documentation and entry-point registries.
3. Bounded file listing and targeted symbol/content search.
4. Relevant file, function, or section reads.
5. Broader traversal only when earlier steps cannot establish scope.

Record the inventory command or source, its timestamp or content identity when relevant, and the selected paths. Do not treat an outdated catalog as current without an integrity check.

## Selective reading

- Read entry points, interfaces, registries, tests, and callers tied to the acceptance criteria.
- Search for exact identifiers before reading whole modules.
- Use bounded line ranges or extracted sections for large files.
- Keep a per-phase set of files already read and their content hashes or modification identities when practical. Re-read only after a detected change or when a different section is required.
- Save large extracts and raw evidence to disk. Bring only findings, paths, counts, and decisive excerpts into model context.
- Do not recursively read every repository file merely to "understand the codebase." Document why a broad scan is necessary when one is used.

## Heavy audits via parallel subagents

When discovery requires reading many large artifacts (multi-phase reports,
whole wrapper or skill trees), dispatch read-only subagents with a strict
`output_schema` and consume only their compact JSON summaries; keep the
parent's context for decisions. Give each child the exact paths plus the
vocabulary it must preserve (capability states, gap taxonomies), and when
a child's premise is wrong, send a steering correction instead of
re-reading the corpus yourself. Pass nothing besides the recognized task fields (`goal`, `context`, `output_schema`, `images`) — unknown keys such
as `type` or ad-hoc schema hints get the whole task refused before it
starts. A refused task in a batch does not block its siblings; re-dispatch
the refused one alone with a corrected payload.

When the corpus is reference material whose style or conventions must be
learned, not just inventoried, read the single most authoritative artifact
yourself first for calibration, and contract the children to return only
findings with verbatim quotes. Then verify each quote against the source
before accepting it: quote-grep turns a self-reported digest into evidence
for a fraction of the tokens of a full parent-side read, while an
unverified digest lets a plausible misreading propagate into the
deliverable.

## Progressive skill disclosure

Hermes exposes a compact skill name/description index and loads a skill body with `skill_view`. Support files under `references/`, `templates/`, `scripts/`, and `assets/` are explicitly loaded on demand and are not standalone skills. Keep `SKILL.md` operational and short; put detailed procedures in references grouped by decision point.

Do not add this skill to `skills.auto_load` merely to improve selection. Its concise description is the normal routing signal. Explicit `skill_view`, a skill slash command, or an approved preload may load it when needed. This avoids injecting its full body into unrelated sessions.

## Context boundaries and compaction

Create a concise working summary at natural boundaries: after audit, after implementation, after targeted validation, and before final regression. Preserve:

- scope and acceptance criteria;
- architecture and security decisions with rationale;
- changed files and content identities;
- completed and pending workstreams;
- validation commands, results, and evidence paths;
- blockers, limitations, and the exact next step.

Hermes can compact automatically near context limits and supports `/compress` or `/compact` where the active surface exposes them. Do not force compaction after every phase; use it when context pressure or a long phase transition justifies it. Never terminate a session, switch models, or change routing without authorization.

## Usage accounting

When telemetry exists, record per request:

- API request count;
- total input or prompt tokens;
- uncached/fresh input tokens;
- cache-read input tokens;
- cache-write/creation input tokens;
- output/completion tokens;
- model/provider and measurement source;
- tool calls, distinguishing wrapper calls from underlying operations when possible.

Provider fields differ. State the mapping used. Do not label total prompt tokens as newly generated tokens. If telemetry lacks a field, report it as unavailable rather than estimating it from characters, bytes, or another provider's ratio.

Deterministic proxies such as files opened, bytes read, wall time, or tool calls may compare workflows, but label them as proxies and never convert them into claimed token savings without measured token telemetry.
