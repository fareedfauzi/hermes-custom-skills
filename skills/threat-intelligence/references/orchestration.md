# Investigation Orchestration (Hermes TI Phase 2B)

Phase 2B adds deterministic investigation planning and capability-based routing on top of the Phase 2A execution layer. It does **not** call providers, execute adapters or traverse recursively; execution belongs to Phase 3 adapters and Phase 4 recursive investigation. The planner produces a reviewable plan with explicit gaps rather than fabricated results.

## CLI

```bash
cd /root/.agents/skills/threat-intelligence/scripts

# Plan from natural language (standard profile)
python3 ti.py plan --request "Research ransomware activity targeting healthcare in Germany over the last 30 days" --json

# Profiles and explicit overrides
python3 ti.py profiles
python3 ti.py plan --request "Enrich these IOCs in bulk: 8.8.8.8, example.com" --profile deep
python3 ti.py plan --request "Investigate 8.8.8.8" --profile quick \
  --override providers_per_capability=4 --override max_pages=2 --override include_providers=netlas

# Batch validation fixture (16 representative requests)
python3 ti.py plan --batch-file tests/fixtures/requests_phase2b.json --no-health --json --output plans.json

# Schema
python3 ti.py schema investigation_plan
python3 ti.py schema plan_step
python3 ti.py schema gap
python3 ti.py schema skill_route
```

`--as-of ISO` fixes the reference time for relative windows (e.g., `2026-12-20T12:00:00Z`). `--no-health` ignores the dynamic TTL health cache; default uses the Phase 2A health state. `--request-file FILE` reads a request from a text file. Output never includes credentials or provider response bodies.

## Planner pipeline (deterministic)

1. **Request normalization:** refang indicators, redact loaded secret values, parse entities (URL, domain, email, MD5/SHA1/SHA256, IPv4/IPv6, CVE, ASN) with type validation via `ti_lib.schemas`. Provider hostnames mentioned in prose (e.g., `TwitterAPI.io`) are not misclassified as IOCs.
2. **Constraint extraction:**
   - geography: country/region names -> canonical names
   - sector: industry/sector terms -> canonical sector labels
   - temporal: relative windows (`last 30 days`, `past 90 days`, `this week`), explicit dates and years (CVE years ignored), resolved against `--as-of`/current UTC
   - expected outputs: flash report, executive summary, intelligence report, IOC list, STIX/TAXII, timeline, attribution assessment, detection rules (Sigma/YARA/KQL), evidence package, findings table, PDF
   - explicit skill mentions
3. **Intent detection:** rule-based multi-label classification covering IOC, bulk IOC, malware analysis, infrastructure, actor, campaign, ransomware, phishing, vulnerability, offensive AI, geographic, sector, emerging threat, attribution, DFIR enrichment, threat hunting, repository research, social OSINT, evidence validation, open-ended research. Multiple matches become a **compound** plan.
4. **Capability expansion:** intent-defined capabilities plus entity-type capabilities (e.g., IP adds infrastructure/passive DNS/WHOIS/geography; hash adds malware/file/sandbox report lookups).
5. **Capability-based provider selection:** for each capability, look up tagged providers in `PROVIDER_CAPABILITY_TAGS`, assess credential presence and registry/dynamic health, select available providers up to the profile breadth, and classify every unavailable candidate. Providers are complementary, never fallback-only; first selected is `primary`, rest `complementary`.
6. **Gap preservation:** unavailable providers and uncovered capabilities are recorded as `gaps` with a reason category; profile-deferred providers are recorded as `profile_deferred` unresolved steps; explicit user exclusions are recorded as `excluded_by_override`; unavailable skill contracts (e.g., `dfir-pc`) become `skill_unavailable` gaps.
7. **Cross-skill routing:** select only relevant skill contracts/references (progressive disclosure), plus output-driven routes (report, detection, PDF, attribution).
8. **Budgets and completion criteria:** attach profile budgets, planning-only recursion policy and explicit completion criteria.

## Failure/gap categories

| Reason category | Meaning / example |
|---|---|
| `invalid_authentication` | HTTP 401/invalid credentials (e.g., `GITHUB_TOKEN`) |
| `permission_restriction` | HTTP 403/plan endpoint entitlement (e.g., Silent Push) |
| `quota_exhaustion` | Credits/rate limit/422 quota (e.g., Censys credits reset 2027-01-01) |
| `unsupported_capability` | Service/capability disabled or unavailable (e.g., TwitterAPI.io HTTP 410) |
| `missing_credential` | Required credential variable not configured (e.g., Kaspersky FF, ThreatBook, CyberBriefing) |
| `no_available_provider` | No provider selected/tagged/available for a capability |
| `deferred_by_profile` | Relevant provider deferred by quick/standard breadth limit; use deeper profile or override |
| `excluded_by_user` | Provider excluded via override |
| `unavailable` | Skill/remote dependency unavailable (e.g., DFIR PC timed out; local DFIR path remains) |
| `missing_input` | IOC request with no valid indicators; input required before enrichment |
| `capability_mismatch` | `include_providers` override did not match any planned capability |

## Investigation profiles

| Profile | Purpose | Providers per capability | Pagination / timeout / budgets |
|---|---|---|---|
| `quick` | Fast triage; top providers per capability; deferred providers explicit | 2 | 1 page, 20 items, 10 s, 1 retry, recursion depth 0, max nodes 10 |
| `standard` | Broad complementary coverage | 6 | 3 pages, 50 items, 30 s, 2 retries, recursion depth 2, max nodes 50 |
| `deep` | Exhaustive; all applicable available providers | all (999) | 10 pages, 100 items, 60 s, 3 retries, recursion depth 3, max nodes 200 |

Overrides are explicit user control (`--override`), validated against allowed keys; `include_providers`/`exclude_providers` accept comma-separated provider ids. Profiles never silently drop relevant providers: deferred providers and profile budgets are written into the plan (`deferred_providers`, `unresolved_steps`, `budgets`).

## Plan schema (`hermes-ti.plan/1.0`)

Top-level fields: `schema_version`, `plan_id` (deterministic), `created_at`, `request`, `profile`, `intent` (`types`, `primary`, `compound`, `detection`), `entities`, `keywords`, `constraints` (geography, sector, temporal, expected_outputs, explicit_skill_mentions), `steps`, `skills`, `references`, `capability_coverage`, `gaps`, `unresolved_steps`, `scope_warnings`, `completion_criteria`, `budgets`, `recursion_policy`, `execution_mode`, `context_optimization`.

A step contains `step_id`, `intent`, `title`, `objective`, `capabilities`, `providers`, `blocked_providers`, `deferred_providers`, `excluded_providers`, `external_tools`, `methods`, `skills`, `expected_outputs`, `completion_criteria`, `status` (`planned`/`partial`/`blocked`), `budget`, and `capability_coverage`. See `references/schemas.md` and `scripts/ti_lib/planner.py`.

## Context / token optimization

- Planner runs deterministically in Python; no LLM needed for parsing/routing.
- Output is compact JSON with structural metadata only; provider bodies/results are never included.
- Progressive disclosure: `references` lists only the documents required by the detected intents (e.g., single IOC -> provider-registry + schemas; DFIR -> routing-contracts + schemas; attribution -> routing-contracts + schemas).
- Selective skill loading: only contracts triggered by intent/output are returned; skill instructions remain outside the code.
- No duplicate orchestration framework, multi-agent swarm, persistent intelligence warehouse or new dependency was introduced.
- Execution remains passive, read-only; write actions listed in the registry stay approval-gated and are never planned as automatic steps (Triage/Hybrid Analysis retrieval only; no sample submission/execution; no MANTIS).

## Known Phase 2B gaps

- Provider adapters are still Phase 3; plans declare steps/providers but do not fetch results.
- Phase 2B itself only plans; recursive traversal/pivot execution and node-budget enforcement are implemented by the Phase 4 investigation engine (`ti.py investigate`, `ti_lib/investigation.py`, `ti_lib/workspace.py`). `recursion_policy` remains planning metadata; Phase 2B does not call providers.
- Intelligence tradecraft/structured analytical techniques are Phase 5; attribution confidence methodology is Phase 7 (the plan routes the contract and collects evidence steps only).
- Full MARE/DFIR integration is Phase 6; Phase 2B only routes contracts and evidence refs.
- Unavailable providers observed in Phase 2A (Censys quota, Silent Push entitlement, GitHub invalid token, TwitterAPI.io discontinued, missing Kaspersky FF/ThreatBook/CyberBriefing keys) are preserved as plan gaps.
