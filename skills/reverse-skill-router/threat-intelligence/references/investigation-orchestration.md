# Investigation Orchestration and Capability Routing

Use this reference for natural-language investigation planning, provider selection, configurable profiles and cross-skill handoff. Implementation lives in `/root/.agents/skills/threat-intelligence/scripts/ti_lib/planner.py`; the CLI is `/root/.agents/skills/threat-intelligence/scripts/ti.py`.

## Non-negotiable rules

- Planning is **deterministic Python**, not LLM parsing. It performs no provider calls and fabricates no provider results; adapter execution is Phase 3 and recursive traversal is Phase 4.
- Parse first, route second: extract entities, constraints and expected outputs before classifying intents and selecting providers.
- Treat providers as complementary sources (primary + complementary), not sequential fallbacks. Never invent duplicate orchestration frameworks, multi-agent swarms, dependencies or persistent intelligence datasets.
- Preserve passive, read-only operation: no submissions, scans, uploads, sandbox execution, write actions or MANTIS integration. Triage/Hybrid Analysis retrieval only; MARE remains static-only.
- Keep existing MARE, DFIR, threat-hunting, evidence-validation and reporting skill files unmodified; route contracts and evidence references only.
- Do not silently drop relevant research. Providers excluded by profile breadth, user override or entitlement blockers must be recorded explicitly.

## Planner pipeline

1. **Normalize request:** refang indicators, redact loaded secrets, extract typed entities (URL, domain, email, MD5/SHA1/SHA256, IPv4/IPv6, CVE, ASN) using the normalized schemas.
2. **Extract constraints:** canonical geography, sector, temporal window (relative windows, explicit dates/years resolved against `--as-of` or UTC), expected outputs (report/flash/STIX/timeline/attribution/detection/evidence table/PDF) and explicit skill mentions.
3. **Classify intents:** rule-based multi-label detection; multiple matches become a compound plan with a primary intent and stage-ordered steps. Supported classes: IOC, bulk IOC, malware analysis, infrastructure, actor, campaign, attribution, ransomware, phishing, vulnerability, offensive AI, geographic, sector, emerging threat, DFIR enrichment, threat hunting, evidence validation, repository research, social OSINT, open-ended.
4. **Expand capabilities:** intent capabilities plus entity-type capabilities (IP adds infrastructure/passive DNS/WHOIS/geography; hash adds malware/file/sandbox; CVE adds vulnerability/exploit; URL adds URL-scan/phishing).
5. **Select providers:** for each capability, look up tagged providers, assess credentials and baseline/dynamic health, choose available providers up to profile breadth, mark first selected `primary` and others `complementary`. Apply `include_providers`/`exclude_providers` overrides.
6. **Record gaps:** blocked providers, uncovered capabilities, profile deferrals, user exclusions, unavailable skills and missing inputs become explicit gaps/unresolved steps.
7. **Route skills/references:** include only triggered contracts and required references (progressive disclosure).
8. **Attach budgets and completion criteria:** profile budgets and planning-only recursion policy are metadata; execution is deferred.

## Parsing pitfalls

- **Provider hostnames in prose are not IOCs.** Exclude known provider base hosts (and their parent/subdomain variants) when extracting domains; a request saying `TwitterAPI.io` or `Censys` must not create an IOC entity or an IOC step.
- **CVE IDs contain years.** Strip `CVE-\d{4}-\d+` before temporal year extraction; otherwise `CVE-2024-3400` becomes a 2024 timeframe. Parse explicit `YYYY-MM-DD` dates before standalone years.
- **Constraints are not intents.** Words like `sector` in “targeting the energy sector” describe scope; trigger a sector investigation step only for explicit research phrasing (`sector research`, `threat landscape for`, `by sector`, etc.), not every occurrence of a sector term.
- **Known artifact extensions are not domains.** Do not treat `sample.exe`, `report.pdf`, etc. as domain indicators.
- **Top-level outputs must be complete:** after step construction, merge explicit output phrases with intent default outputs into `constraints.expected_outputs`; keep `expected_outputs_explicit` separately.
- **De-duplicate capability tags and provider lists:** if a provider is selected for one capability in a step, do not also list it under `deferred_providers` for that step. Aggregate blocked-provider gaps by step/provider/category and keep their capability list.

## Profiles and overrides

| Profile | Providers/capability | Max pages | Page limit | Timeout | Retries | Concurrency | Recursion depth | Max nodes | Cache TTL | Max bytes |
|---|---|---|---|---|---|---|---|---|---|---|
| quick | 2 | 1 | 20 | 10 s | 1 | 4 | 0 | 10 | 900 s | 500,000 |
| standard | 6 | 3 | 50 | 30 s | 2 | 4 | 2 | 50 | 3,600 s | 1,500,000 |
| deep | all (999) | 10 | 100 | 60 s | 3 | 6 | 3 | 200 | 7,200 s | 3,000,000 |

- Validate override keys and numeric bounds; reject unknown keys/profiles with a non-zero CLI exit.
- `include_providers` force-selects matching available providers (record unmatched include overrides as `capability_mismatch`); `exclude_providers` removes them and records `excluded_by_override`.
- Quick/standard deferrals are recorded as `profile_deferred` unresolved steps; deep selects all applicable available providers (no profile deferrals).
- `recursion_depth` and `max_nodes` are planning metadata until the recursive engine exists; do not claim traversal was executed.

## Failure categories and gaps

| Reason category | Classification rule / example |
|---|---|
| `invalid_authentication` | HTTP 401 / invalid or bad credentials |
| `permission_restriction` | HTTP 403 / plan or endpoint entitlement |
| `quota_exhaustion` | HTTP 402/422 credit/quota or 429 rate limit; dynamic health override |
| `unsupported_capability` | HTTP 410/service discontinued or capability unsupported |
| `missing_credential` | Required credential variable not configured |
| `no_available_provider` | No selected provider for a needed capability |
| `deferred_by_profile` | Available provider beyond profile breadth; use deeper profile/override |
| `excluded_by_user` | Provider excluded by override |
| `unavailable` | Skill/remote dependency unavailable (e.g., DFIR PC); retain local path |
| `missing_input` | IOC/DFIR request has no valid entities |
| `capability_mismatch` | `include_providers` provider matches no planned capability |

Preserve blocked providers even when alternatives cover the capability. Every gap carries `step_id`, `type`, `provider`/`capability`, `reason_category`, `reason`, `impact` and `source`. `scope_warnings` separately captures missing timeframe/geography/sector, missing indicators and incomplete requests.

## Plan schema (`hermes-ti.plan/1.0`)

- **Top level:** `schema_version`, deterministic `plan_id`, `created_at`, `request`, `profile` (`name`, `settings`, `overrides`, `description`), `intent` (`types`, `primary`, `compound`, `detection`), `entities`, `keywords`, `constraints`, `steps`, `skills`, `references`, `capability_coverage`, `gaps`, `unresolved_steps`, `scope_warnings`, `completion_criteria`, `budgets`, `recursion_policy`, `execution_mode: plan_only_phase2b`, `context_optimization`.
- **Step:** `step_id`, `intent`, `title`, `objective`, `capabilities`, `providers` (id/name/status/role/credential/capabilities/warnings), `blocked_providers`, `deferred_providers`, `excluded_providers`, `external_tools`, `methods`, `skills`, `expected_outputs`, `completion_criteria`, `status` (`planned`/`partial`/`blocked`), `budget`, `capability_coverage`.
- **Gap / skill route:** gap fields above; skill route includes `contract_id`, `skill`, `mode`, `role`, `contract`, `reason`, `availability`, `prerequisites`.
- Plans contain no provider observations/results; the Phase 2A normalized schemas (`query`, `entity`, `observation`, `relationship`, `provider_result`, `error`, `evidence_ref`) describe execution output.

## Cross-skill routing contracts

| Contract id | Skill | Mode | Availability | Trigger / contract summary |
|---|---|---|---|---|
| `malware-re` | `malware-re` | selective_load | installed | Malware/sample intent; MARE static-only workflow; consume evidence refs; no skill edits/dynamic execution |
| `windows-dfir` | `windows-dfir` | selective_load | installed | DFIR enrichment; preserve Evidence→Finding→Path; embed TI refs without DFIR schema changes |
| `dfir-pc` | `dfir-pc` | conditional | unavailable_observed | Only if live remote DFIR PC required; timeout becomes explicit unavailable gap; local evidence path remains |
| `threat-hunting` | `threat-hunting` | selective_load | installed | Hunting intent or Sigma/YARA/KQL/hypotheses output; false-positive analysis; no blocking |
| `grounded-citations` | `grounded-citations` | selective_load | installed | Evidence validation, claim/source provenance, conflicts; no confidence inflation |
| `apt-report-writing` | `apt-report-writing` | selective_load | installed | Report/flash/executive/attribution output; existing templates/confidence/TLP |
| `research-report-design` | `research-report-design` | optional | installed | Publication PDF output only; no new intelligence logic |
| `email-security` | `email-security` | optional | installed | Phishing/email artifact review; passive only |
| `attribution-methodology` | `threat-intelligence` | route_contract | phase7_planned | Attribution intent/claim; evidence matrix + competing hypotheses contract; no single-indicator attribution; full tradecraft/attribution is later phases |

Load only route entries returned by the plan. Keep skill instructions as methodology and deterministic code as execution.

## CLI and validation recipe

```bash
cd /root/.agents/skills/threat-intelligence/scripts
python3 ti.py profiles
python3 ti.py plan --request "Research ransomware activity targeting healthcare in Germany over the last 30 days" --json
python3 ti.py plan --request "Enrich these IOCs in bulk: 8.8.8.8, example.com" --profile deep
python3 ti.py plan --request "Investigate 8.8.8.8" --profile quick \
  --override providers_per_capability=4 --override max_pages=2 --override include_providers=netlas
python3 ti.py plan --batch-file tests/fixtures/requests_phase2b.json --no-health --json --output plans.json
python3 ti.py schema investigation_plan
/usr/bin/python3 -m pytest tests/test_phase2a.py tests/test_phase2b.py -q
```

Validation should cover: single/bulk IOC; malware→enrichment; geographic/sector/temporal; ransomware, phishing, offensive AI, emerging threats; actor attribution/campaign; DFIR enrichment (including unavailable `dfir-pc` gap); compound requests; blocked/unconfigured providers; incomplete intelligence; profile breadth/deferral; overrides; no provider-result fabrication; no secret leaks in plan output; and existing skill files unchanged. `scripts/tests/fixtures/requests_phase2b.json` holds representative requests; `/opt/security-tools/audits/hermes-ti-phase2b.md` records the implementation audit.
