# Passive reconnaissance of a public exchange + live-dealer table-game site and a "fully live-controllable backend" play-money-coin rebuild

> Date: 2026-10-30
>
> Scenario: Web / JS reverse engineering (R3 js-reverse) + real-time protocol analysis + local rebuild (multi-agent swarm)
>
> Sanitization: target domain, brand, accounts, tokens, and encryption keys are all given as placeholders or category descriptions; no raw packet captures included.

## Scenario category

JS signing/encryption envelope + packet capture analysis + local rebuild

## Target overview

Public passive observation only: extract the information architecture, API shape, and real-time cadence of a sports exchange (match odds / bookmaker / fancy) plus live card-table site (dt20 / teen20 / lucky7 etc.),
then rebuild it with our own branding and virtual chips (no real money involved): Next.js player frontend + Next.js admin console + Spring Boot Modulith backend.
The requirement is that the admin console can control all frontend content and backend betting logic in real time.

## Scope summary (sanitized)

- auth_basis: public_passive_observation (no site authorization; active testing excluded)
- network_profile: read-only browsing of public pages + public demo login; separate Chrome profile recorded via CDP
- asset_types: [web, frontend_js, encrypted_api_envelope, websocket_score_feed, screenshot]

## Roles

- lead_role: lead (coordinator)
- specialists: [cie (bundle/realtime analysis), cre (product/odds math), ui-analyst, multiple implementation workers]

## Full execution chain

1. master-route selects R3; at case-init we stated `public_passive_observation` and out_of_scope (no scanning, no brute forcing, no touching payments); capture only started after case-guard passed.
2. Separate Chrome profile + CDP (isolated port) recording: first the logged-out home page through CF, then 22 static routes, the sports list, 5 events, and 11 card tables; long single tasks used a detached script to dodge the 10-minute tool timeout.
3. All API responses are AES envelopes; the key is hidden in the obfuscated preamble code. Wrote an offline decoder (no additional requests to the live site) to batch-decode the recorded traffic.
4. Derived the real-time cadence from the decoded samples: odds polled at ~500 ms, card tables at ~700 ms, scores over a separate socket (revision/baseRevision deltas). On that basis designed STOMP push + per-topic seq + Redis replay buffer + REST snapshot fallback.
5. Evidence E-001..E-009 gets SHA-256 + review_case `--verify-hashes --strict` passes (Gate G1); anonymized copies are stored in the project Docs.
6. Specs first: backend-contract (module table + migration number ranges + build isolation), realtime (envelope/replay/authorization), casino (provably fair algorithm + cross-language test vectors), domain-model, PRD -- then distributed to workers.
7. Multiple workers implemented in parallel (identity/wallet/cms/realtime/admin/sportsbook/casino + two frontends); the coordinator independently re-verified each one (isolated build directories, Testcontainers, real HTTP + real JWT) before committing per module.
8. Phase 7: fan-out load test with 2,000 STOMP subscribers; security self-review S-01..S-08b all fixed with regression tests; Playwright e2e covering "admin action -> takes effect on the frontend without refresh"; measurable visual-consistency check per the recon must-match rules.

## Evidence chain summary (sanitized)

| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-003 | n/a | observed | network | `node recorder.mjs --cdp 9333 --out runs/r03 --routes routes.txt` (CDP passive recording) | F-001 |
| E-006 | n/a | validated | file | `node decode.mjs runs/r03/*.json --key-from preamble.js > decoded.ndjson` (offline envelope decode) | F-002 |
| E-008 | n/a | observed | runtime_visual | `node crawl.mjs --tables tables.txt --shots 1440,390` (UI baseline + token sampling) | F-004 |

## Finding / Path summary

- top_finding: The site's "real time" is actually high-frequency polling plus an AES envelope; the rebuild replaces it with push (STOMP + seq + replay), cutting latency from the polling-period level to sub-second, and allowing direct control from the admin console.
- path_type: callflow
- path_one_liner: admin action -> module service (audit written in the same transaction) -> after-commit publish -> Redis seq/buffer/fan-out -> STOMP -> frontend merges by seq, with gaps filled by REST replay or snapshot.

## Pitfall log

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Workers did not persist for a long time; context lost after a session interruption | Large tasks conceived in one go; sessions were paused or interrupted | Require "persist per slice" (migration -> domain -> controller -> tests); after an interruption start a new worker and state explicitly "complete and verify against the existing files, do not rewrite" | ~1 h cumulative |
| `adm` in the JWT (= can enter the admin console) was treated as "platform administrator", causing the proxy layer to read all-platform data | One boolean carried two semantics, "audience" and "data scope" | Split into `console()` (audience) and `globalScope()/canReach()/scopePath()` (scope); write the HTTP regression test where "the old code must fail" first, then fix | ~40 min |
| Frontend/backend field names inconsistent (marketId/selectionId/limits/delaySec vs id/minStake/betDelaySec) | The UI guessed field names from the spec; the backend named them per its own domain | Put a single wire normalizer in the shared SDK, used by both frontends; unit tests use real backend samples | ~25 min |
| Parallel builds overwrote each other's target/ | Multiple workers running mvn at once | Give each worker its own build directory via an env var (e.g. `{build_dir_env}=target-<name>`) | ~15 min |
| Player login/accept-rules bumped the optimistic-lock version, causing the immediately following admin lock to intermittently 409 | Using entity save for a "bookkeeping" update | Bookkeeping fields changed to native targeted UPDATE, leaving version untouched; added regression tests | ~15 min |
| Next keeps the previous route's hidden DOM, so the e2e selector matched two elements | Client-side route cache | Constrain assertions with `:visible`; use different test ids for desktop/mobile duplicate components | ~10 min |

## Toolchain findings

- CDP direct connection to an already-logged-in separate profile passes CF more easily than a fresh headless instance, and does not pollute the everyday browser.
- Node 22 ships with WebSocket: a dependency-free STOMP 1.2 framer was enough for a 2,000-connection load test, p99 182 ms, 0 loss.
- Spring Modulith's ModularityTests effectively block direct cross-module references; shared kernel via port interfaces (FeatureFlags, ApprovalGateway, RealtimePublisher).
- Provably fair: HMAC-SHA256 byte stream + rejection sampling (no modulo bias) + inverse Fisher-Yates. Java and browser-side TS align card by card on the same test vectors; e2e recomputes the hash and the deal inside the browser.

## Key code/commands

```
# Evidence integrity
python skills/case-review/scripts/review_case.py {case_root} --verify-hashes --strict
# Isolated build + targeted tests
{build_dir_env}=target-<name> ./mvnw -q -Dtest='ModularityTests,<Module>IntegrationTest' test
# Full gate (including e2e)
scripts/verify.sh --e2e
# Fan-out load test
node tools/load/ws-load.mjs --url ws://{remote_host}:{port}/ws --topic /topic/site-config --clients 2000 --trigger ./publish.sh
```

## Suggestions for this package

- The R3 route could add an "encrypted API envelope" sub-branch: locate the key in the preamble code first and decode offline, avoiding additional requests to the target.
- The case-init template could add out_of_scope defaults for "rebuild-type tasks" (do not copy brand/assets/copy; do not connect real-money payments).
- For multi-agent scenarios, role-map SHOULD add the hard requirement that "the coordinator must independently re-verify worker output" (isolated build directory + real HTTP tests).

## Reusable patterns/script fragments

- "Audience vs scope" separation: `console()` decides only whether you can enter the admin console; all data queries go through `globalScope()/canReach()/scopePath()`.
- The real-time push trio: per-topic monotonic seq + bounded Redis buffer (200 entries / 10 min) + gap replay or `{reset:true}` triggering a REST snapshot.
- after-commit publishing: rolled-back changes are never broadcast; audit writes use `Propagation.MANDATORY` in the same transaction as the business logic.

## Evolution actions

- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill docs
- [x] Added a pitfalls entry (this item)
- [ ] No update needed

## Environment information

- OS: macOS (colima 4 CPU / 6 GB)
- Tool versions: Node 22, JDK 21, Spring Boot 4.1, Next.js 16, Postgres 17, Redis 7, Playwright (system Chrome)
- Target platform/version: public Web (Angular frontend + encrypted JSON API + score socket), capture date 2026-10-29

---
<!-- [evolution stats] New patterns this time: 3 | Toolchain issues fixed this time: 0 -->
<!-- [community contribution] User consent obtained; PR submitted per CONTRIBUTE-BACK.md -->
