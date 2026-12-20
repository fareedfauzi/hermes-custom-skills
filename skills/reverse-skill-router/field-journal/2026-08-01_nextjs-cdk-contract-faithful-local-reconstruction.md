# Contract-faithful local reconstruction of a Next.js CDK order center

> Date: 2026-08-01
>
> Scenario: Web / API / JS reverse engineering and local reconstruction
>
> Redaction: the target domain and port use standard placeholders; credentials, CDKs, order identifiers, and private paths retain only their category, not the original values

## Scenario classification

Web / API / JS reverse engineering

## Target overview

For a Next.js single-page order center, built a four-source evidence chain of "entry snapshot, static bundle, runtime page, public OpenAPI" and, without connecting to the real payment, worker, and check services, reconstructed a runnable local project with the same information architecture, the same browser request shapes, the same response projection, and the same order state semantics.

## Scope summary (redacted)

- auth_basis: the user provided the entry point and asked for analysis plus a matching local implementation
- network_profile: read-only review of the public entry point and public OpenAPI; build and acceptance both point at loopback addresses
- asset_types: [web, frontend_js, public_openapi, screenshot, local_source]
- fixture_profile: synthetic CDK, synthetic credential, synthetic payment links, deterministic worker/check/payment adapters

## Roles

- lead_role: lead
- specialists: [cre, doc]

## Complete execution chain

1. Froze the entry HTML, response headers, public OpenAPI, and SHA-256, and reused the existing static package and browser forensics.
2. Extracted routes, request body fields, headers, Storage keys, polling intervals, conditional rendering, and the state vocabulary from the main page bundle.
3. Modeled the page-internal legacy API and the public v1 API separately, building a serializer for each, to avoid field drift from sharing DTOs.
4. Derived desktop geometry, mobile breakpoints, card hierarchy, control states, and copy baselines from the runtime full-page screenshot, DOM, and CSS.
5. Built a canonical domain model, CDK ledger, and deterministic state machine; external capabilities are carried by `CHECK_FN`, `PAYMENT_PROVIDER`, and `WORKER_GATEWAY` fixture adapters.
6. Reduced credentials and payment links immediately at request time to a digest, type, and safety hint; the persistence model has no slot for the raw value.
7. Ran contract tests for single, batch, detail, cancel, resubmit, pagination, dual authentication, and the OpenAPI document.
8. Verified visuals with desktop and mobile browser screenshots; produced delivery evidence via production build, API smoke tests, secret scanning, and extraction re-verification.

## Evidence chain summary (redacted)

| E-id | source_type | Reusable command pattern | Related conclusion |
|------|-------------|----------------|----------|
| E-001 | network/file | `curl -D headers -o page https://{target_domain}/<entry>; shasum -a 256 page` | framework entry and timestamp baseline |
| E-002 | frontend_js/openapi | `rg 'sessionStorage|/api/|productType|customerToken' {formatted_chunk}`; `jq '{info,paths,securitySchemes}' openapi.json` | legacy requests, states, browser storage, and the v1 contract |
| E-003 | runtime_visual/local_qa | `chromium --headless ...; screenshot + DOMRect`; `npm test && npm run build && BASE_URL=... npm run smoke` | desktop/mobile geometry, conditional rendering, and the local contract loop |

## Finding / Path summary

- top_finding: the page-internal legacy API and the public v1 API share business semantics, but differ in request fields, authentication entry points, and response projection; reconstruction needs "one domain model, two boundary serializers".
- path_type: callflow
- path_one_liner: form input -> page field mapping -> legacy Route Handler -> canonical service -> fixture adapter/ledger -> legacy serializer -> polling render.

## Pitfalls

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Building endpoints by route name alone still left page fields blank | legacy and v1 response fields are not the same DTO | Reverse-engineered the serializer from the bundle's property read sites, and contract-tested both boundaries separately | ~45 min |
| The initial page form and the bound form got mixed together | Multiple cards, hints, buttons, and lists are conditionally rendered | Froze the unbound baseline first, then built an interaction matrix by CDK/order state | ~30 min |
| The batch endpoint needs to express both partial success and ledger consistency | Promoting a single-item error to a whole-batch exception loses the original page's per-item result semantics | Parse item by item first, then emit created/duplicate/failed in order within one store mutation, and at the end verify the ledger once and persist atomically | ~35 min |
| Ambiguity between documented required fields and property names | OpenAPI and the page's internal call surface evolve independently | Kept the spec fields while recognizing compatibility aliases at the boundary; the report lists the adjudication basis separately | ~15 min |
| Visuals looked close but vertical error kept accumulating | Small deviations in card padding, line-height, and gap add up | Constrained by full page height, main column width, and key DOMRects; regressed section by section with screenshots | ~40 min |
| Fixture hint copy broke the identical first screen | Implementation notes were mixed directly into the product UI | UI keeps the forensic baseline; fixture notes go in the README; inputs still use deterministic examples | ~15 min |

## Toolchain findings

- The bundle's property read sites are better than the endpoint paths themselves for recovering response DTOs.
- Layering legacy/v1 serializers lets page compatibility and public API stability hold at the same time.
- `fullPage` screenshots must be combined with viewport width, total page height, and DOMRect; raw pixel similarity is inflated by font anti-aliasing.
- Batch orders should preserve per-item created/duplicate/failed; deduplication, capacity decrement, and ledger verification belong in the same mutation, with only one atomic file replacement at the end.
- Secret scanning should cover source code, the runtime store, test logs, and the expanded final archive directory, not just the Git work tree.

## Key code/commands

```bash
# static call surface and state fields
rg -n 'customerToken|productType|upiExpiresAt|customerResubmitCount|sessionStorage' {formatted_chunk}

# public API structure
jq '{openapi,info,paths:(.paths|keys),security:.components.securitySchemes}' openapi.json

# local quality gate
npm run lint
npm test
npx tsc --noEmit
npm run build
BASE_URL=http://127.0.0.1:{port} npm run smoke
```

## Improvement suggestions for this package

1. Add a "legacy UI API vs public API dual serializer" checklist to `js-reverse`.
2. Add a "visual baseline geometry table" and an "initial/bound/order-state matrix" to the report template.
3. Add batch partial success and atomic persistence, dual-auth OR, OpenAPI schema/actual response consistency, and delivery package expansion scanning to the QA template.

## Reusable patterns/script snippets

1. **Four-source cross-check**: the entry snapshot pins the version, the static bundle recovers the call surface, runtime recovers conditional rendering, and OpenAPI recovers the public contract.
2. **One core, two projections**: the canonical domain keeps state and ledger unified, while legacy/public serializers keep boundary fidelity.
3. **Initial state first, then the state matrix**: lock the unbound first screen first, then verify bound, created, in-progress, completed, cancelled, and resubmitted.
4. **Request-time reduction**: raw input is converted immediately after entering the service into SHA-256, type, and mask; logs and the store receive only the reduced result.
5. **Second delivery-package verification**: extract the archive to a new directory and reinstall, test, and build again, so leftovers in the working directory do not mask problems.

## Evolution actions

- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation
- [x] Added a pitfalls record
- [ ] No update needed

## Environment information

- OS: macOS
- Tool versions: Node.js 24, Next.js 16.2.12 App Router, React, TypeScript 5.9.3, Chrome/Playwright
- Target platform/version: Next.js App Router / React / OpenAPI 3.1

## Final acceptance record

- ESLint, TypeScript 5.9.3, Next.js 16.2.12 production build: passed.
- Node test: 8/8 passed.
- HTTP smoke: 15 contract groups passed.
- Playwright: 11 state/viewport screenshots and 10 assertion groups passed; browser console and page error were both empty.
- The 1440 px initial page matches the baseline dimensions of 1440×1294; RGB MAE 2.301148, and 0.945085 of pixels are within the 5-per-channel threshold.

## Redaction re-check

- [x] Target domain replaced with `{target_domain}`
- [x] Raw CDK, order number, Token, Cookie, JWT, and payment link values were not written
- [x] Real IPs, ports, and local private paths were not written
- [x] Run commands use `{port}` and placeholders
- [x] Delivered experience retains only methods, structures, and verification patterns

---
<!-- [community contribution] After completion, ask the user whether to PR to the main repository. -->