---
name: api-security
description: Use for authorized security assessment of REST, GraphQL, WebSocket, or SOAP APIs, including discovery, authentication, authorization, rate-limit, and CI/CD testing.
---
# API Security Testing

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-pentest.md` — confirm this skill's actions are authorized routine operations
2. `NOW`: Confirm whether the current task falls within this skill's applicable scope
3. `NEXT`: Read `../tool-index.md` to verify tool availability and actual paths
4. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
5. `ACT`: Enter the first step of "Workflow" and execute; do not stall in the confirmation state

> Covers all REST / GraphQL / WebSocket / SOAP protocols
> 10-phase methodology, from discovery to CI/CD integration

## When to use

- REST API security testing (OpenAPI/Swagger-driven or blind testing)
- GraphQL security auditing (introspection, batched queries, alias overloading)
- WebSocket security testing
- JWT / OAuth 2.0 authentication testing
- BOLA/IDOR/BFLA authorization vulnerability detection
- API rate-limit bypass and DoS testing

## 10-phase testing workflow

### Phase 1: API discovery and reconnaissance

```text
Active discovery:
□ Vespasian: headless browser crawling → automatically generate OpenAPI 3.0 / GraphQL SDL specs
□ Entropy --discover: extract endpoints from robots.txt + JS files
□ Kiterunner / ffuf: bruteforce undocumented endpoint paths
□ Check common paths: /swagger.json, /openapi.json, /graphql, /api-docs

GraphQL introspection (three-tier attempts):
  1. Standard introspection query
  2. Trimmed query (bypass WAF blocking of the full query)
  3. Only query __schema { types { name } } (minimal probe)
```

### Phase 2: Authentication testing

```text
JWT analysis (jwt_tool / Burp):
□ alg:none attack: change the header to "alg":"none" and empty the signature
□ Key confusion: RS256 public key → HS256 symmetric key
□ Weak HMAC key brute force: jwt_tool -C -d wordlist.txt
□ Expiry/claim tampering: modify the exp/iat/sub/role claims
□ kid injection: ../../etc/passwd → HMAC signature bypass

OAuth 2.0:
□ redirect_uri manipulation → authorization code leakage
□ CSRF via missing state parameter
□ Token leakage in the Referer header
□ Missing PKCE detection

GraphQL authentication:
□ Mutations sent via GET requests bypass authentication (CSRF)
□ Batched query authentication bypass
```

### Phase 3: Authorization testing (BOLA/IDOR/BFLA)

```text
BOLA (object-level authorization bypass):
□ Enumerate numeric IDs: /user/1 → /user/2 → /user/3
□ Enumerate UUIDs
□ Enumerate usernames/emails
□ Burp Autorize: dual-session replay comparison

BFLA (function-level authorization bypass):
□ A regular user calling admin APIs
□ HTTP method switching: GET → PUT → PATCH → DELETE
□ API version downgrade: /v2/admin → /v1/admin
□ Batch operation injection: {"users": [1,2,3]} → {"users": [1,2,3,admin_id]}

Tools: Burp Autorize, AuthMatrix, Entropy (malicious_insider persona)
```

### Phase 4: GraphQL specifics

```text
Introspection leakage → information exposure detection
Alias overloading → 100+ aliases DoS
Batched queries → 10+ concurrent queries DoS
Field duplication → __typename × 500
Directive overloading → recursive @skip/@include
Circular queries → deeply nested introspection recursion
Field suggestions → error message information leakage
GraphiQL/Playground exposure → public IDE risk
GET mutations → CSRF risk
Tracing/debug mode → metadata leakage

Tools: FireTail, Escape DAST, api.sh (Phases 1-3)
```

### Phase 5: REST input validation

```text
□ HTTP method switching: GET→POST→PUT→DELETE→OPTIONS→PATCH
□ Content-Type tampering: JSON→XML→multipart
□ NoSQL injection: {"username": {"$gt": ""}}
□ SSRF via URL parameters: webhook URL/avatar URL/import URL
□ XXE in XML endpoints
□ Parameter pollution: /api?role=user&role=admin
□ Mass assignment: add is_admin: true to the request body
```

### Phase 6: Business logic and differential testing

```text
□ Entropy compare: diff v1 vs v2 API → status code changes/field removal/latency regression
□ Multi-role workflow testing: admin/user/readonly permission matrix
□ Coupon/points/price manipulation
□ Race conditions: concurrent request testing for TOCTOU
```

### Phase 7: WebSocket testing

```text
□ Endpoint discovery
□ Message injection (injected payloads, prototype pollution)
□ Oversized message handling
□ Type confusion
□ Cross-site WebSocket hijacking (CSWH)
```

### Phase 8: Rate limiting and DoS

```text
□ Rate-limit bypass via headers: X-Forwarded-For, X-Real-IP
□ Path variants: /api/ → /api → /Api/ → /API/
□ Slowloris low-bandwidth exhaustion
□ GraphQL batched query deep-nesting DoS
□ IP rotation testing (ProxyCat proxy pool)
```

### Phase 9: Data exposure

```text
□ Excessive response exposure: compare API responses vs what the UI displays
□ Pagination enumeration: ?page=1&limit=10000
□ Error message information leakage: stack traces/internal paths/SQL errors
□ GraphQL nested traversal accessing unauthorized data
□ OpenAPI spec exposing sensitive endpoints
```

### Phase 10: CI/CD integration

```text
□ Entropy --ci --watch: automatically re-run when the spec changes
□ Escape DAST: automatically block the build based on severity thresholds
□ Persist findings as regression tests
□ StackHawk (developer-first, ZAP engine)
```

## Toolchain

| Tool | Purpose | Where to get it |
|------|------|------|
| Vespasian | Traffic → OpenAPI/GraphQL spec | GitHub: praetorian-inc/vespasian |
| Entropy | LLM-generated attack scenarios, 5 personas | GitHub: arjinexe/entropy-chaos |
| Escape DAST | Business logic security testing | escape.tech |
| api.sh | 8-phase all-protocol attack pipeline | GitHub: Sharon-Needles/api |
| FireTail | 12 GraphQL-specific tests | firetail.ai |
| jwt_tool | Comprehensive JWT testing | GitHub: ticarpi/jwt_tool |
| Burp Autorize | Dual-session authorization comparison | Burp BApp Store |

## References

- `references/rest-graphql-testing.md` — REST + GraphQL in-depth testing
- `references/jwt-oauth-testing.md` — JWT + OAuth security testing


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than just reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
