# Provider capability audit and safe credential discovery

Use this reference before building or extending any API-first threat-intelligence workflow: audit what exists, verify what is accessible, and separate documented capability from tested capability.

## Credential discovery without exposure

- Read `.env`, `.env.pre*`, config/plugin/MCP sections, credential directories, `auth.json` structure, shell history, and browser-vault listings for **variable names and presence only**.
- Print booleans and paths, never values. Do not echo keys in terminal output, logs, reports, evidence, or error messages. Never place a key in a command-line argument.
- If a key is missing, record the provider as unavailable and state the required environment variable; do not fabricate results or fall back to unknown proxies.
- Prefer environment/approved secret-store reads at call time. If an MCP/API config needs a secret placeholder, reference `${VAR}` rather than inlining the value.

## Capability states

Label every audited capability with exactly one state:

| State | Meaning |
|---|---|
| `verified` | A safe read-only request in this session returned the expected response. |
| `documented` | Official docs/API reference describe it; no authenticated call was performed. |
| `unavailable` | Missing credential, missing endpoint/instance, or unreachable at audit time. |
| `unsupported` | Excluded by scope or design (for example, active scanning or bulk warehousing). |

Phase 2A closure classification additionally separates `unconfigured` (a required credential variable is missing) and `quota-blocked` (credentials accepted but 402/422/429 or 403 permission/entitlement blocks data); report missing/invalid credentials by variable name only. Map an invalid credential (401) to `unsupported` until rotated.

Reachability is not capability. A 401/403 proves the endpoint exists and auth is needed; it does not verify any authenticated feature.

## Safe verification probes

1. Start with benign public values (`8.8.8.8`, `example.com`, `https://example.com`) and GET-only requests.
2. Probe unauthenticated first and record status code, content type, and whether data or an auth error is returned. Do not assume auth is required without testing.
3. Check for keyless baselines: internet-scan host/DNS/InternetDB lookups, public OTX indicator endpoints, URLScan search, RDAP/WHOIS, DoH, certificate-transparency endpoints, CVE and EPSS services. Treat keyless access as opportunistic; limits and availability can change.
4. Once a key is configured, validate with the narrowest documented read-only endpoint first, then test premium-tier gates (advanced search, relationships, collections, hunting modules) separately. Record only entitlement/status, not credentials or raw headers.
5. Never use real case IOCs for probing; never trigger scans, submissions, emails, comments, votes, alarm creation, or rule creation as part of an audit.

## Provider notes (re-verify endpoints and entitlements before use)

- **VirusTotal / VirusTotal Enterprise** — base `https://www.virustotal.com/api/v3`, header `x-apikey`. API v3 covers files/URLs/domains/IPs/analyses, comments/votes/graphs, relationships, `GET /search` (basic) and `GET /intelligence/search` (premium full-modifier search). Search supports `query`, `order`, `limit` (max 300), `cursor`, `descriptors_only`; collections use cursor pagination (`meta.cursor`/`links.next`), legacy collection pages cap near 40 objects, batch collection download supports up to 10,000 per request, and IoC delta feeds are compressed. Premium/enterprise gates include advanced search, file download, private scanning, many relationships (for example downloaded/referrer data), `port_info`, Threat Landscape (collections/threat actors/references), Livehunt/Retrohunt, and IoC feeds. A separate agent endpoint (`ai.virustotal.com`) offers keyless-with-registration basic reports over MCP/REST; do not confuse it with Enterprise search capability.
- **Etugen** — base `https://app.etugen.io/api`, `Authorization: Bearer <key>`; MCP at `https://mcp.etugen.io/mcp` with the same key. Public `llms.txt`, `features`, `pricing`, and the in-app API docs page expose the product model and endpoint/tool list: 13 REST endpoints (threats, trashpile files, search, read-only SQL, alarms, WHOIS) and 15 MCP tools (IP context, threats, ASN, WHOIS, ATT&CK coverage, file/session search/read, loot search, SQL). Data modules: malicious hosts/C2/phishing/malware hosting, exposed attacker files, extracted secrets/loot, passive DNS/certs/WHOIS, YARA, vulnerability intel, actor profiles, alarms, STIX-friendly export. API and MCP share the plan allowance; per-organization keys are isolated. Exact filter/pagination parameter names live in authenticated API docs—capture them after key provisioning.
- **Infrastructure search** — Shodan (`api.shodan.io`, key for search/count/facets; host and DNS-domain lookups plus `internetdb.shodan.io` may be keyless), Censys (Platform v3 `api.platform.censys.io/v3/global` with PAT + organization for paid search; legacy v2 Basic auth), FOFA (`qbase64` query, field gating by plan), ZoomEye v2 (`API-KEY` header, `qbase64`, `sub_type`, fields/facets), Netlas (Bearer, field:value query language, DNS/WHOIS/cert collections), LeakIX (`api-key` header, YQL-style query). These overlap heavily; select based on licensed coverage rather than wiring all of them.
- **URLScan** — search/result APIs are useful read-only; submitting a scan is a write action requiring approval. Record quota headers/limits rather than assuming.

## Leaked or exposed credentials

If a public endpoint, page, or response exposes a service key or internal spec:

- Do not use the key or internal-only paths to test access.
- Do not reproduce the value in reports, chat, logs, or skill files; refer to it as redacted.
- Sanitize any local scratch copy and note only the endpoint and fact of exposure.
- Recommend notifying the provider through a safe channel and treating the key as compromised.

## Audit report shape

Deliver a concise markdown report (persist it under the project's audit directory and summarize key findings in chat): environment and reusable assets; provider capability matrix; verified vs documented vs unavailable vs unsupported; missing tools/providers and gaps; recommended next-phase architecture and dependencies; security/resource considerations; blocking prerequisites. Include explicit limitations when a required credential or remote host was unavailable at audit time.
