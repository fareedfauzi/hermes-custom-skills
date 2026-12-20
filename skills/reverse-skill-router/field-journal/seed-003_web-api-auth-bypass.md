# [Seed] Web API Unauthenticated Access + IDOR

## Scenario category
Penetration testing

## Objective overview
Perform black-box testing on the REST API of a web application and discover unauthenticated access and IDOR vulnerabilities.

## Full execution chain

1. Reconnaissance: Nmap scan → port 443 found running Nginx + backend API
2. Directory discovery: FFUF bruteforce → found the `/api/v1/` path
3. API enumeration: request `/api/v1/docs` → found Swagger documentation exposed
4. Authentication analysis: register two test accounts A and B
5. Test IDOR: use account A's token to access account B's resource → success (horizontal privilege escalation)
6. Test unauthenticated access: remove the Authorization header → some endpoints still return data (unauthenticated access)
7. Verify impact: confirm that any user's personal information (name, email, phone number) can be read
8. Evidence collection: save request/response screenshots, redact and compile the report

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| FFUF blocked by a WAF | request rate too high, triggered rate limiting | lower the rate with `-rate 10` and add `-H "User-Agent: Mozilla/5.0..."` | 10min |
| Swagger documentation returns 404 | the path is not the standard /swagger | try `/api/v1/docs`, `/api-docs`, `/openapi.json` | 5min |
| Unsure whether the IDOR test succeeded | the returned data has no obvious user identifier | compare the responses of both accounts and find the user_id field difference | 15min |
| Report rejected by the SRC | only screenshots submitted, no complete reproduction steps | add curl commands + full request/response | 20min |

## Toolchain findings

- FFUF is faster than Gobuster, but you need to control the rate to avoid getting blocked
- Exposed Swagger/OpenAPI documentation is the fastest way to enumerate an API
- IDOR testing must use two of your own accounts against each other; do not touch other people's data
- SRC reports must include reproducible curl commands, not just screenshots

## Key code/commands

```bash
# Directory discovery
ffuf -u https://target.example.com/api/v1/FUZZ -w /path/to/SecLists/Discovery/Web-Content/api/api-endpoints.txt -rate 10

# IDOR test
# Use account A's token to access account B's resource
curl -H "Authorization: Bearer <token_A>" https://target.example.com/api/v1/users/USER_B_ID

# Unauthenticated test
curl https://target.example.com/api/v1/users/USER_B_ID
# if it returns 200 + data → unauthenticated access
```

## Improvement suggestions for this package

- pentest-tools should add a dedicated checklist for "API penetration testing"
- src-hunter's IDOR playbook is very useful, but lacks guidance on "how to judge the impact scope of an IDOR"

## Reusable patterns/script snippets

**Three-step API unauthenticated access test**:
```text
1. Normal request (with token) → record the normal response
2. Remove the token → check whether data is still returned (unauthenticated access)
3. Switch to another user's token → check whether access succeeds (privilege escalation)
```

**IDOR quick verification**:
```text
1. Register two accounts A and B
2. Obtain A's resource ID and B's resource ID
3. Request B's resource ID with A's token
4. If B's data is returned → IDOR confirmed
```

## Evolution actions
- [ ] No need to update the routing matrix
- [ ] No need to update bootstrap-manifest
- [ ] No need to update the sub-skill documentation

## Environment info
- OS: Windows (local) → target Linux server
- Tool versions: FFUF 2.x, curl, Burp Suite
- Target platform: Web API (REST, JSON)

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real target.

---
<!-- [Community contribution] Seed data, no PR required -->
