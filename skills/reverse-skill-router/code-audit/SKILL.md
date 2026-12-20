---
name: code-audit
description: Use for authorized source-code security review and SAST workflows including Semgrep, CodeQL patterns, dangerous API hunting, and fix verification.
---

# Source Code Security Audit

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-pentest.md` or the code audit authorization
2. `NOW`: Confirm there is **source/repository access** (no source, binary only → switch to an RE skill)
3. `NOW`: Clarify the language stack and scope (directory/service/PR diff)
4. `NEXT`: tool-index; semgrep etc.
5. `ACT`: Threat modeling sketch → automated scanning → manual verification

## When to use

- White-box auditing, PR/diff security review
- SAST with Semgrep / CodeQL / Bandit / gosec etc.
- Dangerous APIs, injection points, missing authorization checks, cryptography misuse
- Division of labor with `supply-chain-security/`: this skill leans to **your own code logic**, supply chain leans to dependencies and pipelines

## Workflow

### 1. Scope and threat model

```text
□ Trust boundaries: user input, files, deserialization, SSRF, authorization middleware
□ High-value assets: authentication, payments, admin side, key handling
```

### 2. Automated scanning

```bash
semgrep --config auto .
# or the project rule pack
semgrep --config p/owasp-top-ten .
```

### 3. Manual verification (MUST)

```text
□ Every SAST hit: reachability? exploitability? false positive?
□ Authorization: IDOR/broken access control, missing checks, wrong multi-tenant isolation
□ Injection: SQL/command/template/LDAP
□ Cryptography: hardcoded keys, ECB, custom crypto
```

### 4. Deliverables

```text
Finding: location + data flow + PoC + fix recommendation
Optional ATT&CK / CWE IDs
```

## Toolchain

| Tool | Language/scenario |
|------|-----------|
| Semgrep | Multi-language fast rules |
| CodeQL | Deep data flow (GitHub) |
| Bandit | Python |
| gosec / staticcheck | Go |
| SpotBugs / FindSecBugs | Java |

## References

- `references/sast-review-checklist.md`
- `../supply-chain-security/` `../api-security/` `../llm-security/` (Agent code)

## Routing context

**Upstream**: MASTER R26  
**Role**: `ops/role-map.md` cae  
**Downstream**: dependency vulnerabilities → supply-chain; runtime verification → pentest-tools

## Task Completion Self-Check

- [ ] Was it manually verified rather than just pasting scanner output?
- [ ] Does it include fix recommendations?
- [ ] Was it confined to the authorized repository scope?
- [ ] Checklist?
