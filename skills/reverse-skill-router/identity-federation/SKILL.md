---
name: identity-federation
description: Use for authorized assessment of federated identity systems including SAML, OIDC, OAuth2 flows, SSO misconfiguration, and token confusion issues.
---

# Identity Federation (SAML / OIDC / OAuth)

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read precedent-pentest; put SSO test accounts and the IdP/SP scope into scope
2. `NOW`: Brute-force attempts that lock real user accounts are forbidden
3. `NEXT`: Packet capture tooling and documentation (metadata URL)
4. `ACT`: Map the protocol flow → common misconfigurations → verify

## Scope

- SAML Response signature/assertion tampering surface (classic flaw patterns)
- OIDC implicit/authorization code + missing PKCE
- redirect_uri / state / nonce issues
- IdP and SP metadata, multi-tenant issuer confusion
- Complementary to `api-security` JWT attacks (this skill focuses on federation and SSO flows)

## Workflow

```text
□ Map it out: User → SP → IdP → Token → SP
□ Collect: /.well-known/openid-configuration, SAML metadata
□ Check: redirect_uri exact match, state binding, PKCE
□ Check: SAML signature coverage, algorithm downgrade
□ Session fixation and logout invalidation
```

## Toolchain

| Tool | Purpose |
|------|------|
| Burp + SAML Raider etc. | Assertion editing (authorized) |
| jwt_tool | JWT segment |
| Browser DevTools | Redirect chain |
| IdP admin logs | Audit |

## References

- `references/sso-flow-checklist.md`
- `../api-security/` `../windows-ad/` (enterprise IdP)

## Routing Context

**Upstream**: MASTER R37  
**Downstream**: pure API JWT → api-security; cloud IdP → cloud-k8s

## Completion Self-Check

- [ ] Is the complete SSO flow mapped?
- [ ] Does every Finding have a reproduction and impact?
- [ ] Checklist?
