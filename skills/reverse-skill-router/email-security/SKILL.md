---
name: email-security
description: Use for authorized email security review including phishing analysis, header authentication (SPF/DKIM/DMARC), BEC patterns, and mailbox token abuse research.
---

# Email Security & Phishing Analysis

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: confirm authorization (analyzing sample emails / tenant configuration review)
2. `NOW`: do not send malicious samples to real users a second time
3. `ACT`: header authentication → content/URL → attachment sandbox → tenant control plane recommendations

## When to use

- Phishing email breakdown and IOCs
- SPF/DKIM/DMARC configuration assessment
- BEC business email compromise patterns
- OAuth application phishing / mailbox token abuse (in conjunction with llm/cloud identity)
- Security awareness exercise design (authorized)

## Workflow

```text
□ Full raw headers: Received chain, From/Return-Path consistency
□ SPF/DKIM/DMARC alignment results
□ URL sandboxing and attachment static analysis (in conjunction with malware-analysis)
□ Brand impersonation and reply-to address discrepancies
□ Tenant: anti-phishing policy, external tagging, MFA, OAuth app consent
```

## Toolchain

| Tool | Purpose |
|------|------|
| Email client "view source" | headers |
| dig/nslookup | SPF/DMARC records |
| urlscan / sandbox | links and attachments |
| Tenant admin center | policy |

## References

- `references/email-auth-checklist.md`
- `../malware-analysis/` `../attack-chain/` (phishing stage) `../windows-ad/` (tokens)

## Routing context

**Upstream**: MASTER R36  
**MUST NOT**: send mass test phishing to third-party domains without authorization

## Task Completion Self-Check

- [ ] Are the header authentication conclusions complete?
- [ ] Are the IOCs made detectable (in conjunction with threat-hunting)?
- [ ] Checklist?
