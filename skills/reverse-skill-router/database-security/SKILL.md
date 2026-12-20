---
name: database-security
description: Use for authorized database security assessment covering PostgreSQL/MySQL/MSSQL/Mongo/Redis exposure, authz, UDF/command paths, and misconfiguration review.
---

# Database Security Assessment

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read precedent-pentest; **destructive statements on production databases are forbidden** unless explicitly permitted
2. `NOW`: scope states the instance, account permissions, and whether writes/deletes are allowed
3. `NEXT`: client tool paths
4. `ACT`: exposure surface → authentication → authorization → configuration → exploit chain verification (safe)

## When to use

- Database unauthenticated access/weak passwords/misbound to 0.0.0.0
- Excessive privileges, dangerous features (xp_cmdshell, COPY PROGRAM, UDF)
- Lateral movement: from application account to DBA
- NoSQL injection and Redis file writes etc. (authorized environments)

## Workflow

```text
□ Network exposure and TLS
□ Account roles and grantees
□ Access control on sensitive tables
□ Dangerous configuration: file_priv, xp_cmdshell, load_file
□ Whether audit logging is enabled
□ Backup and snapshot permissions
```

## Toolchain

| Tool | Purpose |
|------|------|
| Official CLI | Connection and enumeration |
| sqlmap | Injection verification (authorized) |
| nuclei | Known exposure templates |
| Cloud RDS console audit | Configuration |

## References

- `references/db-misconfig-checklist.md`
- `../pentest-tools/` `../cloud-k8s/`

## Routing context

**Upstream**: MASTER R35  
**Downstream**: OS command obtained → attack-chain; cloud-hosted → cloud-k8s

## Task Completion Self-Check

- [ ] Were unauthorized writes/deletes avoided?
- [ ] Are configuration issues distinguished from exploitable chains?
- [ ] Checklist?
