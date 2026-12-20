---
name: threat-hunting
description: Use for blue-team threat hunting, detection engineering with Sigma/YARA, SIEM query design, and incident detection validation.
---

# Threat Hunting & Detection Engineering

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: confirm blue-team/hunting authorization and the data source scope (SIEM, EDR exports)
2. `NOW`: state the hypothesis before querying data — avoid mindlessly trawling alerts
3. `NEXT`: tools and data access method
4. `ACT`: hypothesis → query → verification → rule creation

## When to use

- Threat hunting (hypothesis-driven)
- Sigma / YARA detection engineering
- Alert tuning, false-positive analysis
- With `malware-analysis/`: sample-side IOC → landing detections in this skill
- With `digital-forensics/`: case artifacts → lateral hunting

## Workflow

### 1. Build a hypothesis

```text
Example: the attacker uses living-off-the-land for lateral movement
→ data sources: Sysmon 1/3/10, Windows Security 4624/4648
→ success criterion: find an anomalous parent process or a rare account logon source
```

### 2. Query and stack

```text
□ Baseline: normal administrator activity hours and hosts
□ Anomalies: new services, encoded PowerShell, anomalous outbound
□ Correlation: same account logging in to multiple hosts within a short time
```

### 3. Turn into rules

```yaml
# For the Sigma skeleton see malware-analysis; this skill emphasizes:
# - false-positive surface
# - data source field mapping
# - response playbook links
```

### 4. Verify

```text
□ Atomic tests (Atomic Red Team) only in an authorized lab
□ Replay historical logs to verify recall
```

## Toolchain

| Tool | Purpose |
|------|------|
| Sigma CLI / sigmac | Rule conversion |
| YARA | File/memory |
| SIEM (ELK/Splunk, etc.) | Query |
| osquery | Endpoint hunting |
| Atomic Red Team | Detection validation (lab) |

## References

- `references/hunting-loop.md`
- `../malware-analysis/references/yara-sigma-rules.md`
- `../digital-forensics/`

## Routing Context

**Upstream**: MASTER R27  
**Downstream**: confirmed intrusion → forensics; malicious sample → malware-analysis  
**MUST NOT**: run attack simulations in a production environment without authorization

## Completion Self-Check

- [ ] Is there an explicit hypothesis and conclusion?
- [ ] Do the rules state false positives and data sources?
- [ ] Checklist?
