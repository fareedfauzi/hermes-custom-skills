---
name: windows-ad
description: Use for authorized Active Directory and Windows identity attacks including Kerberos, AD CS, BloodHound paths, NTLM relay, and domain privilege escalation research.
---

# Windows / Active Directory Security

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-pentest.md`
2. `NOW`: **Domain/AD testing MUST have an explicitly authorized scope** (including the DC, and whether poisoning/relaying is permitted)
3. `NOW`: case-init; write network_profile and prohibited actions clearly
4. `NEXT`: tool-index (impacket/certipy/bloodhound and similar are often manual)
5. `ACT`: Start from identity enumeration and the BloodHound graph; do not lead with destructive exploitation

## When to use

- Active Directory penetration, Kerberoasting, AS-REP, delegation
- AD CS (ESC1–ESC8, etc.) certificate attacks
- BloodHound / SharpHound attack paths
- NTLM Relay / Coercer forced authentication
- Local privilege escalation to domain paths (Potato and similar as stepping stones)

## Relationship to attack-chain

- **Multi-stage from the external network to the domain controller** → PRIMARY may still be `attack-chain/`; this skill is the **AD specialty**
- **Already inside the domain, focused on identity** → PRIMARY = this skill

## Workflow

### 1. Enumeration

```bash
# Example Impacket / built-in (requires credentials and authorization)
nxc smb <range> -u user -p pass
bloodhound-python -d domain.local -u user -p pass -c All -ns <DC>
```

### 2. Common paths (graph first, then fire)

```text
□ Kerberoast / AS-REP → offline cracking
□ ACL abuse (GenericAll/WriteDacl)
□ Delegation (unconstrained/constrained/resource-based)
□ AD CS template misconfiguration → Certipy
□ Relay: LLMNR/NBT-NS + ntlmrelayx (confirm authorization)
```

### 3. Credentials and lateral movement

```text
□ secretsdump / lsassy / mimikatz (strict authorization and cleanup)
□ PtH / PtT / Golden Ticket only within an authorized red-team scope
□ Write Evidence at every step; wait for user confirmation on high-risk actions
```

## Toolchain

| Tool | Purpose |
|------|------|
| BloodHound / SharpHound | Path graph |
| Certipy | AD CS |
| Impacket / NetExec | Lateral movement and enumeration |
| Rubeus / Mimikatz | Tickets and credentials (authorized) |
| Coercer / Responder | Forced authentication / poisoning |

## References

- `references/ad-attack-paths.md`
- `../pentest-tools/references/network-attack-defense.md`
- `../attack-chain/`
- seeds: `field-journal/seed-005_ad-certipy-esc1.md` `seed-007_ntlm-relay-coercer.md` `seed-013_kerberoasting-spn.md`

## Routing Context

**Upstream**: MASTER R24  
**Downstream**: reporting `docs-generator`; EDR research when needed `edr-bypass-re`  
**MUST NOT**: unauthorized DCSync / Golden Ticket against production

## Completion Self-Check

- [ ] Are graph/enumeration results obtained before exploitation?
- [ ] Are reproducible commands recorded and redacted?
- [ ] Are the scope prohibitions respected?
- [ ] Checklist?