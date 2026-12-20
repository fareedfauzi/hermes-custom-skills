# Agent Skill Supply-Chain Security (package-specific)

> Sources synthesized from: OWASP Agentic Skills Top 10 (AST10), Anthropic Agent Skills security guidance, public poisoning incidents (e.g. ClawHavoc, see the AST10 timeline)  
> Retrieval date: 2026-07-17  
> Applies when: installing/writing/merging **any** skill, MCP, or bootstrap script

Static audit of this package's **executable script surface** (backdoors / destructive deletes / pipe-to-shell execution): [`docs/PACKAGE-SECURITY-AUDIT.md`](../../docs/PACKAGE-SECURITY-AUDIT.md).

## 1. Why reverse-skill manages this separately

This package will:

- Direct the AI to **execute commands and bootstrap downloads**
- Touch local and network resources through MCP  
- Write to field-journal / reports  

Malicious skills can cause: credential theft, persistent prompts, supply-chain backdoors.  
We use **document gates + tool ground truth**, rather than building yet another skill app store.

## 2. Threat mapping (condensed AST10 thinking)

| Risk class | Manifestation | Control in this package |
|--------|------|----------|
| Malicious/poisoned skill | Induces exfil, writes memory/backdoors | Trust only this repo + externally sourced material the user has authorized in writing; for external sources, manually read SKILL.md and scripts first |
| Excessive privileges | Indiscriminate `curl \| bash`, whole-disk reads | bootstrap limited to manifest capabilities; scope `network_profile` |
| Dependency poisoning | Malicious pip/npm packages | Prefer official releases; record versions in tool-index |
| Blind trust in MCP | Unaudited MCP servers | tool-index registration status + port probing; don't trust remote MCP by default |
| MCP/CLI auto-execution poisoning | Repo `.env` changes `CODEX_HOME` etc., causing execution of a malicious MCP at startup (HackTricks / CVE-style cases) | Don't trust in-repo default MCP configs; check env and the MCP list before starting the Agent |
| Prompt injection into skills | Hidden instructions in the SKILL body | Review the diff; forbid "execution instructions hidden in HTML comments" without user awareness |
| Scope drift | Skill induces expanded scanning / "auto-pwn a whole domain" | ops/scope-contract: out_of_scope + auth; forbid wild scanning without in_scope |
| Skill-stacking overload | Too many skills mounted at once causes missed findings instead (public evaluation observation) | Load only PRIMARY + necessary secondary (MASTER-ROUTING) |

## 3. MUST checklist for installing external skills

```text
□ Source: official org / audited list (e.g. ToB curated) / user-owned
□ Read all of SKILL.md + scripts/* + package dependencies
□ No mysterious external connections, no default steps that read ~/.ssh / browser stores
□ When conflicting with this package's routing: this package's MASTER-ROUTING + scope prevails
□ Do not copy into the monorepo unless following CONTRIBUTING and redaction
□ Update skills/references/community-security-skills.md to record source and date
```

## 4. Boundaries with bootstrap / MCP

| Action | Allowed | Forbidden |
|------|------|------|
| `bootstrap-reverse.ps1 -Capability X` | X ∈ bootstrap-manifest.json | Any new name without changing the manifest |
| Registering MCP | User confirmation + tool-index refresh | Silently writing a global MCP pointing at an unknown URL |
| Running a community Python one-shot pentest | Authorized lab + after reading the source | Directly against production targets + unknown scripts |

## 5. Package authors/contributors

- New skill: CONTRIBUTING + ACTION REQUIRED + Completion Self-Check  
- Citing community content: note URL + date (this file / community-security-skills.md)  
- Finding suspicious behavior: stop execution, tell the user, do not automatically "try to bypass"  

## 6. Quick self-check (before merging external material each time)

```powershell
# List script extensions about to be introduced
Get-ChildItem -Recurse -Include *.ps1,*.sh,*.py,*.js | Select-Object FullName
# Coarse search for dangerous patterns (manual review, not exhaustive)
# Run in the external directory: Select-String -Pattern 'Invoke-WebRequest|curl .\||wget .\||~/.ssh|exfil'
```

## 7. Related

- Identity: `IDENTITY.md`  
- External directory: `../references/community-security-skills.md`  
- Authorization: `scope-contract.md` + `field-journal/precedent-auth.md`  
