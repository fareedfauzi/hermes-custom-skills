# Community Security Skill Ecosystem Comparison (2026-07)

> Source retrieval date: **2026-07-17**  
> Purpose: let reverse-skill **know what exists out there**, borrow as needed, and **not** merge giant external libraries wholesale into this package.  
> This package's identity: routing + tool bootstrap + evidence/scope contract + field-journal (see `ops/IDENTITY.md`).

## 1. High-value external repositories (learn from, don't install blindly)

| Repository | Scale/positioning | Value to this package | Risk |
|------|-----------|------------|------|
| [trailofbits/skills](https://github.com/trailofbits/skills) | ToB security research Claude plugin marketplace | Quality benchmark for audit/vulnerability analysis/RE plugins | Install via the ToB marketplace; do not trust non-curated copies by default |
| [trailofbits/skills-curated](https://github.com/trailofbits/skills-curated) | Reviewed plugin list | Preferred over arbitrary community skills | Same as above |
| [Orizon-eu/claude-code-pentest](https://github.com/Orizon-eu/claude-code-pentest) | 6 pentest lifecycle skills + pure Python scripts | Recon→exploit→report pipeline can benchmark our `attack-chain`+`pentest-tools` | Self-check authorization boundaries; scripts need a sandbox |
| [trilwu/secskills](https://github.com/trilwu/secskills) | 16 skills + 6 expert subagents | Multi-role division can benchmark `ops/role-map.md` | Plugin form, different from this package's monorepo |
| [Masriyan/Claude-Code-CyberSecurity-Skill](https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill) | ~15–19 domain skills (incl. RE/OT/CSOC) | Domain coverage checklist | Less depth than this package's single-domain skills |
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | **800+** skills · ATT&CK/NIST mapping | **Framework mapping** and domain catalog are useful references; not suitable as a library-wide dependency | Massive size, huge maintenance and poisoning surface |
| [Eyadkelleh/awesome-skills-security](https://github.com/Eyadkelleh/awesome-claude-skills-security) | SecLists packaged as agent skills | Wordlist/payload entry points | Overlaps with the seclists bootstrap |
| [securityfortech/awesome-security-skills](https://github.com/securityfortech/awesome-security-skills) | Curated list of security skills | Index for discovering new skills | List type; needs per-item audit |
| [VoltAgent/awesome-agent-skills](https://github.com/VoltAgent/awesome-agent-skills) | 1000+ cross-vendor skill index | Discover official/community skills | Not security-specific |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | PR security review GitHub Action | Can benchmark our docs/report-side "change audit" scenario | A CI product, not RE routing |
| [agentskills.io](https://agentskills.io) | Open standard for Agent Skills | Aligns frontmatter/directory conventions | The standard itself has no offensive/defensive content |

### 1.1 Second-round search additions (searched again 2026-07-17)

| Repository / resource | Positioning | Where it lands in this package |
|-------------|------|----------|
| [trailofbits/skills](https://github.com/trailofbits/skills) plugins: `audit-context-building` `differential-review` `semgrep-rule-creator` `sharp-edges` `dwarf-expert` `burpsuite-project-parser` | Audit context, differential security review, dangerous APIs, DWARF, Burp project parsing | Benchmark against `ida-reverse`/`docs-generator`/audit workflow; **do not** merge library-wide |
| [HexRaysSA/ida-claude-code-plugins](https://github.com/HexRaysSA/ida-claude-code-plugins) | Official IDA Claude plugins (incl. domain automation, marked unsafe) | Compare with `ida-reverse` MCP path; unsafe plugins disabled by default |
| [P4nda0s/reverse-skills](https://github.com/P4nda0s/reverse-skills) | IDA-NO-MCP: export decompilation then analyze; rev-frida/dex-dump/u3d | Complements "offline export when MCP is unavailable" |
| [2389-research/binary-re](https://github.com/2389-research/binary-re) | triage→static(r2/Ghidra)→dynamic(QEMU/GDB/Frida)→synthesis | `reverse-engineering` phase gates in `re-agent-workflow.md` |
| [incogbyte/android-reverse-engineering-claude-skill](https://github.com/incogbyte/android-reverse-engineering-claude-skill) | APK unpacking, endpoint extraction, adaptive Frida bypass | Benchmark against `apk-reverse`; dynamic scripts need scope |
| [OwenPawl/cerberus-re-skill](https://github.com/OwenPawl/cerberus-re-skill) | Apple-oriented Ghidra+LLDB+Frida three-loop | Reference for the macOS/iOS dynamic loop |
| [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) | CTF reverse/pwn; tools installed on demand | Compare with CTF-Sandbox + `pwn-chain` |
| [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) | /recon→/hunt→/validate→/report | Compare with `recon-pipeline.md` + scope gate |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | Web payloads + Prompt Injection chapter | `pentest-tools/payloads` takes priority; for LLM see `llm-security` |
| [HackTricks](https://hacktricks.wiki/) | Penetration methodology + **AI/MCP abuse** | See the MCP section of skill-supply-chain |
| [appsecsanta AI pentesting agents 2026](https://appsecsanta.com/research/ai-pentesting-agents-2026) | Architecture classification of 39+ open-source AI pentesting agents | Multi-agent ≠ mandatory; we use role-map |
| Snyk evaluation "more skills ≠ better" | Skill stacking can degrade audit quality | Reinforces the "deep skills + routing" strategy |

## 2. Security standards and threats (2025–2026)

| Source | Key points | Where it lands in this package |
|------|------|----------|
| [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/) | Malicious skills, supply chain, privilege abuse, memory poisoning, etc. | `ops/skill-supply-chain.md` |
| [Anthropic Agent Skills engineering article](https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills) | Install only from trusted sources; audit scripts and dependencies | Same as above + bootstrap forbids guessing paths |
| Poisoning campaigns such as ClawHavoc (recorded in AST10) | Bulk malicious skills in registries | Forbid one-click installation into this package from unknown registries |

## 3. What this package already has vs. broad external coverage

| Domain | reverse-skill | Common externally, and why we don't merge the whole library |
|------|---------------|--------------------------------|
| APK/JS/IDA/r2/firmware/pwn | **Deep** skills + scripts | Preserve depth and binding to tool-index |
| Pentest/attack chain/SRC | pentest-tools + attack-chain + src-hunter | Orizon-like projects serve as methodology comparisons |
| LLM/Agent security | llm-security | AST10 hardens the skill's own security |
| Evidence/scope/roles | **ops/** (package-specific) | Most skill packages have no case contract |
| OT/ICS / pure GRC / fraud F3 | No standalone skill | Routing miss → propose adding one or link externally; don't force-fit |
| 800+ micro-skills | Not copied | Replace fragmentation with MASTER routing + domain skills |

## 4. Borrowing rules (MUST)

```text
1. Forbidden to pull an 800+ skill library as a runtime dependency via git submodule
2. When borrowing: extract "phases/checklists/command patterns" into this package's references or existing skills
3. External scripts: first inspect dependencies and network behavior in an isolated environment, then consider bootstrap-manifest
4. New scenario: add a skill via CONTRIBUTING and update routing + RULES keywords
5. Note the source URL + retrieval date (format of this file)
6. Before installing/merging, go through the ops/skill-supply-chain.md checklist
7. At runtime load only MASTER-ROUTING's PRIMARY (+ necessary secondary), to avoid skill-stacking overload
```

## 4.1 Borrowed artifacts already captured in this package (not external library dependencies)

| Artifact | Path |
|------|------|
| RE four phases | `reverse-engineering/references/re-agent-workflow.md` |
| Authorized reconnaissance | `pentest-tools/references/recon-pipeline.md` |
| Attack chain gates | `attack-chain/references/lifecycle-checklist.md` |
| Skill supply chain | `ops/skill-supply-chain.md` |
| Domain coverage | `references/domain-coverage-map.md` |

## 5. Suggested priorities (future iterations)

| Priority | Action |
|--------|------|
| P0 done | ops contract, MASTER routing, skill supply-chain security docs |
| P1 | Benchmark Orizon/ToB to add pentest phase checklists to attack-chain references |
| P2 | Optional "external skill allowlist" configuration, not on the default path |
