---
name: docs-generator
description: |
  Creates task-oriented technical documentation with progressive disclosure. Use when writing READMEs, API docs, architecture docs, or markdown documentation.
  Also use this skill at the END of any completed reverse engineering, penetration testing, CTF, or security analysis task to generate a formal report in the user's project directory.
  Trigger keywords: write a report, write documentation, produce a report, writeup, technical documentation, report, documentation.
---

# Technical Documentation

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Confirm whether the current task falls within this skill's applicable scope
2. `NOW`: Read `../tool-index.md` and verify tool availability and actual paths
3. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
4. `ACT`: Enter the first step of the "workflow" and execute it; do not stop at the confirmation stage

For writing style, tone, and voice guidance, use `Skill(ce:writer)` with **The Engineer** persona.

## Documentation Output for Security/Reverse-Engineering Tasks

When a reverse engineering, penetration testing, CTF, or security analysis task completes, this skill is responsible for generating formal technical documentation in the **user's project directory**.

### When It Triggers

1. A reverse-engineering task finishes and core conclusions are produced (algorithm recovery, signature cracking, bypass approaches, etc.)
2. A penetration test finishes and vulnerabilities have been found and validated
3. A CTF challenge is solved and the flag has been captured
4. The user explicitly asks to "write a report/document/writeup"

### Template Selection

| Task type | Template to use |
|---------|---------|
| APK/binary/so reverse engineering | `references/security-report-templates.md` → Reverse Engineering Report |
| Penetration testing/vulnerability hunting | `references/security-report-templates.md` → Penetration Testing Report |
| CTF challenge solving | `references/security-report-templates.md` → CTF Writeup |
| JS/Web signature reverse engineering | `references/security-report-templates.md` → Signature Reverse Engineering Report |
| Malware / APT / virus analysis report | `references/security-report-templates.md` + **`references/vendor-report-rules.md`** |
| General technical documentation | `references/templates.md` → README / API documentation |

### Vendor Report Structure (Issue #65)

Formal security reports **MUST** read `references/vendor-report-rules.md` (take only the structure, do not copy vendor text). Choose a vendor flavor only when the task evidence or the user explicitly requires it; ordinary reverse engineering and other tasks use `flavor = null`.

| Flavor / Overlay | When to use | Primary reference skeleton |
|------------------|--------|------------|
| `malware` | Clear malicious sample, trojan, white+black (legit signed binary + malicious DLL), phishing poisoning | Huorong style: overview→flow→sample analysis→incident handling→IOC |
| `apt` | APT/campaign/threat group/multi-stage infection chain/industry-targeted | Kaspersky Securelist style: summary→infection chain→investigation narrative→Interesting findings→technical analysis→detection and mitigation→IOC |
| `flavor = null` | Ordinary APK/ELF/PE/Mach-O reverse engineering, algorithm/firmware analysis, penetration / CTF / JS signature | original task template + Base generic elements; do not apply malware/APT-specific sections |
| thin `vuln` | User explicitly requests vulnerability/patch/CVE technical analysis | overview→impact/reproduction→crash and patch analysis→protection recommendations (layered on top of null; not a third default full-text flavor) |

Principle: **templates should be refined, not numerous** — only 2 vendor full-text flavors; `vuln` is only an optional thin overlay, and no third default full-text template is created.
It takes effect **simultaneously** with §0 Evidence→Finding→Path; when they conflict, the Evidence contract wins.

### Output Conventions

- **Output location**: the user's current project directory (not the skill package directory)
- **File name format**: `YYYY-MM-DD_[type]-[target]-report.md`
- **If the project has a `docs/` directory**: prefer placing it under `docs/`
- **Encoding**: UTF-8
- **Language**: follow the user's conversation language (Chinese conversation → Chinese report, English conversation → English report)

### Quality Requirements

- All code blocks MUST be directly runnable or have clear context
- No placeholder/TODO
- Key findings MUST be backed by evidence
- Reproduction steps MUST let a third party reproduce independently
- Sensitive information (real tokens, passwords, internal URLs) is replaced with placeholders
- **MUST** include the Evidence → Finding → Path chain (see `../ops/evidence-finding-path.md` and template §0)
- **MUST** read `references/vendor-report-rules.md`: choose `malware` / `apt` or `flavor = null` (vulnerability tasks may layer thin `vuln`); with no flavor, output only the original task template and the applicable Base elements; IOC/ATT&CK is not mandatory
- **SHOULD** reference the case `scope.md` / `timeline.md` (`../scripts/case-init.ps1`)

### Diagram Integration

When generating a report, call the `diagram-generator` skill at appropriate points to produce visual diagrams:

| Report type | Suggested diagram | Diagram type |
|---------|---------|---------|
| Reverse engineering report | Function call graph, data flow diagram | Mermaid flowchart / sequenceDiagram |
| Penetration test report | Attack path diagram, network topology diagram | Mermaid flowchart / Graphviz |
| CTF Writeup | Solution approach flowchart | Mermaid flowchart |
| JS signature reverse engineering report | Request chain sequence diagram, algorithm flowchart | Mermaid sequenceDiagram / flowchart |

Embed diagrams in the report markdown as Mermaid code blocks so they render directly on GitHub/GitLab.

---

## Core Principles

### 1. Progressive Disclosure

Reveal information in layers:

| Layer | Content | User Question |
|-------|---------|---------------|
| 1 | One-sentence description | What is it? |
| 2 | Quick start code block | How do I use it? |
| 3 | Full API reference | What are my options? |
| 4 | Architecture deep dive | How does it work? |

**Warnings, breaking changes, and prerequisites go at the TOP.**

### 2. Task-Oriented Writing

```markdown
<!-- Bad: Feature-oriented -->
## AuthService Class
The AuthService class provides authentication methods...

<!-- Good: Task-oriented -->
## Authenticating Users
To authenticate a user, call login() with credentials:
```

### 3. Show, Don't Tell

Every concept needs a concrete example.

## Formatting Standards

- **Sentence case headings**: "Getting started" not "Getting Started"
- **Max 3 heading levels**: Deeper means split the doc
- **Always specify language** in code blocks
- **Relative paths** for internal links
- **Tables** for structured data with 3+ attributes

## Quality Checklist

- [ ] Code examples tested and runnable
- [ ] No placeholder text or TODOs
- [ ] Matches actual code behavior
- [ ] Scannable without reading everything
- [ ] Reader knows what to do next

## Anti-Patterns

| Problem | Fix |
|---------|-----|
| Wall of text | Break up with headings, bullets, code, tables |
| Buried critical info | Warnings/breaking changes at TOP |
| Missing error docs | Always document what can go wrong |

## Templates

For README, API endpoint, and file organization templates, see [references/templates.md](references/templates.md).

## Related Skills

- `Skill(ce:writer)` - Writing style, tone, and voice (load The Engineer persona)
- `Skill(ce:visualizing-with-mermaid)` - Architecture and flow diagrams


---

## On-Demand Bootstrap

This skill does not depend on external tools; it is pure text generation. No bootstrap needed.

If a diagram needs to be rendered for embedding in the report, the `diagram-generator/` skill is called.

---

## Routing Context

**Upstream entry**: all security/reverse-engineering skills call this skill automatically after the task completes
**Trigger modes**:
- Automatic: executed as step 9 of the behavior chain after the task completes
- Manual: the user says "write a report", "produce documentation", "writeup"

**Peer related modules**:
- `apk-reverse/` — generate the reverse-engineering report after APK reverse engineering completes
- `ida-reverse/` — generate the reverse-engineering report after binary analysis completes
- `radare2/` — generate the reverse-engineering report after CLI analysis completes
- `js-reverse/` — generate the signature report after JS signature reverse engineering completes
- `reverse-engineering/` — generate the reverse-engineering report after general reverse engineering completes
- `field-journal/` — report content also serves as a data source for the evolution journal

**Security report templates**: `references/security-report-templates.md`
**Vendor report rules**: `references/vendor-report-rules.md` (flavor: malware | apt | null; optional overlay: vuln)
**General documentation templates**: `references/templates.md`


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than only reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Does the report contain Evidence / Finding / Path (ops contract)?
- [ ] Did I complete and write back the Checklist items required by RULES?
