# Hermes Custom Skills

Custom and third-party skill packs for [Hermes Agent](https://github.com/NousResearch/hermes-agent), exported from a working Hermes installation.

`skills/` mirrors the layout of `~/.hermes/skills` — every top-level directory is a Hermes skill (or a skill category containing one or more skills). Copy the directories into your Hermes skills folder and they load on the next start.

All skill documentation is in **English**. The original Chinese source text was translated completely (SKILL.md files, references, playbooks, payloader data, router docs, field-journal notes, scripts/comments), and the 43 Chinese-named payloader files were renamed to English slugs with their `index.md` links updated.

## Layout

```text
skills/
├── apt-report-writing/          custom Hermes skills (top-level)
├── dfir-pc/
├── windows-dfir/
├── ...
├── email/gmail-mailbox-management/            nested inside a category directory
├── productivity/filesystem-cleanup-audit/
├── social-media/discord-server-administration/
├── <security skill dirs>/       reverse-engineering / pentest / forensics skill packs
└── reverse-skill-router/        routing package: MASTER-ROUTING, routing.md, ops/, field-journal/, scripts/, tests/ and bundled copies of the sub-skills
```

- Top-level security skill directories (e.g. `skills/apk-reverse`, `skills/threat-intelligence`) are the copies Hermes loads directly.
- `skills/reverse-skill-router/` is the self-contained routing package; it bundles its **own** copies of many sub-skills (`reverse-skill-router/<name>/`) that can drift from the top-level copies.
- Several small skills (`apk-reverse`, `dotnet-reverse`, `ghidra-reverse`, `ida-reverse`, `go-rust-reverse`, `malware-analysis`, `radare2`, `reverse-engineering`) are superseded stubs that redirect to `malware-re`.

### Custom Hermes skills

| Skill | Description |
|---|---|
| [`apt-report-writing`](skills/apt-report-writing) | Use when writing APT intel or malware research reports. |
| [`dfir-pc`](skills/dfir-pc) | Use when acting on the user's Windows DFIR PC via SSH. |
| [`efficient-skill-development`](skills/efficient-skill-development) | Use for skill or infra development. Minimize token waste. |
| [`email/gmail-mailbox-management`](skills/email/gmail-mailbox-management) | Bulk Gmail cleanup: labels, trash, permanent delete. |
| [`hermes-ti-adapter-development`](skills/hermes-ti-adapter-development) | Use when extending Hermes TI adapters or acquisition. |
| [`malware-re`](skills/malware-re) | Use for any malware analysis or reverse engineering task. |
| [`productivity/filesystem-cleanup-audit`](skills/productivity/filesystem-cleanup-audit) | Use when auditing files for safe space reclamation. |
| [`research-report-design`](skills/research-report-design) | Use when converting Markdown research into publication PDFs. |
| [`social-media/discord-server-administration`](skills/social-media/discord-server-administration) | Use when managing Discord servers. Discover, act, verify. |
| [`windows-dfir`](skills/windows-dfir) | Windows DFIR: artifacts, tool selection, timelines, reports. |

### Security & reverse-engineering collection

| Skill | Description |
|---|---|
| [`apk-reverse`](skills/apk-reverse) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`attack-chain`](skills/attack-chain) | Use for authorized multi-stage attack-path planning and orchestration when a task spans reconnaissance, initial access, privilege escalation, lateral movement, or impa… |
| [`binary-diff`](skills/binary-diff) | Cross-version symbol migration and binary diffing. Use when you have symbols/reverse-engineering results from an older version and need to migrate them quickly to a ne… |
| [`binary-ninja-reverse`](skills/binary-ninja-reverse) | Use for authorized binary analysis in Binary Ninja, including HLIL/MLIL/LLIL inspection, strings/imports/exports, cross-references, types, patch review, Python API aut… |
| [`browser-extension-reverse`](skills/browser-extension-reverse) | Use for authorized reverse engineering of browser extensions (Chrome/Firefox) including manifest analysis, background workers, and extension-based credential or traffi… |
| [`case-review`](skills/case-review) | Reviews a reverse-skill case package for scope readiness, Evidence to Finding to Path traceability, work item coverage, timeline references, and optional artifact hash… |
| [`ctf-sandbox`](skills/ctf-sandbox) | Thin PRIMARY for CTF / AWD / lab range multi-type orchestration. Hands off to the sidecar CTF-Sandbox-Orchestrator. Use when the user says CTF, AWD, lab range, or comp… |
| [`diagram-generator`](skills/diagram-generator) | generate, refine, validate, and render diagrams from natural language, notes, code snippets, schemas, tables, or existing diagram source. use for flowcharts, swimlanes… |
| [`digital-forensics`](skills/digital-forensics) | Use for authorized digital forensics including memory dumps, disk timelines, PCAP investigation, artifact triage, and IR evidence preservation. |
| [`docs-generator`](skills/docs-generator) | Creates task-oriented technical documentation with progressive disclosure. Use when writing READMEs, API docs, architecture docs, or markdown documentation. Also use t… |
| [`dotnet-reverse`](skills/dotnet-reverse) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`edr-bypass-re`](skills/edr-bypass-re) | Reverse the defender's implementation → targeted red team bypass. First reverse engineer the hook tables, ETW providers, and AMSI implementation of EDR / Defender / AV… |
| [`email-security`](skills/email-security) | Use for authorized email security review including phishing analysis, header authentication (SPF/DKIM/DMARC), BEC patterns, and mailbox token abuse research. |
| [`find-skills`](skills/find-skills) | Helps users discover and install agent skills when they ask questions like "how do I do X", "find a skill for X", "is there a skill that can...", or express interest i… |
| [`ghidra-reverse`](skills/ghidra-reverse) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`go-rust-reverse`](skills/go-rust-reverse) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`ida-reverse`](skills/ida-reverse) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`js-reverse`](skills/js-reverse) | Use when doing front-end JavaScript reverse engineering with js-reverse-mcp, applicable to signature chain discovery, page observation and evidence collection, runtime… |
| [`llm-security`](skills/llm-security) | Use for authorized security assessment of LLM applications and AI agents, including prompt injection, tool abuse, RAG exposure, memory poisoning, and model supply-chai… |
| [`macos-reverse`](skills/macos-reverse) | Use for authorized macOS and Mach-O reverse engineering including codesign, Objective-C/Swift recovery, endpoint security surfaces, and Apple platform malware analysis. |
| [`malware-analysis`](skills/malware-analysis) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`mobile-reverse`](skills/mobile-reverse) | Use for authorized Android or iOS application reverse engineering and security testing, including APK or IPA analysis, runtime instrumentation, SSL pinning, and platfo… |
| [`patch-diff-exploit`](skills/patch-diff-exploit) | N-day patch diffing to exploit. Reverse the vulnerability out of vendor-published patches, write a PoC, and turn it into a usable attack module. When to use: you know … |
| [`pentest-tools`](skills/pentest-tools) | Active penetration testing toolchain. Covers reconnaissance, port scanning, vulnerability scanning, web penetration testing, SQL injection, directory bruteforcing, pas… |
| [`protocol-reverse`](skills/protocol-reverse) | Use for authorized reverse engineering of custom binary protocols, Protobuf/gRPC, WebSocket frames, and PCAP-driven protocol recovery. |
| [`pwn-chain`](skills/pwn-chain) | End-to-end engineering methodology from reverse engineering to a working exploit. When to use: you have the binary + vulnerability point + target environment, and need… |
| [`radare2`](skills/radare2) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`reverse-engineering`](skills/reverse-engineering) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The… *(superseded → `malware-re`)* |
| [`supply-chain-security`](skills/supply-chain-security) | Use for software supply-chain security assessment covering SBOM, SCA, CI/CD pipelines, container images, build integrity, dependency provenance, and vulnerability reac… |
| [`threat-hunting`](skills/threat-hunting) | Use for blue-team threat hunting, detection engineering with Sigma/YARA, SIEM query design, and incident detection validation. |
| [`threat-intelligence`](skills/threat-intelligence) | Use for authorized OSINT and cyber threat intelligence that enriches IOCs, campaigns, impersonation, scams, or threat actors from public sources. Includes bounded X/Tw… |
| [`windows-ad`](skills/windows-ad) | Use for authorized Active Directory and Windows identity attacks including Kerberos, AD CS, BloodHound paths, NTLM relay, and domain privilege escalation research. |
| [`reverse-skill-router`](skills/reverse-skill-router) | Routes reverse engineering, exploitation, penetration testing, malware, mobile, firmware, browser automation, documentation, and security tasks to the appropriate spec |

## Translation notes

- Source language was Chinese (Simplified/Traditional); everything in `skills/` is now English. Code, commands, payloads, paths, placeholders, JSON keys and identifiers were kept verbatim — only natural-language prose and comment lines were translated.
- `skills/pentest-tools/src-hunter/references/payloader/` (also under `reverse-skill-router/pentest-tools/src-hunter/...`) had 43 Chinese-named files per copy; they are renamed to English slugs (e.g. `sql-nosql-injection.md`, `authentication-vulnerabilities.md`, `request-smuggling.md`) and `index.md` links were updated to match.
- Header keyword regexes in `reverse-skill-router/config/routing.json` and a few test fixtures that matched Chinese input were rewritten with English keyword equivalents (the router no longer matches Chinese-language keyword variants).

## Redacted placeholders

Machine-identifying details were replaced before publication. If you reuse `dfir-pc` / `windows-dfir`, substitute your own values:

| Placeholder | Meaning |
|---|---|
| `<DFIR_HOSTNAME>` | Windows workstation hostname |
| `<DFIR_TAILSCALE_IP>` | Tailscale address of the workstation |
| `<USER>` | Windows profile / SSH username (`C:\Users\<USER>`) |
| `<APPROVER>` | Example approver name in a selftest |

`windows-dfir/scripts/execution/dfir_remote.py` and `windows-dfir/scripts/normalization/dfir_remote_ingest.py` read `DFIR_HOST`, `DFIR_USER` and `DFIR_REMOTE_BASE` from the environment (the `--host` / `--user` flags still work).

## Notes

- **Vendored upstream:** `skills/pentest-tools/src-hunter` (also bundled under `reverse-skill-router/pentest-tools/src-hunter`) is [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill), MIT licensed; its original `LICENSE` and `.claude-plugin/` metadata are kept in place.
- **No license** has been declared for this repository's own content; adding one is up to the maintainer.
- Content is intended for authorized security testing, digital forensics and malware analysis only.

