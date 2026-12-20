# Hermes Custom Skills

Custom and third-party skill packs for [Hermes Agent](https://github.com/NousResearch/hermes-agent), exported from a working Hermes installation.

`skills/` mirrors the layout of `~/.hermes/skills` — every top-level directory is a Hermes skill (or a skill category containing one or more skills). Copy the directories into your Hermes skills folder and they load on the next start.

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
| [`attack-chain`](skills/attack-chain) | Use for authorized multi-stage attack-path planning and orchestration when a task spans reconnaissance, initial access, privilege escalation, lateral movemen… |
| [`binary-diff`](skills/binary-diff) | 跨版本符号迁移与二进制差分。当你有旧版本的符号/逆向结果，需要快速迁移到新版本时使用。 适用场景：内核缺 PDB 用旧版符号推导、程序更新后批量迁移函数名、应用更新后快速定位新偏移。 核心方法：用 LLM 做结构化差异比对，程序化输入输出，成本极低（200 函数 ~1 元）。 触发关键词：符号迁移、bindiff… |
| [`binary-ninja-reverse`](skills/binary-ninja-reverse) | Use for authorized binary analysis in Binary Ninja, including HLIL/MLIL/LLIL inspection, strings/imports/exports, cross-references, types, patch review, Pyth… |
| [`browser-extension-reverse`](skills/browser-extension-reverse) | Use for authorized reverse engineering of browser extensions (Chrome/Firefox) including manifest analysis, background workers, and extension-based credential… |
| [`case-review`](skills/case-review) | Reviews a reverse-skill case package for scope readiness, Evidence to Finding to Path traceability, work item coverage, timeline references, and optional art… |
| [`ctf-sandbox`](skills/ctf-sandbox) | Thin PRIMARY for CTF / AWD / 靶场 multi-type orchestration. Hands off to the sidecar CTF-Sandbox-Orchestrator. Use when the user says CTF, AWD, 靶场, or 比赛题 and … |
| [`diagram-generator`](skills/diagram-generator) | generate, refine, validate, and render diagrams from natural language, notes, code snippets, schemas, tables, or existing diagram source. use for flowcharts,… |
| [`digital-forensics`](skills/digital-forensics) | Use for authorized digital forensics including memory dumps, disk timelines, PCAP investigation, artifact triage, and IR evidence preservation. |
| [`docs-generator`](skills/docs-generator) | Creates task-oriented technical documentation with progressive disclosure. Use when writing READMEs, API docs, architecture docs, or markdown documentation. … |
| [`edr-bypass-re`](skills/edr-bypass-re) | 逆向防御方实现 → 红队针对性绕过。把 EDR / Defender / AV 的 hook 表、ETW provider、AMSI 实现先逆向出来， 再写针对性的 unhook / 间接 syscall / ETW patch / call stack spoof。对照 MITRE ATT&CK T1562 防… |
| [`email-security`](skills/email-security) | Use for authorized email security review including phishing analysis, header authentication (SPF/DKIM/DMARC), BEC patterns, and mailbox token abuse research. |
| [`find-skills`](skills/find-skills) | Helps users discover and install agent skills when they ask questions like "how do I do X", "find a skill for X", "is there a skill that can...", or express … |
| [`js-reverse`](skills/js-reverse) | 在使用 js-reverse-mcp 做前端 JavaScript 逆向时使用，适用于签名链路定位、页面观察取证、运行时采样、本地补环境复现与证据化输出。优先适配当前环境里的 js-reverse_* 工具，需要更强的浏览器/CDP/Hook 面时联动 jshookmcp。 |
| [`llm-security`](skills/llm-security) | Use for authorized security assessment of LLM applications and AI agents, including prompt injection, tool abuse, RAG exposure, memory poisoning, and model s… |
| [`macos-reverse`](skills/macos-reverse) | Use for authorized macOS and Mach-O reverse engineering including codesign, Objective-C/Swift recovery, endpoint security surfaces, and Apple platform malwar… |
| [`malware-analysis`](skills/malware-analysis) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` in… *(superseded → `malware-re`)* |
| [`mobile-reverse`](skills/mobile-reverse) | Use for authorized Android or iOS application reverse engineering and security testing, including APK or IPA analysis, runtime instrumentation, SSL pinning, … |
| [`patch-diff-exploit`](skills/patch-diff-exploit) | N-day 补丁差分到利用。从厂商发布的补丁里反推漏洞点、写 PoC、做成可用的攻击模块。 适用场景：已知 CVE 编号但只有补丁没有 PoC、SRC/红队需要打击未及时更新的资产、N-day 武器化、Patch Tuesday 跟进。 核心方法：拿 before/after 二进制 → 对齐符号 → 二进制 d… |
| [`pentest-tools`](skills/pentest-tools) | 主动渗透测试工具链。覆盖信息收集、端口扫描、漏洞扫描、Web 渗透、SQL 注入、目录爆破、密码破解等场景。 通过 MCP server（pentestMCP / mcp-security-hub）将 20+ 安全工具暴露给 AI agent。 触发关键词：渗透测试、端口扫描、Nmap、漏洞扫描、Nuclei、S… |
| [`protocol-reverse`](skills/protocol-reverse) | Use for authorized reverse engineering of custom binary protocols, Protobuf/gRPC, WebSocket frames, and PCAP-driven protocol recovery. |
| [`pwn-chain`](skills/pwn-chain) | 从逆向走到可用利用 (Working Exploit) 的全链路工程化方法。 适用场景：拿到了二进制 + 漏洞点 + 目标环境，需要写出一个能稳定打通的 exploit（不是只能本地复现一下、远程一打就崩的脚本）。 覆盖三大方向：栈溢出 / 堆利用 / 内核 pwn。强调"CTF 本地通 → 真实远程稳定打通"的… |
| [`reverse-engineering`](skills/reverse-engineering) | SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` in… *(superseded → `malware-re`)* |
| [`reverse-skill-router`](skills/reverse-skill-router) | Routes reverse engineering, exploitation, penetration testing, malware, mobile, firmware, browser automation, documentation, and security tasks to the approp… |
| [`supply-chain-security`](skills/supply-chain-security) | Use for software supply-chain security assessment covering SBOM, SCA, CI/CD pipelines, container images, build integrity, dependency provenance, and vulnerab… |
| [`threat-hunting`](skills/threat-hunting) | Use for blue-team threat hunting, detection engineering with Sigma/YARA, SIEM query design, and incident detection validation. |
| [`threat-intelligence`](skills/threat-intelligence) | Use for authorized OSINT and cyber threat intelligence that enriches IOCs, campaigns, impersonation, scams, or threat actors from public sources. Includes bo… |
| [`windows-ad`](skills/windows-ad) | Use for authorized Active Directory and Windows identity attacks including Kerberos, AD CS, BloodHound paths, NTLM relay, and domain privilege escalation res… |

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
