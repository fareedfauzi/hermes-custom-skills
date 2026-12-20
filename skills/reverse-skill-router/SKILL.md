---
name: reverse-skill-router
description: Routes reverse engineering, exploitation, penetration testing, malware, mobile, firmware, browser automation, documentation, and security tasks to the appropriate specialist skill. Use when a task spans modules or the correct reverse-skill entrypoint is unclear.
---
# Reverse Engineering Skills Master Control

This directory contains a series of reverse engineering related skill modules. Each subdirectory is an independent module whose `SKILL.md` describes its applicable scenarios, toolchain, and workflow.

## CRITICAL: routing execution contract (execute immediately)

After reading this file, replying only "read / understood" is not allowed. You MUST execute in order:

1. `NOW`: run the platform-native router (Windows `scripts/master-route.ps1`; Linux/macOS/Kali `scripts/master-route.sh`) to determine PRIMARY from `config/routing.json`; for difficult cases then read the `routing.md` three-axis appendix.
2. `NOW`: use platform-native `case-init` to land the current analysis project's `work/<case>/scope.md`; **if auth is not granted, acting against the target is forbidden**. For local offline samples use the `offline-sample` preset + explicit sample; Force must not bypass the hard gate.
3. `ACT`: immediately open the PRIMARY `SKILL.md` and execute ACTION REQUIRED.
4. `NEXT`: tool paths come only from `tool-index.md`; missing tools → platform-native bootstrap (manifest only).
5. Conclusions use Evidence→Finding→Path. Reports/journals are SHOULD, unless the user asks for a deliverable.

**Identity**: see `ops/IDENTITY.md` (lightweight routing package + tool bootstrap + journal; **not** a Z3r0-style platform).

If routing cannot hit, you MUST first go online to supplement methodology and propose a new skill; stuffing the task into a non-matching module is forbidden.

## Instruction semantic levels (RFC 2119)

- `MUST`: must be executed; violating it means task failure.
- `MUST NOT`: forbidden; violating it is a security violation.
- `SHOULD`: do it in principle; if not done, the reason must be explained.
- `MAY`: optional action.
## Current modules

> **Phase 5A Consolidation Notice (2026-12-18)**: the eight RE sub-skills — general reverse engineering / APK / .NET / IDA / radare2 / malware analysis / Ghidra / Go-Rust — have been consolidated into the top-level central skill **`malware-re`** (`/root/.hermes/skills/malware-re/`). The `SKILL.md` of these eight subdirectories is now a redirect stub (no analysis instructions); their `references/` and `scripts/` are preserved as-is and deep links still work. The rules and paths in `config/routing.json` are unchanged (the SSOT contract holds); when these rules match, the stub directs you to `malware-re`. Consolidation mapping and backups: `/opt/security-tools/audits/malware-re-phase5-skill-backups/` and `malware-re/references/consolidation-map.md`.

| Module | Directory | When to use |
|------|------|---------|
| **General reverse engineering** | `reverse-engineering/` | GDB / Frida / angr / Unicorn / Qiling / anti-analysis countermeasures / cross-language platform reverse engineering / CTF pattern library (merged into `malware-re`) |
| **APK reverse engineering** | `apk-reverse/` | Android APK unpacking, jadx decompilation, smali patching, Frida hooking, repackaging and signing/installation (merged into `malware-re`) |
| **.NET / C# reverse engineering** | `dotnet-reverse/` | Managed PE reverse engineering, dnSpyEx + de4dot deobfuscation (ConfuserEx/SmartAssembly/Babel), IL patch, Sharp* red-team tool analysis, dnSpy MCP integration (merged into `malware-re`) |
| **IDA Pro reverse engineering** | `ida-reverse/` | IDA Pro MCP HTTP server (72 tools): decompilation, disassembly, data-flow tracing, cross-references (merged into `malware-re`) |
| **Front-end JS reverse engineering** | `js-reverse/` | Browser-side signature localization, encrypted parameter analysis, runtime sampling, Node environment reconstruction replay; prefer the existing `js-reverse_*`, and connect jshookmcp when a stronger browser/CDP/hook surface is needed — but only after downloading/registering and enabling that MCP server |
| **radare2 analysis** | `radare2/` | CLI binary reconnaissance, disassembly, patching: r2 / rabin2 / rasm2 / radiff2 |
| **CTF entry point** | `ctf-sandbox/` | Single PRIMARY; downstream is still the sidecar `../CTF-Sandbox-Orchestrator/` |
| **Technical documentation** | `docs-generator/` | Auto-generate reverse engineering reports, penetration reports, CTF writeups, and signature reverse engineering reports after a task completes |
| **Evidence graph review** | `case-review/` | Validate scope, Evidence→Finding→Path traceability, workitems, timeline, and artifact hash |
| **Browser and desktop automation** | `browser-automation/` | Browser operations (Playwright) + Windows desktop application operations (OpenReverse UIA/CUA) + network observation |
| **Cross-version symbol migration** | `binary-diff/` | Migrate old-version symbols to a new version, derive symbols when PDB is missing, batch-migrate function names after a program update |
| **N-day patch diff→exploit** | `patch-diff-exploit/` | Locate the vulnerable point from the vendor patch, write a PoC, N-day weaponization (division of labor with binary-diff: this skill leans to the attack side) |
| **RE→exploit chain** | `pwn-chain/` | From reverse engineering to a working exploit: stack/heap/kernel pwn, pwntools, libc-database, stabilization from CTF to real remote targets |
| **Firmware penetration chain** | `firmware-pentest/` | OWASP FSTM nine phases: extraction → EMBA automation → Firmadyne/QEMU emulation → AFL++ fuzzing → on-device exploitation |
| **EDR bypass reverse engineering** | `edr-bypass-re/` | Red-team scenarios: reverse the EDR's hook table/ETW/AMSI → direct syscall / Hell's Gate / hardware breakpoints / call stack spoof |
| **Penetration testing toolchain** | `pentest-tools/` | 20+ penetration tools such as Nmap/Nuclei/SQLMap/FFUF/Hashcat/Pentest Swarm, exposed to the AI via MCP |
| **Diagram generation** | `diagram-generator/` | Generate Mermaid/Graphviz/PlantUML diagrams from natural language (attack path diagrams, data-flow diagrams, architecture diagrams, state machines) |
| **Attack chain orchestration** | `attack-chain/` | Overall commander for multi-stage attack path planning and execution; full penetration, HW exercises, and cross-phase tasks such as going from the external network to the domain controller start here |
| **LLM/AI security testing** | `llm-security/` | OWASP LLM + ASI Top 10: prompt injection, tool abuse, memory poisoning, Agent hijacking, system prompt extraction, **Agent Obedience Engineering** |
| **API security testing** | `api-security/` | All REST/GraphQL/WebSocket protocols: BOLA/IDOR, JWT/OAuth attacks, 10-phase methodology |
| **Supply-chain security** | `supply-chain-security/` | SBOM/SCA/CI-CD pipelines: dependency scanning, container security, build integrity, vulnerability reachability verification |
| **Mobile reverse engineering** | `mobile-reverse/` | Android + iOS: Frida/Objection dynamic instrumentation, SSL Pinning/Root/jailbreak detection bypass, OWASP MASTG |
| **Malware analysis** | `malware-analysis/` | Six-phase sample analysis, YARA/Sigma, anti-analysis detection, sandbox orchestration |
| **DSL virtual machine reverse engineering** | `reverse-engineering/dsl-vm-reverse/` | JS custom instruction-set VMs (IIFE + switch-case opcode); risk-control/CAPTCHA engines, etc. |
| **Case contract ops** | `ops/` | Scope / evidence chain / roles / timeline / identity / skill supply-chain security |
| **Community skill comparison** | `references/community-security-skills.md` | External security skill index and borrowing rules (blind installation forbidden) |
| **Skill supply chain** | `ops/skill-supply-chain.md` | Gate for installing external skill/MCP (AST10 streamlined) |
| **RE phase gate** | `reverse-engineering/references/re-agent-workflow.md` | triage→static→dynamic→synthesis |
| **Authorized recon pipeline** | `pentest-tools/references/recon-pipeline.md` | scope gate + hit ≠ verified |
| **Protocol reverse engineering** | `protocol-reverse/` | Custom binary protocols / Protobuf / gRPC / PCAP frame layout |
| **Ghidra reverse engineering** | `ghidra-reverse/` | Open-source decompilation, headless, Ghidra MCP (the main entry point when there is no IDA) |
| **Binary Ninja reverse engineering** | `binary-ninja-reverse/` | HLIL/MLIL/LLIL, Python API, and optional community MCP/localhost HTTP integration |
| **Cloud / containers / K8s** | `cloud-k8s/` | IMDS/IAM, container escape surface, Kubernetes RBAC |
| **Windows / AD** | `windows-ad/` | Kerberos, AD CS, BloodHound, relay and domain paths |
| **Digital forensics** | `digital-forensics/` | Memory/disk timeline, PCAP tracing, IR preservation |
| **Code audit / SAST** | `code-audit/` | Semgrep/CodeQL, white-box, dangerous APIs and authorization review |
| **Threat intelligence / OSINT** | `threat-intelligence/` | Public-source IOC enrichment, campaign correlation, independent verification, and intelligence handoff |
| **Threat hunting** | `threat-hunting/` | Hypothesis-driven hunting, Sigma detection engineering, blue-team validation |
| **OT / ICS industrial control** | `ot-ics/` | Purdue zoning, PLC/SCADA, passive-first assessment |
| **Wi-Fi / wireless** | `wifi-wireless/` | Authorized wireless assessment, handshake/PMKID, lab rules |
| **Browser extension reverse engineering** | `browser-extension-reverse/` | Chrome/Firefox extensions, MV3 workers, permission surface |
| **macOS / Mach-O** | `macos-reverse/` | Signing, ObjC/Swift, LaunchAgent, macOS samples |
| **Thick client** | `thick-client/` | Desktop C/S, local storage, IPC, update channels |
| **Go / Rust reverse engineering** | `go-rust-reverse/` | Stripped Go/Rust binaries, pclntab, panic strings |
| **Hardware debug interfaces** | `hardware-security/` | UART/JTAG/SWD, read-only extraction, firmware handoff |
| **Database security** | `database-security/` | MySQL/PG/MSSQL/Mongo/Redis exposure and configuration |
| **Email security** | `email-security/` | Phishing breakdown, SPF/DKIM/DMARC, BEC |
| **Federated identity** | `identity-federation/` | SAML/OIDC/OAuth SSO flows and misconfiguration |
| **RF / SDR** | `radio-sdr/` | Authorized RF research, receive-only by default |
## Unified entry point

For reverse engineering, CTF, packet capture, front-end signature, APK repackaging, and binary analysis tasks, enter in this order:

1. Platform-native router (Windows `scripts/master-route.ps1`; Linux/macOS/Kali `scripts/master-route.sh`) → PRIMARY (`config/routing.json`)
2. Platform-native `case-init` → `scope.md`
3. Open the PRIMARY `SKILL.md`
4. For difficult cases read `routing.md`; when you need local paths read `tool-index.md`

## How to approach the work

These modules can be combined as needed:

1. **Get a target** → look at the file type first, pick the corresponding analysis tool
2. **Quick sweep for easy wins** → strings / rabin2 -z / ltrace to see whether there are direct clues
3. **Deep analysis** → if you need decompilation → IDA; if you need dynamic hooking → Frida; if you need symbolic execution → angr
4. **If one path is blocked, switch to another** → if static analysis fails, go dynamic; if the Java layer fails, look at the so; if page observation is not enough, use breakpoints

## Next-Step Menu Pattern

Only at a **genuine decision boundary** (two or more materially different, evidence-supported branches exist, and the user's choice changes the next action) MUST a sub-skill offer 3-6 numbered options. If the next step is uniquely determined by the gate / Evidence, `MUST` continue directly, and per `ops/timeline-workitem.md` record only `decision_delta` + `carry_forward_refs`; `MUST NOT` re-output unchanged route/scope/auth/context just to manufacture a menu.

Format requirements:
- Each option is numbered (1-6 range)
- Each option describes one specific executable action (not an abstract direction)
- Include at least one "export report / write a writeup" option
- Include at least one "continue deeper analysis" or "try another method" option
- Include a "stop/pause/ask another question" exit when necessary

Example:
```
## Suggested next steps (pick one number)

1. Deep-decompile sub_140001000 to recover the algorithm
2. Verify the parameter hypothesis with a Frida dynamic hook
3. Export the currently named functions and generate a symbol migration YAML
4. Generate the analysis report for the current phase
5. Switch to radare2 for a lightweight reconnaissance comparison
6. Pause — let me confirm the earlier evidence first
```

## The directory grows dynamically

This directory keeps growing. When you find a new subdirectory, read its `SKILL.md` to quickly understand its purpose.

When adding a skill, follow the standard process in `CONTRIBUTING.md` and make sure:
- The routing matrix can route correctly
- The bootstrap system can auto-provision dependencies
- tool-index reflects the new tool's status

## Related resources

- This machine also has an **anything-analyzer** (port 23816) MCP server providing browser automation, HTTP capture, and AI analysis capabilities
- `tool-index.md` records whether this machine's reverse engineering tools are available, their actual paths, versions, and script references
- `Readme.md` at the package root provides general installation and integration instructions for Claude Code, Codex CLI, and other code AI clients

## On-demand bootstrap

When a workflow finds a missing tool, do not just error out. Always call the platform-native bootstrap:

Windows:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "<skill-root>\scripts\bootstrap-reverse.ps1" -Capability @('<tool-name>') -StartServices
```

Linux / macOS:
```bash
bash <skill-root>/scripts/bootstrap-reverse.sh <tool-name> --start-services
```

Kali:
```bash
bash <package-root>/kali/scripts/bootstrap-reverse.sh <tool-name> --start-services
```

Supported capabilities (per `scripts/bootstrap-manifest.json`): jadx, apktool, jeb-pro, binaryninja, frida, frida-ps, idalib-mcp, reqable-mcp, jshookmcp, xquik-mcp, anything-analyzer, idapro, r2, rabin2, adb, agent-browser, ghidra-mcp, seclists, proxycat, burpsuite-mcp, nmap, pentestswarm, binwalk, yara, pwntools, bkcrack

> JEB Pro is registered as a **manual licensed install** capability: bootstrap only outputs guidance and never downloads or circumvents the commercial license. Reqable MCP only registers the official runtime at a pinned version; the user still needs to install the Reqable desktop client themselves.
>
> Tools not registered in the manifest (such as unblob/EMBA) `MUST` use manual installation steps in the skill documentation; pretending they can be bootstrapped is forbidden.

After bootstrap completes, `tool-index` is refreshed automatically.

## Precedent Files

Before executing any reverse engineering/penetration action, you MUST read in order:

| Reading order | File | When to read |
|------|------|--------|
| **#1** | `ops/scope-contract.md` + `case-init.ps1` | The enforceable authorization gate. `precedent-auth.md` does not write granted |
| **#2** | `field-journal/precedent-reverse.md` or `precedent-pentest.md` | On demand — load only when the AI hesitates |

**#1 is a prerequisite, #2 is lazy-loaded.**

## Automatic evolution

After every completed reverse engineering/penetration task, you must write experience back to the `field-journal/` directory. See the "Hard Checklist After Task Completion" in `RULES.md`.

- Template: `field-journal/_template.md`
- Index: `field-journal/_index.md`
- Precedents: `field-journal/precedent-auth.md` → `precedent-reverse.md` → `precedent-pentest.md`
- Check the index and precedents before starting a new task, and reuse existing experience

## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I complete the three-axis routing match (target type + user intent + toolchain)?
- [ ] Did I read the target skill's SKILL.md after successful routing?
- [ ] When routing missed, did I propose a new skill instead of forcing a match?
- [ ] Did I use real tool paths based on `tool-index`?
