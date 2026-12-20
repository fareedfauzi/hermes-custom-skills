# This Package's Domain Coverage Map (depth-first)

> Compared with the community's "hundreds of micro-skills": we cover the main battleground with **a small number of deep skills + routing + ops**.  
> Date: 2026-07-18

## Domain → entry point in this package

| Domain | PRIMARY / module | Notes |
|----|----------------|------|
| Mobile Android | `apk-reverse/` `mobile-reverse/` | |
| Mobile iOS | `mobile-reverse/` | |
| Binary deep dive | `ida-reverse/` `radare2/` `ghidra-reverse/` | Ghidra = primary open-source path |
| General RE / anti-debugging / OLLVM | `reverse-engineering/` | |
| .NET | `dotnet-reverse/` | |
| Front-end JS / signatures | `js-reverse/` | |
| Browser extensions | `browser-extension-reverse/` | |
| DSL/risk-control VM | `reverse-engineering/dsl-vm-reverse/` | |
| Protocols / PCAP protocols | `protocol-reverse/` | |
| Firmware IoT | `firmware-pentest/` | |
| Malware samples | `malware-analysis/` | |
| Digital forensics / IR | `digital-forensics/` | |
| Threat hunting / blue team | `threat-hunting/` | |
| Penetration tools | `pentest-tools/` (+ src-hunter) | |
| Windows / AD | `windows-ad/` | |
| Cloud / containers / K8s | `cloud-k8s/` | |
| Code audit / SAST | `code-audit/` | |
| Wi-Fi / wireless | `wifi-wireless/` | |
| OT / ICS | `ot-ics/` | Passive first; register writes forbidden by default |
| macOS | `macos-reverse/` | iOS still goes through mobile-reverse |
| Binary Ninja | `binary-ninja-reverse/` | Commercial GUI/Python API; community MCP only explicitly enabled and loopback-bound by default |
| Thick client | `thick-client/` | |
| Go / Rust binaries | `go-rust-reverse/` | |
| Hardware debug ports | `hardware-security/` | Hand off to firmware-pentest |
| Database | `database-security/` | |
| Email / phishing | `email-security/` | |
| Federated identity SSO | `identity-federation/` | Complements api-security JWT |
| RF / SDR | `radio-sdr/` | Receive only by default; not Wi-Fi |
| Multi-phase attacks | `attack-chain/` | |
| Pwn | `pwn-chain/` | |
| N-day patches | `patch-diff-exploit/` | |
| EDR research | `edr-bypass-re/` | |
| API | `api-security/` | |
| Supply chain SBOM | `supply-chain-security/` | |
| LLM/Agent | `llm-security/` | + `ops/skill-supply-chain.md` |
| Browser automation | `browser-automation/` | |
| Reports/diagrams | `docs-generator/` `diagram-generator/` | |
| Symbol migration | `binary-diff/` | |
| Operations contract | `ops/` | **Package-specific** |
| CTF orchestration | `CTF-Sandbox-Orchestrator/` | |
| Cryptographic pattern recognition | `reverse-engineering` pattern docs | Shared with reverse tasks; no separate extension package maintained |

## Domains explicitly not merged wholesale (policy on routing misses)

| Domain | Policy |
|----|------|
| Pure game cheat development | Not a product direction; Unity samples can still go through `reverse-engineering` + seed-014 |
| Deep automotive/aviation certification-grade | Can be linked externally; this package only has entry-level RF/OT |
| Pure GRC/compliance long-form | Does not replace professional GRC tools; can be referenced from report templates |
| 800+ ATT&CK micro-skills | Use this table + ATT&CK optional tags (Finding field) |

## With MITRE ATT&CK (optional)

The Finding template allows `optional_attack: Txxxx` (see `ops/evidence-finding-path.md`); a full ATT&CK engine is **not mandatory**.
