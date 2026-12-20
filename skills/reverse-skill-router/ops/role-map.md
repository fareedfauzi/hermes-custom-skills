# Expert Role → Skill Mapping (no multi-agent server)

> Role codes are inspired by the Z3r0 expert team; the **implementation** is reverse-skill routing and handoff protocols, not process orchestration.

## Role table

| Code | Name (localizable) | Responsibility | PRIMARY / tool skill |
|------|------------------|------|----------------------|
| **lead** | Lead / commander | Break down tasks, set scope, phase gating, aggregate reports | `attack-chain/` or the current PRIMARY hub; finish → `docs-generator/` |
| **cie** | Intelligence collection | Asset discovery, exposure surface, relationships | `pentest-tools/` (recon); browser → `browser-automation/`; cloud → `cloud-k8s/` |
| **cpe** | Penetration validation | Scanning, exploitation validation, impact confirmation | `pentest-tools/`; API → `api-security/`; AD → `windows-ad/`; wireless → `wifi-wireless/`; DB → `database-security/`; SSO → `identity-federation/`; OT → `ot-ics/` |
| **cre** | Reverse analysis | Binaries/firmware/mobile/front-end logic | `ida-reverse/` `ghidra-reverse/` `binary-ninja-reverse/` `radare2/` `apk-reverse/` `mobile-reverse/` `macos-reverse/` `js-reverse/` `browser-extension-reverse/` `dotnet-reverse/` `go-rust-reverse/` `firmware-pentest/` `hardware-security/` `malware-analysis/` `protocol-reverse/` `thick-client/` `reverse-engineering/` |
| **cae** | Code audit | Source code/dependencies/supply chain | `code-audit/` + `supply-chain-security/` |
| **cbe** | Blue team/forensics | Hunting, detection, IR artifacts | `threat-hunting/` `digital-forensics/` |
| **cce** | Cryptography | Algorithm/protocol/key misuse | `reverse-engineering` pattern docs |
| **llm** | AI security | Prompt/Agent | `llm-security/` |
| **doc** | Documentation officer | Reports/writeups/diagrams | `docs-generator/` + `diagram-generator/` |

## Lead mandatory protocol

```text
1. Output PRIMARY (master-route) + lead_role=lead
2. Write scope.md (ops/scope-contract)
3. Assign specialist_roles[] and handoff conditions
4. At the end of each phase: update timeline + workitems; decide continue/switch role/produce report
5. Never skip scope and go straight to cpe scanning production
```

## Handoff rules

| From → To | Trigger | Deliverable |
|---------|------|--------|
| lead → cie | Asset surface needed | scope + known domains/IPs |
| cie → cpe | Live surface/services found | assets list + ports/URLs |
| cpe → cre | Needs reverse validation/client-side logic | sample path + suspicious points |
| cre → cpe | Protocol/key/check recovered | algorithm description + repro commands |
| any → doc | Phase or task complete | Evidence/Finding/Path draft |
| any → lead | Blocked/out of scope/path change | timeline note + reason for blocked |

## How a single agent uses this (specifics)

No need to actually spin up 6 agents:

```text
Within the same session:
  [lead] plan
  [cie] execute the reconnaissance skill
  [cpe] switch to pentest-tools
  …
Output with role-prefix labels so the timeline is searchable:
  [cpe] nuclei high findings → E-003
```

## Relationship with master-route

- `master-route` decides the **PRIMARY skill**  
- `role-map` decides **who is responsible in the current phase** (can be written in scope.md)  
- For multi-phase tasks, PRIMARY is often `attack-chain/`, and the lead dispatches further  

## MUST NOT

- Do not assume a Z3r0 session API exists  
- Do not launch extra scans against unauthorized targets on behalf of a role  
