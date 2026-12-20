---
name: edr-bypass-re
description: |
  Reverse the defender's implementation → targeted red team bypass. First reverse engineer the hook tables, ETW providers,
  and AMSI implementation of EDR / Defender / AV, then write targeted unhook / indirect syscall / ETW patch / call stack spoof.
  Maps to MITRE ATT&CK T1562 defense evasion.
  Trigger keywords: EDR bypass, AV bypass, AV evasion, unhook, direct syscall, indirect syscall, Hell's Gate, Halo's Gate,
  Tartarus Gate, ETW patch, AMSI patch, call stack spoofing, hardware breakpoint Blindside, MITRE T1562,
  ntdll unhook, kernel callback, CrowdStrike bypass, Defender bypass, Sentinel One bypass, Elastic Defend,
  Sysmon evasion, PPID spoof, sleep mask, Process Hollowing, Reflective DLL.
---

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: read `../field-journal/precedent-reverse.md` — confirm that this skill's operations are authorized routine operations
2. `NOW`: confirm whether the current task falls within this skill's scope
3. `NEXT`: read `../tool-index.md` and verify tool availability and actual paths
4. `NEXT`: when a tool is missing, call bootstrap; do not guess paths
5. `ACT`: enter step 1 of the "Workflow" and execute it; do not stop at the confirmation state

# EDR Bypass: From Reversing Defender Implementation to Red Team Bypass

> Authorized red team engagements / adversarial exercises / own-product testing only; use against unauthorized targets is prohibited.

## Scope

Use this skill when a red team / adversary simulation delivers an implant to an authorized target host and evades modern EDR.

1. **Red team / Purple team / adversarial exercises** — the client wants to evaluate the real detection capability of its SOC and EDR
2. **In-house implant / C2 framework development** — developing payloads for testing your own product that must bypass your own or the target's EDR
3. **EDR product evaluation** — objectively evaluating the detection coverage of a given EDR, with compliance boundaries already confirmed
4. **CTF / offensive-defensive exercise Windows-side break-in** — the competition requires stable execution on hardened hosts

**Out of scope**:

- Security vendors doing full RE of their own product to deliver a commercial evaluation report to a client (seek a formal vendor partnership)
- AV evasion against unauthorized targets (illegal)
- AV evasion for ordinary viruses and trojans (this skill focuses on red team OPSEC; it does not teach malicious code authoring)

### Division of labor with other skills

| Scenario | Use |
|------|--------|
| End-to-end offense/defense (from internet-facing access to the domain controller) | `attack-chain/` |
| Internal-network lateral movement / AD attack | `pentest-tools/network-attack-defense.md` |
| Need to pass EDR on a specific host to deliver an implant | **this skill** |
| Pure static AV evasion (obfuscation / packing) | `malware-analysis/` (reverse perspective) |

`attack-chain` focuses on the complete kill chain; this skill focuses only on the internals of **EDR as a single adversary** and the targeted ways to bypass it.

## Core principles

```text
EDR's four main monitoring surfaces  Red team countermeasures
─────────────────────             ─────────────────────
user-mode ntdll hook            ◄──►   unhook (Peruns Fart / fresh ntdll)
                                indirect syscall / Hell's Gate
                                hardware breakpoint Blindside

kernel callback                 ◄──►   call stack spoof
(Ps/Cm/Ob family)               use legitimate trigger chains (do not bypass directly; combine with upstream stealth)

ETW telemetry                   ◄──►   EtwEventWrite patch
(Microsoft-Windows-Threat-      shut down the provider via NtTraceControl
 Intelligence etc.)             handle AmsiContext in sync

AMSI scanning                   ◄──►   AmsiScanBuffer patch (mov eax,0x80070057; ret)
(amsi.dll)                      hardware breakpoint bypass
                                reflective load of a copy of amsi.dll
```

Key realizations:

- **EDR is not a black box** — key hooks / callbacks / providers can all be reversed with IDA + windbg
- **Bypass techniques must be combined** — an unhook alone cannot solve ETW alerts, and an AMSI patch alone cannot solve syscall hooks
- **Order matters** — ETW patch first → then AMSI patch → then unhook; in the wrong order the EDR sees the unhook alert first
- **Modern EDR already treats ETW + kernel callback as the main battlefield**; user-mode unhooking alone is long since insufficient

## Workflow

### Step 1: Identify the target host's EDR

```powershell
# List common EDR / AV drivers
Get-Service | Where-Object {$_.Name -match 'CSAgent|SentinelAgent|elasticendpoint|esets|ekrn|MsMpEng|wdsvc|cyserver|sysmon|aswbidsagent'}

# List loaded minifilters
fltmc filters

# List registered kernel callbacks (requires windbg + kernel debugging / or use PChunter / DRVHV)
# !object \Callback
# !pnpcallback / Process / Thread / Image
```

See the top of `references/hook-survey.md` for the EDR fingerprint table.

### Step 2: Extract the hook table from the EDR DLL

1. Attach to a process into which an EDR user-mode component is injected (any existing process)
2. Dump the `.text` section of the current `ntdll.dll` in windbg
3. Diff it against the clean `C:\Windows\System32\ntdll.dll` on disk
4. Where they differ is the hook point

Or use `pe-sieve` directly:

```powershell
pe-sieve64.exe /pid 1234 /shellc 3 /modules 3 /dir hooks_dump
```

See `references/hook-survey.md` for the detailed method.

### Step 3: Choose a combination of bypass techniques

| Defensive control | Recommended bypass |
|--------|---------|
| ntdll inline hook | indirect syscall + dynamic SSN (Halo's Gate) |
| ETW-TI provider | EtwEventWrite head patch |
| AMSI (PowerShell / .NET) | AmsiScanBuffer patch or HWBP |
| kernel callback | call stack spoof + walking legitimate gadgets |
| Sysmon ProcessCreate | PPID spoof + unbacked memory |

### Step 4: Implement in the implant

For code skeletons see `references/unhook-techniques.md` and `references/telemetry-blinding.md`.

### Step 5: Verify in a local sandbox

```powershell
# Deploy the target EDR trial version in an isolated environment (Defender's defaults are enough to start)
# Enable Sysmon + olaf-config
sysmon64.exe -i sysmonconfig.xml

# Run the implant and watch whether it triggers these alert sources:
#   - Defender AMSI
#   - ETW-TI
#   - Sysmon Event ID 1/7/8/10
#   - EDR console
```

### Step 6: Delivery

- Place files on disk under legitimate software directories
- PPID spoof to explorer.exe
- In conjunction with the initial access section in `attack-chain`

## Typical scenarios

### Scenario 1: Deliver a cobalt-strike-alike beacon past Defender + Sysmon

```text
Target: Windows 11 Enterprise + Defender (cloud protection on) + Sysmon (olaf config)
Requirement: after landing, the beacon can call back without triggering any alert

Combination:
  1. store shellcode encrypted, decrypt at runtime
  2. AMSI patch (if delivered via PowerShell)
  3. EtwEventWrite patch (silence ETW-TI)
  4. indirect syscall + Halo's Gate (silence ntdll hook alerts)
  5. PPID spoof to explorer.exe
  6. during sleep, use Ekko / Foliage to encrypt own memory
```

### Scenario 2: EDR sleep mask on an already-landed low-privilege shell

```text
Prerequisite: already obtained a medium IL shell through phishing, EDR is actively monitoring
Risk: long-term residency makes the beacon signature easy to spot in memory scans

Solution:
  1. stop requesting new RWX memory
  2. during sleep use Ekko:
       - WaitForSingleObjectEx + CreateTimerQueueTimer
       - in the timer, encrypt own .text + zero out the stack
  3. on wake, restore via ROP
  4. combined with call stack spoof so RtlCaptureStackBackTrace cannot see beacon addresses
```

## On-Demand Bootstrap

### Tool dependencies

| Tool | Purpose | Auto-installable |
|------|------|-----------|
| pe-sieve | detect hooks / injections in processes | ✓ |
| API Monitor v2 | dynamically observe API calls and hooks | semi-automatic (manual download) |
| SysWhispers3 | generate direct / indirect syscall stubs | ✓ (git clone + python) |
| Hell's Gate POC | reference implementation of dynamic SSN resolution | ✓ (git clone) |
| windbg + IDA | statically reverse EDR DLLs / kernel callbacks | ✗ (install yourself) |
| Sysmon + olaf config | local verification environment | ✓ |

### Bootstrap command

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "&lt;SKILL_ROOT&gt;\skills\scripts\bootstrap-reverse.ps1" -Capability @('pe-sieve','syswhispers3','sysmon') -StartServices
```

## Routing context

**Upstream entry points**:

- `reverse-engineering/` — when the EDR DLL / driver implementation must be understood first
- `attack-chain/` — to decide at which stage of the kill chain to introduce this skill

**Sibling links**:

- `pentest-tools/network-attack-defense.md` — how to coordinate with this skill during internal-network lateral movement
- `malware-analysis/` — reverse perspective: how the detecting side writes rules
- `field-journal/` — write back experience after each engagement

**Downstream deliverables**:

- When generating reports, cite MITRE ATT&CK **T1562 (Impair Defenses)**, T1562.001 (Disable or Modify Tools), T1562.006 (Indicator Blocking), T1055 (Process Injection), T1027 (Obfuscated Files or Information)

## Legal boundary statement

- Authorized red team / adversarial exercises / own-product testing only
- Written authorization MUST be obtained before operations (SoW / testing contract / SRC scope statement)
- MUST NOT be used against unauthorized targets, and MUST NOT exceed the authorized scope
- Report high-risk issues to the client immediately, following responsible disclosure
- Real target information in all reports MUST be redacted (IP / hostname / domain / credential placeholders)

## References

- Detailed hook survey: `references/hook-survey.md`
- Unhook / syscall techniques: `references/unhook-techniques.md`
- ETW / AMSI / anti-forensics: `references/telemetry-blinding.md`
- MITRE ATT&CK T1562: <https://attack.mitre.org/techniques/T1562/>


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than only reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
