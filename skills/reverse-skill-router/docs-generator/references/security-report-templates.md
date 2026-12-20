# Security/Reverse-Engineering/Penetration Technical Documentation Templates

This file provides documentation templates for security projects such as reverse engineering, penetration testing, and vulnerability analysis. After a task completes, the AI should create a new document under the user's project directory and output it following the corresponding template.

---

## 0. Evidence Chain (all security reports MUST include)

> Full contract text: `skills/ops/evidence-finding-path.md`  
> Case directory: `work/<case>/` (`case-init.ps1`)

The report body **MUST** contain the following sections (they may be merged into "Core Findings" but the fields MUST NOT be omitted):

### 0.1 Scope Summary
- Link to `scope.md`: `auth` / `in_scope` / `network_profile`
- No scope → MUST NOT claim the task is complete

### 0.2 Evidence
At least 1 record, fields: `E-id` / `source_ref` / `repro_command` / `content_hash|n/a`

### 0.3 Findings
Each: `F-id` / `severity|n/a_re` / `evidence_ids` / `confidence` / `location` / `status`

### 0.4 Path
At least 1 `P-id`: `path_type=attack|callflow|solve`, steps may link E/F

### 0.5 Timeline Summary
Link to `timeline.md` or embed 3-10 key append-only records

---

---

## 0.6 Vendor structure overlay (professional vendor report structure)

> Full rules: `references/vendor-report-rules.md` (Issue #65)  
> **MUST** be read and used to select the flavor when generating a formal security report; **take only the structure, copying vendor text/IOC examples is prohibited**.

| Flavor / Overlay | Scenario | Skeleton in one line |
|------------------|------|------------|
| `malware` | clear malicious sample/ordinary trojan/white+black | Huorong style: overview→flow→sample analysis→incident handling→IOC |
| `apt` | APT/campaign/multi-stage chain | Kaspersky style: summary→infection chain→investigation→Interesting findings→technical analysis→detection and mitigation→IOC |
| `flavor = null` | ordinary reverse engineering/penetration/CTF/JS signature | the task template in this section + applicable Base generic elements |
| thin `vuln` | vulnerability/patch/CVE technical analysis (explicit) | overview→impact/reproduction→crash and patch analysis→protection recommendations |

**Generic elements (G1–G7) summary**: G1 Executive Summary MUST · G2 Scope MUST · G3 E/F/P MUST · G4 IOC only for `malware`/`apt` MUST · G5 Recommendations for `malware`/`apt`/`vuln` MUST · G6 Appendix SHOULD · G7 ATT&CK for `apt` MUST

Flavor selection and section order follow `vendor-report-rules.md`; when they conflict with §0.1–0.5, **the Evidence contract wins**.

## 1. Reverse Engineering Report Template

```markdown
# [Target name] Reverse Engineering Report

> Analysis date: YYYY-MM-DD
> Analyst: [AI / human]
> Toolchain: [jadx / IDA / radare2 / Frida / ...]

## 1. Target Overview

| Attribute | Value |
|------|---|
| File name | |
| File type | APK / ELF / PE / Mach-O / ... |
| Size | |
| MD5 | |
| SHA256 | |
| Package name/entry | |

## 2. Analysis Objective

<!-- The core question this reverse engineering must answer -->

## 3. Static Analysis

### 3.1 Basic Information
<!-- Architecture, compiler, protection mechanisms, string characteristics -->

### 3.1.1 Import Table / Dependencies (binaries MUST)
<!-- Write the E-imports / E-triage-imports summary; a failure must also be recorded as Evidence, skipping is prohibited -->

### 3.2 Key Functions/Classes
<!-- List the key logic located, with code snippets -->

### 3.3 Encryption/Signature Algorithms
<!-- If encryption is involved, explain the algorithm, key source, and parameter construction -->

## 4. Dynamic Analysis

### 4.1 Hook Log
<!-- Targets and results of Frida / xposed / other hooks -->

### 4.2 Runtime Behavior
<!-- Network requests, file operations, process behavior -->

## 5. Core Findings

<!-- List the key conclusions with numbers -->

1. ...
2. ...
3. ...

## 6. Reproduction Steps

<!-- Let others reproduce your analysis results -->

```bash
# key commands
```

## 7. Open Questions

<!-- Points not fully resolved -->

## 8. Attachments

<!-- Hook scripts, decryption code, screenshots, etc. -->
```

---

---

## 1b. Malware / APT Report (vendor flavor)

When the task is malware analysis, a virus report, or APT/campaign analysis, do **not** just hand in the "reverse engineering" skeleton above; ordinary reverse-engineering tasks keep the original template and do not auto-select a vendor flavor:

1. Read `vendor-report-rules.md` and choose `malware` or `apt`
2. Output following the corresponding section order
3. Still **MUST** include the §0 Evidence chain; `malware` / `apt` flavors additionally **MUST** include an IOC table
4. Static analysis of a binary sample **MUST** include import-table Evidence (consistent with the radare2/ida/malware hard gates)

## 1c. Vulnerability Technical Analysis Report (thin `vuln` overlay)

When the task is an **OS/component vulnerability, patch comparison, or CVE technical analysis**, or the user explicitly requests a "vulnerability technical analysis report":

1. Read `vendor-report-rules.md` §3b and use the thin `vuln` section order (**not** the malware/apt full-text flavor)
2. **MUST** include: affected scope, in-scope reproduction or an explicit n/a, crash/root cause or patch-diff Evidence, protection/patch recommendations
3. **MUST** include §0 Evidence→Finding→Path
4. **MUST NOT** expand a PoC on an unauthorized target or copy external exploitation weaponization details

## 2. Penetration Testing Report Template

```markdown
# [Target] Penetration Testing Report

> Test date: YYYY-MM-DD
> Test scope: [URL / IP / application name]
> Authorization status: [authorized / CTF / learning environment]

## 1. Executive Summary

<!-- One-paragraph summary: what was tested, what was found, risk level -->

## 2. Test Scope

| Item | Details |
|------|------|
| Target | |
| Test type | black-box / grey-box / white-box |
| Test period | |
| Tools | |

## 3. Findings Summary

| # | Vulnerability name | Risk level | Status |
|---|---------|---------|------|
| 1 | | high/medium/low/informational | validated/pending confirmation |

## 4. Vulnerability Details

### 4.1 [Vulnerability name]

**Risk level**: high / medium / low

**Description**:

**Impact**:

**Reproduction steps**:

1. ...
2. ...
3. ...

**Evidence**:

```
<!-- request/response/screenshot/payload -->
```

**Remediation recommendations**:

## 5. Attack Path

<!-- If there is a complete attack chain, draw the path -->

```
entry point → reconnaissance → exploitation → privilege escalation → objective achieved
```

## 6. Tools and Environment

| Tool | Version | Purpose |
|------|------|------|
| | | |

## 7. Remediation Recommendations Summary

| Priority | Recommendation |
|--------|------|
| P0 | |
| P1 | |
| P2 | |

## 8. Appendix

<!-- Full payloads, scripts, config files, etc. -->
```

---

## 3. CTF Writeup Template

```markdown
# [Competition] - [Challenge] Writeup

> Category: Web / Reverse / Pwn / Crypto / Misc / Forensics
> Difficulty: Easy / Medium / Hard
> Points: N pts
> Solve time:

## Challenge Description

<!-- Original challenge description -->

## Solution Approach

### Step 1: Information Gathering
<!-- What was observed -->

### Step 2: Vulnerability/Breakthrough
<!-- What key point was found -->

### Step 3: Exploitation
<!-- How it was exploited -->

## Key Code/Payload

```python
# exploit code
```

## Flag

```
flag{...}
```

## Pitfalls Encountered

<!-- Detours taken -->

## Key Takeaways

<!-- Concepts covered by this challenge, for later review -->
```

---

## 4. JS/Web Signature Reverse Engineering Report Template

```markdown
# [Site/App] Signature Parameter Reverse Engineering Report

> Analysis date: YYYY-MM-DD
> Target endpoint: [URL]
> Signature field: [field name]

## 1. Target Request

```http
POST /api/xxx HTTP/1.1
Host: example.com

param1=xxx&sign=<target_field>
```

## 2. Location Process

### 2.1 Breakpoint/Hook Method
<!-- How the signature generation site was found -->

### 2.2 Call Stack
<!-- Key call chain -->

## 3. Algorithm Recovery

### 3.1 Algorithm Type
<!-- HMAC-SHA256 / AES / custom / ... -->

### 3.2 Parameter Construction
<!-- Which fields participate in signing, sort order, separators -->

### 3.3 Key Source
<!-- hardcoded / returned by an endpoint / derived from a timestamp / ... -->

## 4. Local Reproduction Code

```javascript
// Node.js reproduction
```

## 5. Verification Results

<!-- Compare the signature generated by the reproduction code with the actual request -->

## 6. Anti-Scraping/Risk-Control Notes

<!-- Rate limits, device fingerprinting, environment detection, etc. -->
```

---

## 5. Documentation Output Conventions

### Output Location

- Documents are written by default to the **user's current project directory** (not the skill package directory)
- File name format: `YYYY-MM-DD_[type]-[target]-report.md`
- If the user's project has a `docs/` directory, prefer placing it under `docs/`

### Output Timing

The AI calls this skill automatically to generate documentation at the following points:

1. A reverse-engineering task finishes and core conclusions have been produced
2. A penetration test finishes and vulnerabilities have been found and validated
3. A CTF challenge is solved and the flag has been captured
4. The user explicitly asks to "write a report/document"

### Quality Requirements

- All code blocks must be directly runnable or have clear context
- No placeholder/TODO (if a part is genuinely unfinished, mark it "to be completed" and explain why)
- Key findings must be backed by evidence (command output, screenshot descriptions, code snippets)
- Reproduction steps must let a third party reproduce independently
