# Vendor Report Rules (professional vendor report structure overlay)

> Issue #65, problem 2.  
> **Extract structure and writing rules only; MUST NOT copy any vendor report body text, charts, real IOC examples, or long passages.**  
> This file is an **overlay**: it does not replace the task templates in `security-report-templates.md`, nor does it weaken §0 Evidence→Finding→Path.

Structure references (public samples, skeleton only):

| Flavor | Primary reference | Scenario |
|--------|-------------------|----------|
| `malware` | Huorong Security virus/technical analysis reports | clear-cut ordinary trojans, white-plus-black (signed binary + malicious payload), phishing and poisoning, malicious samples |
| `apt` | Kaspersky Securelist / APT campaign reports (e.g. MATA) | APT, group campaigns, multi-stage infection chains, industry targeting |

Principle: **templates should be precise, not numerous** — only 2 vendor full-text flavors (`malware` / `apt`) + Base general elements + an **optional thin overlay** (such as `vuln` vulnerability technical analysis). Ordinary reverse engineering, penetration testing, CTF, and JS reports keep the task template and are not disguised as malware reports by default; `vuln` is **not** a third default full-text flavor.

---

## 0. When to enable

When `docs-generator` produces a **security-type** report (reverse engineering / malware / penetration-test wrap-up / the user explicitly asks for a "professional report" or "vendor style"), you **MUST** read this file. Select a vendor flavor only when task evidence or an explicit user request supports it; otherwise use `flavor = null` and apply only the general professional elements plus the original task template.

| Signal | Flavor / Overlay |
|------|------------------|
| APT / group / campaign / multi-stage C2 / industry targeting / ICS / spear-phish campaign | `apt` |
| Clear malicious sample, trojan, data theft, white-plus-black, look-alike site | `malware` |
| The user explicitly requests vulnerability/patch/CVE technical analysis, or the task evidence is OS/component vulnerability research | `flavor = null` + **thin overlay `vuln`** (see §3b) |
| Ordinary APK/ELF/PE/Mach-O reverse engineering, algorithm analysis, firmware analysis, penetration testing, CTF, JS signature | `flavor = null`; use the original task template and the minimal set of general professional elements |

When the user explicitly specifies "following Kaspersky/APT", "following Huorong/virus report", or "following vulnerability technical analysis", that overrides automatic selection.  
**MUST NOT** default ordinary malware/APT/ordinary reverse engineering into the `vuln` outline.

---

## 1. General professional elements (Base)

The Base elements below are applied according to report type. Those marked **MUST** cannot be omitted; elements tied to a specific flavor MUST NOT appear in unrelated tasks just to fill a template. When there is no applicable content, use `n/a` and state why.

| # | Element | Requirement |
|---|------|------|
| G1 | Executive summary / overview | **MUST**: 3–8 sentences: what was analyzed, the most severe conclusion, impact surface, recommended actions |
| G2 | Scope and authorization | **MUST**: link to the case `scope.md` (see template §0.1) |
| G3 | Evidence→Finding→Path | **MUST**: see `security-report-templates.md` §0 and `skills/ops/evidence-finding-path.md` |
| G4 | IOC table | `malware` / `apt` **MUST**; other tasks only when relevant indicators exist |
| G5 | Recommendations / remediation | `malware` / `apt` **MUST**: at least 1 actionable recommendation; other tasks follow the original task template |
| G6 | Appendix metadata | **SHOULD**: tools and versions, sample hashes, complete reproduction commands |
| G7 | ATT&CK mapping | **MUST** (under `apt`; `n/a` + reason when no technique applies); other tasks **SHOULD** |

### 1.1 Minimum IOC table columns

```markdown
| Type | Value | Context | First/last seen | Source evidence | Confidence |
|------|----|--------|---------------|----------|--------|
| file_sha256 / file_md5 / domain / ip:port / url / mutex / path / registry | … | Where it was found | YYYY-MM-DD / n/a | E-id | high/med/low |
```

### 1.2 Copyright and security boundaries

- MUST NOT paste vendor PDF/web page body paragraphs or figure captions as your own analysis.
- Real tokens, internal URLs, and customer identifiers MUST use placeholders.
- Unauthorized targets MUST NOT get output containing directly exploitable attack step details (follow the case scope / RULES).

---

## 2. Flavor: `malware` (Huorong style · explicit choice)

**Narrative goal**: let the reader grasp within 5 minutes "what it is → how it arrived → what the sample does → how to remediate → which IOCs exist".

### 2.1 Recommended section order

```markdown
# [Title: one-sentence threat characterization]

> Analysis date / analyst / sample identifier (hash)

## 1. Overview
(G1: discovery channel, disguise technique, core technical points, whether the product can detect/remove it — write n/a if unknown)

## 2. Attack / infection flow
(flow diagram: Mermaid or a step list; corresponds to Path `path_type=attack`)

## 3. Sample analysis
### 3.1 Sample provenance
### 3.2 Static analysis
(**MUST** include import table / basic identity Evidence: E-imports or equivalent; see radare2/ida/malware hard gates)
### 3.3 Dynamic analysis / behavior
(n/a + reason if no dynamic conditions)
### 3.4 Key findings (Findings table or numbered list, with evidence_ids attached)

## 4. Emergency response procedure
(Execute only within the authorized scope: first confirm scope and preserve evidence such as the sample, memory, process tree, network connections, and logs, then isolate the host; after approval by the owner, terminate processes, isolate/remove files, check hosts/startup items, run a full-disk scan, and re-verify. MUST NOT delete files directly before evidence is preserved.)

## 5. Summary
(Risk reminders and prevention for ordinary users / ops)

## 6. IOC information
(G4 table)

## 7. Evidence chain summary
(§0: E / F / P / Timeline; may be merged into §3.4 but fields MUST NOT be omitted)

## 8. Appendix
(tool versions, reproduction commands, script paths)
```

### 2.2 Writing style

- Chinese users get Chinese by default; conclusion first, then details.
- Layer static analysis by "component/stage" and avoid unstructured long log dumps.
- Remediation steps MUST be independently executable; empty phrases like "raise security awareness" MUST NOT be used as filler.
---

## 3. Flavor: `apt` (Kaspersky Securelist style)

**Narrative goal**: tell the campaign-level story clearly — who attacked whom, when, and with what chain; how the investigation progressed; how components divide their work; and what defenders should use to detect it.

### 3.1 Recommended section order

```markdown
# [Campaign/cluster name]: [one-sentence impact]

> Date / team / industry and region scope (if known)

## 1. Executive summary
(G1: time window, victim profile, entry point, family/cluster attribution, duration, most important conclusion)

## 2. The infection chain
(By stage: delivery → exploit/loader → main trojan → post-exploitation/data theft; mark unknown segments explicitly as "limited visibility"
Corresponds to Path; a chain diagram is recommended)

## 3. Incident investigation
(Investigation narrative: key turning points, internal proxy/C2 characteristics, how the scope was expanded; attach Timeline)

## 4. Interesting findings
(3–7 non-obvious points, each attached to an E-id / F-id where possible)

## 5. Technical analysis
### 5.1 Component overview table (loader / trojan / stealer / …)
### 5.2 Per-component behavior and configuration
### 5.3 Static points (including import table/packing/persistence Evidence)
### 5.4 Network and C2
(ATT&CK table G7 may be attached)

## 6. Detection and mitigation
(Detection ideas / hunting leads / mitigation priorities; no empty slogans)

## 7. IOC
(G4; grouped by type)

## 8. Evidence chain summary
(§0 fields)

## 9. Appendix
(Sample list and hashes, tool versions, reference public identifiers; MUST NOT copy external report body text)
```

### 3.2 Writing style

- Be honest about the timeline and "visibility limits".
- Interesting findings ≠ repeating the overview; write the genuinely pivotal anomalies found during the investigation.
- Present component analysis as a table: role / persistence / C2 / dependencies, then expand.

---


## 3b. Thin overlay: `vuln` (vulnerability technical analysis · optional)

> Issue #65 addendum. The structure references the public table of contents of "operating system/component vulnerability technical analysis" reports; **extract the section skeleton only**, and copying PoC messages, exploitation details, or unauthorized attack steps from screenshots/body text is prohibited.  
> It is **not** a third default vendor full-text flavor; overlay it only for vulnerability research tasks or when the user explicitly requests it.

**Narrative goal**: the reader can quickly see "who is affected → how to confirm/reproduce (within authorization) → root cause and patch differences → how to mitigate".

### Recommended section order

```markdown
## 1. Vulnerability overview
### 1.1 Affected range (versions/components/configuration prerequisites)
### 1.2 Vulnerability reproduction (authorized environment; steps reproducible by a third party; no weaponized tutorial tone)

## 2. Vulnerability analysis
### 2.1 Crash / anomaly analysis (Evidence: crash logs, trigger conditions)
### 2.2 Patch analysis (diff/guard conditions/fix points — attach E-*)
### 2.3 PoC or trigger analysis (only material already available within the authorized scope; a protocol/input construction-level explanation is enough)

## 3. Protection recommendations
### 3.1 Mitigations (configuration/mitigation switches, etc.)
### 3.2 Official patches and verification

## 4. Evidence → Finding → Path (may be merged into the sections or kept as a standalone table)
```

### Hard constraints

- **MUST** scope/authorization: reproduction and PoC extension on unauthorized targets are prohibited
- **MUST** E/F/P: reproduction, crash, and patch conclusions all carry evidence_ids
- **MUST NOT** treat `vuln` as the default shell for malware/APT
- **MUST NOT** copy exploit code or complete attack weaponization steps from external reports/screenshots
- IOC table: appears only when network/file indicators exist; otherwise n/a or omitted

---

## 4. Integration with existing task templates

| Task template (`security-report-templates.md`) | How the overlay applies |
|------------------------------------------|----------|
| 1. Reverse engineering report | Default `flavor = null`, keep the original "static/dynamic/reproduction" skeleton and hard-gate Evidence such as the import table; apply §2 only for clear malicious samples |
| 2. Penetration testing report | `flavor = null`; add the applicable G1–G3 from Base, align attack paths with §0 Path, IOC not mandatory |
| 3. CTF Writeup | `flavor = null`; keep the original challenge, solution approach, and reproduction structure; IOC/ATT&CK not mandatory |
| 4. JS/Web signature reverse engineering | `flavor = null`; use the original overview → locate → algorithm → reproduction skeleton, do not apply malware |
| Malware / APT special topic | Explicitly choose the `malware` or `apt` full-text skeleton |

**Conflict resolution**: §0 Evidence chain fields and scope gates **always take precedence**; a flavor only changes the narrative order and professional wrapper and MUST NOT delete E/F/P.

---

## 5. Selection pseudocode

```
if user_requests_kaspersky or apt or threat_campaign:
    flavor = apt
elif user_requests_huorong or vir_report or explicit_malware:
    flavor = malware
else:
    flavor = null  # original task template + applicable Base elements
overlay = null
if user_requests_vuln_tech_report or cve_patch_analysis:
    overlay = vuln  # thin only; never a third default full flavor
emit(base_report)
if flavor in (malware, apt):
    emit(report with flavor outline)
elif overlay == vuln:
    emit(report with vuln thin outline)
```

---

## 6. Completion checklist (self-check at the end of report writing)

- [ ] A flavor has been chosen, or "task template + minimal set" is stated explicitly
- [ ] G1 overview exists and is not empty filler
- [ ] §0 E/F/P fields are complete
- [ ] `malware` / `apt` reports have an IOC table (or n/a + reason)
- [ ] `malware` / `apt` reports have actionable recommendations/remediation
- [ ] Tasks without a flavor are not forced into malware/APT-specific sections
- [ ] vuln is enabled only for vulnerability tasks; includes the overview/analysis/protection skeleton and E/F/P; no unauthorized PoC weaponization
- [ ] No vendor original text pasted, no placeholder/TODO
- [ ] Hard-gate Evidence such as the import table has entered static/technical analysis (if this task performed binary analysis)

---

## 7. Source registry

- Kaspersky Securelist, "Updated MATA attacks industrial companies in Eastern Europe": <https://securelist.com/updated-mata-attacks-industrial-companies-in-eastern-europe/110829> (structure reference; accessed: 2026-08-11)
- Huorong Security public technical article entry point: <https://www.huorong.cn/> (site entry point; accessed: 2026-08-11. The specific article URL, title, and access date should be registered when actually cited)
- ATT&CK technique IDs serve only as normalized mapping and MUST be supported by this session's Evidence; IOCs from external reports MUST NOT be carried into the current report automatically.
---

## 8. Non-goals

- Do not maintain additional full-text templates such as Mandiant/CrowdStrike/Qi-Anxin (structures are already covered by the two flavors + optional thin overlay for common needs).
- Do not upgrade `vuln` into a default full-text flavor on par with malware/apt.
- Do not automatically crawl vendor sites to fill the report.
- Do not lower the Evidence contract or authorization scope because of a flavor.
