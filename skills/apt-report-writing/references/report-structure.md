# Report Structure

Default structure for comprehensive APT campaign reports. Adapt it to the scope of the investigation; see "Report-type adaptation" below. Never invent information to populate a missing section.

## Title block

```
# [Title prefix per report type] — [Descriptive research title]

Report ID: [only if provided]

Version: [only if provided]
```

The title is a plain descriptive sentence of the finding, not a catchy headline. Naming conventions by report type:

- `Researcher Notes — [finding]` for researcher-notes style reports and standalone malware analyses.
- `Operation [Name]: [finding]` for named operations.
- `[Actor] targets [victims] in [regions]` and `[Actor]: tracking the evolution of ...` for actor-tracking reports.
- `Updated [Malware] returns in [year] ...` for follow-up reports.
- Multi-part series: append `(Part I)` / `(Part II)` to the title. Each part is a self-contained report with its own Report ID, version line, full section structure, and figure numbering restarting at Fig. 1. Part I announces the split scope in the exec summary and once mid-body ("the Part 2 report describes ...", "We will discuss the other findings in the next report."). Part II's exec summary opens with a one-sentence recap of Part I before stating its own scope; its Background re-scopes against the prior part with a footnote; its Infrastructure and Victims sections list only new indicators ("In addition to the ... discussed in the previous report, we have identified additional ..."); and its reference list opens with the prior part's title. Defer out-of-scope detail explicitly ("... is detailed in an upcoming report").

Version format follows the provided convention (for example `1.0 (02.June.2026)`).

## Executive Summary

Two to five narrative paragraphs (comprehensive campaign reports typically three to five; shorter or urgent reports compress to two, occasionally to a single dense paragraph) covering, in this order:

1. Discovery and investigation context: how the campaign or malware was identified and what tracking name is used.
2. Malware or campaign overview: what the malware does, at the level of a one-paragraph architecture summary.
3. Observed infection vectors.
4. The most significant technical findings.
5. Affected organizations, sectors, and geographical regions (only as observed).
6. Potential objectives and the attribution assessment with its confidence level.
7. Important uncertainties and what remains under investigation.

Written so a reader who stops after this section knows what happened, what is assessed versus observed, and what is still unknown. No bullets here except the nutshell.

### This report in a nutshell:

Three to five single-statement bullets, one per significant discovery, most important first. Each bullet is one clause; no nested detail, no terminal periods on fragments.

## Techniques, Tactics and Procedures specific for this campaign

A quick-reference card, not prose. Labeled parts, one to three lines each (Infrastructure often leads):

- **Infrastructure** — the C2/holding infrastructure class ("Command-and-Control domains and servers", "GitHub, compromised legitimate South Korean websites", "Virtual private servers and jump servers").
- **Infection vector** — the observed entry paths (CVEs with numbers, dropper types); when unknown, state it plainly ("Unknown.") rather than omitting the field.
- **Implants** — the implant chain observed (webshell, loader, final implant), including "Unknown" where the component was not recovered.
- **Victimology** — sectors and countries actually observed.
- **Product detections** — detection names (wildcarded family patterns such as `Trojan.Win64.Lazarus.*` are acceptable) only when explicitly provided or verified; pair with the vendor contact line ("For more information, please contact: ...") when it exists; otherwise omit this part entirely.

## Technical Details

The main body, organized along the intrusion and malware execution timeline. Default subsection order:

### Background
How the investigation started (an incident response case, telemetry, a sample submission), what was observed first, the scope of this report, and early attribution caveats ("we have not identified any direct code reuse, infrastructure overlap, or operational similarities...").

### Initial infection
Observed entry paths, one subsection per vector (for example: "Exploitation of public-facing applications", "Dropper-based distribution"). Include observed commands in code blocks and lure descriptions where relevant. State unknowns plainly ("it remains unclear how the droppers were delivered to end users").

### Malware delivery and installation
How the components land on disk: component table (`Filename | Description`), drop locations, side-loading targets, installer behavior, and any scheduled tasks or run keys created at install time.

### Main implant — [Malware family]
Introduce the primary sample, then its metadata table:

| Field | Value |
|---|---|
| MD5 | |
| SHA1 | |
| SHA256 | |
| Link time | |
| File type | |
| Compiler | |
| File size | |
| File name | |

### Malware architecture and components

The staged execution chain, component by component, in execution order. Open with a numbered multi-stage roster that introduces every component and its role before the per-artifact sections begin, and give every analyzed artifact its own metadata table — including intermediate loaders and scripts, not only the final implant.

Name subsections after the actual artifacts and mechanisms, never after generic placeholders. House heading patterns: role appositions ("[Family], the orchestrator of the framework"), plugin sections ("[Family]'s plugins - [Plugin]"), utility sections ("Another Tool - [Name]"), filename-role headings ("`libngs.dll`: The initial loader"), execution-state qualifiers ("`loadcert.ini` DLL (Before synchost.exe injection)"), numbered instances ("First instance —", "Second instance —"), and numbered stages ("First/Second/Third stage"). The literal "Main implant — [family]" label from this guide is a placeholder for any of these; prefer the descriptive form.

For complex intrusions, add a dedicated "Full-infection chain" section that reconstructs the chain once; cite its step numbers throughout ("from step 1 through 3", "Step 4 and onward in Fig. 3").

### Lateral movement / Spreading

When observed, present standalone sections for movement or spreading, grouping observed attacker commands under tactic-named subheadings (Discovery, Command and control, Lateral movement, Credential access, File collection) with reconstructed command logs annotated inline (`// likely attackers typo`, `// likely run [X] backdoor`).

### Technical functionality
Descriptive subsections built from the actual implementation: decryption stages, hooking, injection, anti-analysis, command handling, C2 protocol. Follow the narrative-progression rules in `technical-writing.md`.

### Malware configuration
What was extracted (C2, ports, sleep intervals, injection settings), summarized in prose; full configuration goes to Appendix II.

### Persistence mechanism
Each mechanism with the observed commands in code blocks and a one-sentence explanation of what it achieves.

### Post-compromise activity
Grouped by objective (system reconnaissance, Active Directory enumeration, credential theft, lateral movement), with observed commands in code blocks and a tools table (`Tool name | Description | Reference`) where third-party tools were used.

## Infrastructure

How the campaign uses infrastructure (compromised entry points, C2 protocol and masquerading), then the table:

| Domain | IP address | First seen | ASN |
|---|---|---|---|

Only include observed values; describe hosting or registration patterns only if actually observed.

## Victims

Observed victims: sectors, regions, and any notable patterns. Discuss targeting character (strategic versus opportunistic) as an assessment with confidence language. Note what the absence of evidence does and does not preclude.

## Attribution

What overlaps were checked and not found (code, infrastructure, TTPs); what evidence exists; the designation decision, including naming a new cluster when attribution to a known group is not supported; the confidence level with its stated basis and the standard caveat that other actors may use the same tools. Follow `confidence-language.md` strictly.

## Conclusions

Two to three paragraphs: the significance of the findings, the designation recap, the open questions and what further investigation is required. Brief, specific mitigation advice is acceptable only when it maps to observed TTPs.

## Appendix I — Indicators of Compromise

Validity note first ("The indicators in this section are valid at the time of publication."), then grouped indicators:

- **File hashes** — grouped by component role (Installer / Dropper / [Malware] DLL / Encrypted files), uppercase hex, one per line.
- **File paths** — drop locations and abused paths; wildcard/format placeholders allowed (`C:\Windows\Temp\<random>.tar`, `%PUBLIC%\Libraries\*.ext`).
- **Domains and IPs** — defanged; group under role subheadings when roles are known ("[Implant] C2", "Proxy servers", "Malicious websites"), optionally with per-indicator annotations ("`hxxps://.../jquery.min.js` — C2 of [implant]").
- **Registry keys** — split "Payload registry keys" from "Other registry keys" when the distinction exists.
- **Mutexes / PDB paths / Environment variables / Discovery markers / Injected process names** — each a subsection when observed.
- **YARA rules** — when available, in a code block.

## Appendix II — Additional technical details

Bulky material that would crowd the body: reproduction or decoder scripts (target sample hash in a comment), C-struct and protocol representations, string-deobfuscation algorithms, supplementary tables — and full extracted configurations when they are not shown inline. Configurations may instead live inline in Technical Details; the appendix holds material, not a mandatory config dump.

## Appendix III and beyond — optional mapping and thematic appendices

- **MITRE ATT&CK Mapping**, when techniques were identified: a table with columns `Tactic | Technique | Technique Name`, one row per technique, each carrying a one-sentence description of how it was used in this activity. Introduce it with: "This table contains all the TTPs identified in the analysis of the activity described in this report."
- Thematic appendices for bulky evidence that would crowd the main body (for example, "Appendix III — Phishing themes" listing observed lure subjects).

Appendix numbering continues sequentially after the IOC appendix; ATT&CK mapping and thematic material take the next free numbers.

## References

Footnote-style, matching superscript markers in the text:

```
1. ↑ https://example.com/source
```

Every reference must be a real URL supplied by the evidence; never invent one.

## Report-type adaptation

- **Standalone malware analysis report** (`templates/malware-analysis-report.md`): keep the Technical Details core, sample metadata, configuration, persistence, and IOC appendix. Drop Victims, Infrastructure, and Attribution unless the evidence supports them; a brief "Related activity" note can carry any campaign observations. The TTP card is optional.
- **Researcher notes** (`templates/researcher-notes.md`): a focused writeup of one sample, family, or mechanism. Title, summary paragraph, technical sections named from the findings, IOCs, references. No executive-summary apparatus unless the notes summarize a campaign.
- **Campaign update** (`templates/campaign-update.md`): a follow-up report referencing the original by footnote ("from our previous report1"), opening either with the continuation formula ("[Actor] continues to [known activity] previously documented in our earlier report1, while [delta]") or with the delta-research method ("We performed deep activity research on [X] victims from our previous report1 and identified ..."). Enumerate new findings in the exec summary with explicit novelty markers ("Two plugins that have not been publicly documented before: ...", "A new version (internally called [Y] by its developers) of [X]"). Resolve open questions left by the previous report explicitly ("In the previous report, we struggled to determine ... We now understand why this occurred."), and state what the previous report omitted and what this one adds. Keep the full campaign structure but lead with what is new; do not restate unchanged content beyond what the new findings need for context.
- Omission rule: any section above without evidence is omitted. When the absence is itself a finding (for example, "we did not identify any built-in persistence mechanism in the analyzed samples"), state it inside the relevant section, not as an empty heading.
