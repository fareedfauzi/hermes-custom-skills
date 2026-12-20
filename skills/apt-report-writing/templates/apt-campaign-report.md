# Researcher Notes — {{Descriptive research title, one plain sentence}}

Report ID: {{only if provided}}

Version: {{only if provided, e.g. 1.0 (02.June.2026)}}

<!-- Comprehensive APT campaign report. Adapt per references/report-structure.md; delete any section the evidence does not support. Multi-part series: use this template per part, append "(Part N)" to the title, give each part its own Report ID, and footnote-link to earlier parts. -->

## Executive Summary

{{3–5 paragraphs: discovery context; malware/campaign overview; infection vectors; significant technical findings; observed victims (sectors/regions); objectives and attribution assessment with confidence; key uncertainties.}}

### This report in a nutshell:

- {{finding 1, single statement}}
- {{finding 2}}
- {{finding 3–5, most important first}}

## Techniques, Tactics and Procedures specific for this campaign

### Infrastructure

{{C2/holding infrastructure class — 1–3 lines; may lead the card}}

### Infection vector

{{observed entry paths, CVEs, dropper types — 1–3 lines; state "Unknown." rather than omitting the field when not established}}

### Implants

{{implant chain observed, "Unknown" where not recovered}}

### Victimology

{{sectors and countries observed}}

### Product detections

{{detection names — ONLY when provided or verified; otherwise delete this subsection}}

## Technical Details

### Background

{{how the investigation started; first observations; report scope; early attribution caveats}}

### Initial infection

{{one subsection per observed vector}}

#### {{Vector 1, e.g. Exploitation of public-facing applications}}

#### {{Vector 2, e.g. Dropper-based distribution}}

### Malware delivery and installation

{{component table (Filename | Description); drop locations; side-loading targets; install-time persistence}}

### Main implant — {{Malware family}}

{{introduction to the primary sample}}

| Field | Value |
|---|---|
| MD5 | {{hash}} |
| SHA1 | {{hash}} |
| SHA256 | {{hash}} |
| Link time | {{UTC timestamp}} |
| File type | {{PE type string}} |
| Compiler | {{compiler and version}} |
| File size | {{size}} |
| File name | {{name}} |

### Malware architecture and components

{{staged execution chain overview; subsections named after actual artifacts}}

#### {{Component / mechanism subsection}}

### Technical functionality

#### {{Descriptive subsection from the actual implementation}}

### Malware configuration

{{key settings summarized in prose; full config → Appendix II}}

### Persistence mechanism

{{each mechanism + observed commands in code blocks}}

### Post-compromise activity

{{grouped by objective; commands in code blocks; tools table when used}}

## Infrastructure

{{usage narrative + table: Domain | IP address | First seen | ASN}}

## Victims

{{observed victims; targeting pattern as assessment with confidence}}

## Attribution

{{what was checked and not found; existing evidence; designation decision; confidence + basis; caveats}}

## Conclusions

{{2–3 paragraphs: significance; designation recap; open questions; specific mitigation only if warranted}}

## Appendix I — Indicators of Compromise

Note: The indicators in this section are valid at the time of publication.

### File hashes

**{{Component role, e.g. Dropper}}**

{{UPPERCASE MD5, one per line}}

### File paths

{{paths}}

### Domains and IPs

{{defanged indicators}}

### YARA rules

{{rules in code block, when available}}

## Appendix II — Additional technical details

{{bulky material: decoder/reproduction scripts (target sample hash in a comment), C-struct/protocol representations, large tables; full configurations when not shown inline in Technical Details}}

## Appendix III — MITRE ATT&CK Mapping {{optional — only when techniques were identified}}

This table contains all the TTPs identified in the analysis of the activity described in this report.

| Tactic | Technique | Technique Name |
|---|---|---|
| {{Tactic}} | {{Txxxx}} | {{Technique name}} — {{one sentence on how it was used in this activity}} |

## References

1. ↑ {{real URL supplied by the evidence}}

[^1]: {{if using Markdown footnote syntax}}
