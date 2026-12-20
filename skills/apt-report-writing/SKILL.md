---
name: apt-report-writing
description: "Use when writing APT intel or malware research reports."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [threat-intel, report-writing, malware-analysis, apt, documentation]
---

# APT Report Writing

Produce professional APT campaign reports, malware analysis reports, researcher notes, and campaign updates in the established researcher style: first-person plural, evidence-driven, paragraph-driven technical narrative with restrained formatting, modeled on professional APT "Researcher Notes" reporting conventions.

The style guide was distilled from a confidential set of professional reference reports. Never reproduce, quote, or redistribute those reports or their campaign-specific content. Use the original illustrative examples in `references/writing-examples.md` instead.

## When to use

- Writing an APT campaign report, standalone malware analysis report, researcher notes, or campaign update from research findings, reverse-engineering notes, or telemetry.
- Editing or revising an existing threat-intelligence report for style, structure, or evidence discipline.
- Not for: marketing content, executive one-pagers, blog posts, or non-security technical documentation.

## Workflow

1. Identify the report type and investigation scope (single sample, malware family, campaign, or update to a published report).
2. Review the available research notes and analysis artifacts; build an evidence inventory (samples and hashes, observed commands, configurations, telemetry, screenshots, references).
3. Separate confirmed findings, assessments, and information gaps. Never invent telemetry, victims, capabilities, infrastructure relationships, timestamps, references, or attribution evidence.
4. Select and adapt a template from `templates/`; drop sections that lack evidence rather than padding them.
5. Write the report, loading only the references the current task needs (routing below).
6. Generate the figures the findings support — execution chains, runtime sequences and byte-layout diagrams, rendered to images and numbered into the body (`references/figures-and-diagrams.md`); code snippets carry byte-level material. Carry the diagram generation sources in a numbered appendix so the report stays reproducible.
7. Validate every technical claim against the source evidence: hashes, filenames, API names, registry keys, domains, task names.
8. Run the final editorial pass with `references/editorial-checklist.md`.

## Reference routing — load only what is needed

| Task | Load |
|---|---|
| Voice, tone, tense, sentence and paragraph style | `references/writing-style.md` |
| Section hierarchy, per-section requirements, report-type adaptation | `references/report-structure.md` |
| Presenting reverse-engineering findings as narrative | `references/technical-writing.md` |
| Evidence categories, confidence language, attribution rules | `references/confidence-language.md` |
| Tables, figures, code blocks, defanging, IOC and reference formats | `references/formatting-guide.md` |
| Producing and embedding diagrams (Graphviz/Mermaid) and code-snippet evidence | `references/figures-and-diagrams.md` |
| Report diagrams: choosing chain/sequence/layout types, rendering, print-scale | `references/figures-and-diagrams.md` |
| Final quality gate before delivery | `references/editorial-checklist.md` |
| Model passages in the preferred style (original examples) | `references/writing-examples.md` |

## Templates

- `templates/apt-campaign-report.md` — comprehensive campaign report (victimology, infrastructure, attribution); also the base for multi-part series, one part per report, each with its own Report ID and footnote links to earlier parts.
- `templates/malware-analysis-report.md` — standalone malware analysis; campaign sections only when evidenced.
- `templates/researcher-notes.md` — focused technical notes on one sample, family, or mechanism.
- `templates/campaign-update.md` — follow-up to a published report; a lightweight delta, or the full campaign structure led by what is new.

## Hard rules

1. First-person plural for research activity ("we analyzed", "our investigation"). Present tense for statically identified capabilities, past tense for observed intrusion activity.
2. Every capability claim carries its evidence category; code existing in a sample is never "observed in an intrusion".
3. Confidence levels only with a stated basis. Never attribute to a known actor based solely on shared tools, geographical targeting, programming languages, language artifacts, or common techniques.
4. Defang domains, IPs, and URLs everywhere, including inside code blocks and quoted material (`example[.]com`, `192.0.2[.]1`, `hxxps://`); the only exception is byte-exact operational material (YARA string constants, decryption inputs), kept exact with a note. Never alter hashes, file paths, registry keys, mutexes, or API names.
5. Inline monospace for filenames and paths, API and function names, registry keys, mutexes, command-line arguments, configuration fields, and hex constants.
6. Figures are numbered sequentially with captions in the form `Fig. N – description`, introduced by the preceding paragraph. Generated diagrams (execution chains, sequence flows, container layouts) that visualize findings already documented in the body are legitimate figures — build them from verified evidence and render to images; they are not fabrications. When a screenshot of specific evidence is required and does not exist, insert a clearly marked placeholder; never fabricate screenshots or reverse-engineering evidence.
7. No filler, marketing language, sensationalism, or generic AI-isms ("sophisticated threat", "ever-evolving landscape", "meticulously crafted", "Notably," paragraph openers, excessive bold or em dashes).
8. Do not invent content to populate missing sections; omit them, or state the gap explicitly where the absence is itself a finding.
9. Product detection names only when explicitly provided or verified.
10. Report ID and version lines only when provided.

## Maintaining this skill

When the user provides additional reference reports, read every one end to end — structural scans, statistics, and spot-checks are preparation, not a substitute; ask before sampling if the set is too large to read in full. Follow `references/extending-the-style-guide.md` (calibration read, parallel readers with quote contracts, quote verification, contradiction reconciliation), and fold in only conventions that are genuinely new — most samples restate what is already encoded. Never copy campaign-specific content from the samples into the skill.
