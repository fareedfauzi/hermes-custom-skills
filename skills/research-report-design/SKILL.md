---
name: research-report-design
description: "Use when converting Markdown research into publication PDFs."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [pdf, reports, cybersecurity, design, markdown, weasyprint]
---

# Research Report Design

Convert completed Markdown research into publication-quality, searchable PDF without changing its findings. Supports APT intelligence, malware analysis, DFIR, CTI, vulnerability research, threat hunting, researcher notes, technical assessments, and executive intelligence briefings.

## Required workflow

1. Preserve the input Markdown as the editable source. Inventory its title, report type, classification, author/date, verified numeric findings, sections, tables, figures, links, callouts, and technical values.
2. Load only the references needed:
   - always: `references/design-system.md`, `references/document-layout.md`, `references/quality-checklist.md`;
   - typography/code: `references/typography.md`;
   - complex or wide tables: `references/table-formatting.md`;
   - charts/diagrams: `references/visualisation-guide.md`;
   - editing templates, stylesheets or scripts, or debugging a render: `references/rendering-pitfalls.md`.
3. Select `report`, `technical-report`, or `executive-briefing`. Do not force campaign-only sections or invent content, metrics, logos, organisations, classifications, or findings.
4. Add a top-level fenced `report-meta` JSON block when the source lacks cover metadata. Metric cards are optional: use three or four only when the values are verified and meaningful.
5. Render with:

```bash
python scripts/render-report.py input.md -o report.pdf --type technical-report --html report.html
```

6. Validate every delivery candidate:

```bash
python scripts/validate-report.py --pdf report.pdf --source input.md \
  --render-dir validation/pages --json validation/results.json
```

7. Inspect every rasterised page at normal reading size. Use contact sheets to check document-wide flow, then inspect every figure-, table-, and code-heavy page individually; contact sheets alone cannot establish label legibility. Correct clipped content, unreadable visuals, awkward splits, or nearly empty pages by redesigning the source layout, shortening labels, or splitting evidence blocks—not by merely increasing raster DPI. Re-render and revalidate; successful generation alone is not acceptance.

## Source conventions

- First H1 becomes the cover title.
- Optional metadata:

````markdown
```report-meta
{"subtitle":"...","category":"Malware Analysis","date":"18 December 2026","classification":"TLP:AMBER","author":"Fareed","notice":"...","stats":[{"label":"Samples analyzed","value":"6"}]}
```
````

- Labelled blockquotes become restrained callouts: `**Key finding:**`, `**Critical observation:**`, `**Analytical assessment:**`, `**Important limitation:**`, `**Evidence boundary:**`, `**Detection consideration:**`, or `**Handling notice:**`.
- A fenced `chart` JSON block creates a directly labelled bar chart; see `references/visualisation-guide.md`.
- Wrap an exceptionally wide table in `<!--landscape-start-->` and `<!--landscape-end-->` only when portrait layout cannot preserve readability.
- Images whose alt text begins `Fig.` or `Figure` receive figure treatment and a caption.

## Hard rules

- Default author is **Fareed**. Never add customer names, employer branding, or logos unless explicitly supplied.
- Plus Jakarta Sans and JetBrains Mono must be embedded; never silently substitute fonts. Bundled static weights and OFL licences are under `assets/fonts/`.
- Preserve hashes, indicators, paths, dates, timestamps, classifications, confidence language, source links, and analytical qualifications exactly.
- Use the supplied palette and amber sparingly. No gradients, shadows, decorative icons, generic hacker imagery, or invented screenshots/data.
- Keep the narrative paragraph-driven. Tables, cards, charts, and callouts must clarify evidence rather than decorate it.
- Do not deliver until `validate-report.py` passes and every rendered page has been visually reviewed.
- Charts are print-native HTML/CSS bars, never SVG `<text>` (WeasyPrint renders SVG text with fallback metrics and overflow). Never place `{{placeholder}}` tokens inside template HTML comments; the renderer strips comments before substitution. Validate executive briefings with `--no-toc`.
