# Typography

## Families

- **Plus Jakarta Sans**: title, headings, paragraphs, tables, captions, footnotes, summaries, headers, and footers.
- **JetBrains Mono**: inline/fenced code, paths, registry keys, APIs/functions, hashes, indicators, commands, ATT&CK IDs, configuration values, technical identifiers, and compact metrics.

Bundled static weights avoid variable-font renderer differences. The PDF must embed both families; validate with `pdffonts` through `scripts/validate-report.py`. If any bundled file is missing or damaged, stop rather than substitute.

## Hierarchy

- Cover title: 26 pt / 800, compact line height.
- Cover subtitle: 12.5 pt / 400.
- Major sections: 14.5 pt / 700 with neutral rule and short amber segment.
- Subsections: 11.5 pt / 700 with a small amber marker.
- Minor headings: 10 pt / 600.
- Body: 10 pt / 400, approximately 1.55 line height.
- Tables/captions: 8.2–8.6 pt; code: 7.4–8.5 pt according to density.

Do not solve dense pages by indiscriminately shrinking type. First edit layout: remove forced breaks, shorten captions, split oversized tables, use selective landscape, or move bulky evidence to an appendix.

## Technical text

Use Markdown backticks around technical values so JetBrains Mono is applied. Long hashes and paths may wrap at safe character boundaries but must never be truncated or replaced with ellipses. Code blocks keep spacing and use restrained syntax colours on `#19262C`.
