# Visualisations

Create a chart only from supplied, verified data. Prefer directly labelled values and simple comparisons; avoid legends when direct labels work.

## Markdown chart block

````markdown
```chart
{"title":"Confirmed events by phase","caption":"Fig. 1 – Confirmed activity recorded during the exercise.","unit":"events","data":[{"label":"Delivery","value":8},{"label":"Execution","value":5,"accent":true},{"label":"Persistence","value":2}]}
```
````

The renderer produces deterministic print-native HTML/CSS horizontal bars: charcoal by default and amber only for a meaningful highlighted series. State units explicitly. Do not mix attempted, estimated, detected, and confirmed values without labelling those categories in the source.

## Appropriate visual forms

- Horizontal bars: victimology, regions, families, ATT&CK coverage, investigation coverage.
- Timeline: campaign or incident progression with exact timestamps and evidence IDs.
- Architecture/process diagram: components and verified flows only.
- Matrix: targeting or evidence coverage when comparison matters more than magnitude.

Do not fabricate maps, screenshots, scales, or decorative architecture. If evidence imagery is unavailable, use a clearly marked placeholder in the Markdown, not a synthetic screenshot.

## Figure handling

Use `![Fig. N – Caption](path)` for evidence images. Paths are resolved relative to the Markdown source directory and embedded as file URIs; a missing image logs a warning and falls back to its alt text. Retain resolution/aspect ratio, ensure text is readable at normal zoom, and place large screenshots on their own page only when necessary. Every visual must have a narrative introduction and a concise evidence-focused caption.

Design diagrams for their final printed size before rendering. Raising PNG DPI sharpens pixels but does not enlarge labels after the image is fitted to the page. Shorten edge labels, reduce sequence participants/messages, and wrap long chains into balanced rows or columns; arrange several byte-layout tables as a compact grid instead of a tall stack. Review each figure page individually at normal reading size after the whole-document contact-sheet pass.
