# Document layout

## Page system

- A4 portrait, content margins approximately 24 mm top, 18 mm sides, and 22 mm bottom.
- Page 1 is the dark cover. Standard/technical reports place a clickable contents page next. Executive briefings omit the TOC by default to remain concise.
- Running header: shortened report title at left, category at right. Footer: author at left, `Page X of Y` at right.
- Major sections use natural flow. Avoid forced page breaks except the cover, contents, and deliberate orientation changes.

## Report variants

- `report`: APT/CTI campaigns, threat hunting, researcher notes, and mixed reports.
- `technical-report`: malware, DFIR, vulnerability research, technical assessments; tighter tables and code-forward treatment.
- `executive-briefing`: short decision-oriented output, larger body emphasis, no automatic TOC. Preserve evidence qualifiers even when condensed. Validate with `validate-report.py --no-toc`, since no contents page is generated.

Adapt headings to the source. Do not manufacture Victims, Attribution, Recommendations, or other sections to satisfy a template.

## Pagination rules

- Keep headings with following content.
- Repeat table headers; keep a row together where possible.
- Keep figures, captions, callouts, and short code blocks together. Long evidence blocks may split if that is more readable than shrinking.
- Avoid a final page containing only a heading, a caption, or a few lines. Rebalance content or spacing.
- Use landscape only for an exceptionally wide technical table that cannot be redesigned without information loss. The wrapper starts a new page and returns to portrait immediately after the block; keep the introducing paragraph short and place the block at a section boundary so the preceding portrait page does not end with excessive whitespace.

## Figures and links

Introduce figures in the preceding paragraph. Number sequentially and keep concise captions immediately below. Retain source aspect ratios and make screenshots readable at normal zoom. Use real hyperlinks; PDF bookmarks come from major Markdown headings.
