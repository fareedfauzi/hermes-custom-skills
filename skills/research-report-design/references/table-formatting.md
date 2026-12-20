# Table formatting

## Default treatment

- Dark `#19262C` header, white semibold text, top-aligned cells.
- White/light-grey alternating rows, neutral bottom rules, no boxy grid.
- Repeated header on continuation pages and enough cell padding for scanning.
- Use Plus Jakarta Sans for explanatory text and Markdown inline code for technical values that require JetBrains Mono.

## Content integrity

- Never truncate hashes, paths, indicators, commands, timestamps, evidence IDs, or reference locators.
- Keep one evidence record per row. Do not merge semantically different findings to save vertical space.
- Set unknown values explicitly only when the source does so; do not infer missing cells.
- Preserve source ordering where it communicates chronology or execution flow.

## Wide tables

Try these in order:

1. shorten explanatory labels without changing meaning;
2. consolidate related descriptive fields into a logical narrative column;
3. allow safe wrapping in values;
4. split one matrix into two semantically complete tables;
5. use the landscape wrapper for genuinely wide evidence.

Portrait tables should target 2–4 columns at full content width. WeasyPrint's automatic table layout derives a column's minimum width from its longest unbreakable token, so a 6-column table or a single cell holding a backticked full SHA-256, long path, or long evidence ID overflows the content box and fails the validator with right-margin ink bleed even when the text looks short at a glance. Remove code spans from long table-cell identifiers, move full hashes/IDs to a two-column table or bullet list with the value in its own column, and keep long technical values in JSON/source ledgers rather than squeezing them into a multi-column cell. Never reduce technical content below normal readability just to retain portrait orientation.
