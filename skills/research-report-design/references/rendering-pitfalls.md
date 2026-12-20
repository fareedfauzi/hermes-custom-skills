# Rendering pitfalls (WeasyPrint pipeline)

Distilled rules from building and validating the render pipeline. Apply when editing templates, CSS, scripts, or debugging a generated PDF.

## Template substitution and HTML comments

- Never put `{{placeholder}}` tokens inside a template HTML comment. `render-report.py` substitutes tokens across the whole template; CSS inlined into a comment region escapes the comment and the comment body renders as duplicated document pages. Keep comments placeholder-free and let the renderer strip `<!-- ... -->` from templates before substitution.
- Symptom to recognise: page count roughly doubles and template comment text appears in the document body. Inspect the template comments or the generated HTML.

## Charts: print-native HTML/CSS, not SVG

- WeasyPrint renders SVG `<text>` at wrong scale and silently falls back to DejaVu Sans; label boxes overflow the page. Use print-native HTML/CSS bar charts (table rows with inline `style="width:N%"` bars) — deterministic, correctly wrapped, and font-embedded.
- The validator fails the build when `pdffonts` lists any family other than Plus Jakarta Sans / JetBrains Mono; that is the safety net for silent fallback. Do not relax it to accept fallback families.

## Running header/footer strings

- `string-set` on a deeply nested span inside an absolutely positioned cover did not propagate to `@page` margin boxes; the footer rendered `Findings and Author:` with no name.
- Set `string-set: author attr(data-author)` on the `.content` section and pass `data-author` from all three content templates. Verify by `pdftotext -layout` that every content page carries the author and a correct `Page X of Y` sequence.

## Pagination traps

- A short references block can leave a lone final page. Two-column references (`column-count: 2`) fixes it. The validator's near-empty threshold is 0.7% ink at 50 dpi; read per-page `ink_ratio` from `results.json` when tweaking spacing.
- Wide tables: prefer semantic consolidation or the landscape wrapper; never shrink body type below ~8 pt to keep portrait.

## Right-margin ink bleed from wide/long-value tables

- Symptom: `validate-report.py` reports `page N: ink bleeding into right margin band` (visual check fails even though geometry, fonts, structure and text integrity pass). `pdftotext -f N -l N report.pdf -` identifies the offending table.
- Mechanism: WeasyPrint's automatic table layout never shrinks a column below the minimum content width of its longest unbreakable token. Many-column tables and cells containing full 64-char hashes, backticked IDs/code spans, long Windows paths or long URLs therefore push past the page content box; the table is wider than the page even when rows are few.
- Fix in the Markdown source before re-rendering: reduce the table to 2–4 columns; combine status/confidence/TLP fields into one column; move long hashes/IDs into a two-column table, bullet list, or JSON/source-ledger reference; remove backticks around long unbroken values in cells. Use landscape only for genuinely wide evidence, not as a blanket fix.
- Re-render and re-run the validator; require overall PASS. Do not suppress or relax the visual margin check.

## Validator behaviour worth knowing

- `check_text_integrity` strips `http(s)://` URLs before filesystem-path extraction (a URL path was mistaken for a file path). Keep that exclusion when editing the regex.
- Executive briefings omit the TOC by design: validate with `--no-toc` (relaxes only the internal-link count check).
- A PDF that parses can still have text boxes outside page bounds. Run `pdftohtml -xml -hidden -nodrm` and assert every `<text>` box stays within page width/height; the validator's margin-band ink check is a coarse complement.

## Dependencies and fonts

- Runtime libraries: Python `markdown`, `pygments` (codehilite), `weasyprint`, `pypdf`, `Pillow`, plus poppler-utils (`pdffonts`, `pdftoppm`, `pdftotext`, `pdfinfo`, `pdftohtml`). If a Python package is missing in the active venv, install with `pip3 install --target "$(python3 -c 'import sysconfig;print(sysconfig.get_paths()["purelib"])')" weasyprint pypdf` — works when the venv has no pip and system pip is PEP 668 externally-managed.
- Bundled static weights were instanced from the variable fonts with fontTools `varLib.instancer` (wght 400/600/700/800 for Plus Jakarta Sans, 400/700 for JetBrains Mono). If you switch the CSS to the variable files, re-test metrics and embedding.
