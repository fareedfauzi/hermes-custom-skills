# Quality checklist

A PDF is deliverable only after the automated validator passes and every rasterised page is reviewed.

## Content integrity

- [ ] Markdown remains the editable source; design edits did not change findings.
- [ ] Hashes, paths, indicators, dates/times, classifications, confidence language, attribution limits, references, and evidence IDs match the source.
- [ ] No organisation, logo, classification, metric, screenshot, or finding was invented.
- [ ] Cover metrics are verified, meaningful, and limited to three or four—or absent.

## Typography and layout

- [ ] Plus Jakarta Sans and JetBrains Mono are embedded; no fallback family appeared (validator fails on any unexpected family).
- [ ] A4 cover/content pages, sequential numbering, running headers/footers, correct author/date/category (footer carries author and `Page X of Y` on every content page).
- [ ] Contents links work and major sections appear as PDF bookmarks.
- [ ] Headings are not orphaned; no nearly empty continuation pages (validator flags content pages under 0.7% ink).
- [ ] No clipped/overlapping text, margin overflow, unreadably small code, or awkward figure/table split.
- [ ] Table headers repeat; values wrap without truncation; landscape is used only where necessary.

## Visual inspection

- [ ] Render every page with `validate-report.py --render-dir ...`.
- [ ] Review cover, contents, first/last content pages, then every evidence-heavy page at normal size.
- [ ] Check code syntax colours, callout semantics, chart labels/scales/units, figure resolution/captions, appendices, and page balance.
- [ ] Open the PDF successfully and extract searchable text.
- [ ] Text boxes stay inside page bounds (`pdftohtml -xml -hidden -nodrm` box check); no box with negative or out-of-page coordinates.

## Links and deliverables

- [ ] Test internal TOC links, representative external hyperlinks, and source references.
- [ ] Deliver the clean Markdown plus validated PDF; include self-contained HTML only when requested.
- [ ] Preserve the validation JSON and rendered page set with the build artifacts.
