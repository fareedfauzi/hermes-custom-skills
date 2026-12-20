# Figures, Diagrams, and Code-Snippet Evidence

How to produce and embed diagrams and code snippets in reports. All commands below are validated on the Hermes host.

## What earns a figure

Three figure types carry weight in malware reports: the multi-stage execution chain, byte layouts of encrypted containers or file formats, and runtime sequence diagrams. One figure per mechanism, introduced by the preceding paragraph ("Figure N shows ..."), captioned below the image in house format: **Fig. N – Concise description.** One extra explanatory sentence per caption is allowed. Never fabricate a screenshot; a diagram generated from verified analysis is legitimate evidence, an invented screenshot is not.

## Rendering toolchain

- **Graphviz `dot`** for execution chains and byte-layout blocks. Choose the layout against the final page aspect ratio: long TB ladders and single-row LR chains both make labels unreadable after fitting. For larger chains, wrap the flow into two or more balanced ranks with `{rank=same; ...}`, use concise node text, and keep edge labels to two short lines; move detail into the narrative and caption. Byte layouts use HTML-table nodes (`shape=plaintext`, one `<TABLE>` per container); arrange multiple containers as a compact grid rather than an unconditional vertical stack, and color-code key material vs structural fields vs ciphertext. Render at 150–180 DPI: `dot -Tpng -Gdpi=180 in.dot -o out.png`.
- **Mermaid `mmdc`** for sequence diagrams. On the Hermes host mmdc needs a browser; write a puppeteer config pointing at the local playwright chromium and pass `-p`:

```json
{"executablePath": "/opt/security-tools/playwright-browsers/chromium-1259/chrome-linux64/chrome", "args": ["--no-sandbox", "--disable-gpu"]}
```

```bash
mmdc -i fig.mmd -o fig.png -b white --size 820 -p puppeteer.json
```

This mmdc has no `-w` flag; `--size` caps the maximum dimension, `-s` is the puppeteer scale factor. Avoid parentheses in `participant X as ...` display names.

## Print-sizing math (the part that gets skipped)

A4 usable width is ~451 pt (595.27 − 2×72). Text in a figure stays readable at ≥ 65-70% scale, so keep natural width ≤ ~9 in. Rules that fall out:

- Mermaid flowchart TB with 3-line labels runs ~0.29 aspect (too tall for one page); LR with 8+ nodes runs 7-10 aspect (text unreadable at page width). For a stage ladder, prefer a dot TB ladder sized ~6.3 × 8.6 in and give it its own PDF page.
- dot's physical size is layout-determined (px/dpi is only raster density): shrinking a figure means shorter labels and smaller fonts, not a different `-Gdpi`.
- For mmdc, constrain with `--size` so the natural width lands at ~8.5 in (e.g. `--size 820` for a wide sequence).
- Courier-8 code blocks wrap at ~92 columns to fit 451 pt.

## Embedding and layout

Embed via the image element with a width in points and no height (aspect is preserved). A full-page figure takes a page break BEFORE the image only — a break after pushes the caption onto the next page, which must not happen. Inline figures ~300-450 pt wide flow with the text.

## Code snippets

Code blocks are evidence, following the formatting guide: introduced by the preceding sentence, byte-exact, defanged except YARA string constants and decryption key material (note the exception where it applies). Prefer recovered structures (C-struct layouts with researcher-assigned field names), full extracted configurations, YARA rules, and reproduction commands keyed to sample hashes. When the report carries generated diagrams, ship their sources (dot/mermaid) in a late appendix so the report stays reproducible; a source that only restates body tables can be omitted with a one-line note.

## Verification

Visual review is primary. Render all PDF pages, use contact sheets to check document flow and page balance, then inspect every figure-, table-, and code-heavy page individually at normal reading size; a contact sheet can reveal gross layout defects but cannot prove diagram-label legibility. If labels are too small, shorten them, reduce participants/messages, or rebalance the diagram—the same figure fitted to page width remains the same apparent size at higher raster DPI.

When vision review is unavailable, confirm each figure page via `pdfplumber` `page.images` (expected pt sizes), confirm the caption regex `Fig. N –` appears on the same page as its image, render figure pages with `pdf_page_image.py` and check ink coverage (a healthy diagram page shows ~5-7% dark pixels, std ≥ 35; a blank or clipped image collapses toward zero), and run the standard text spot-checks for zero leaked markup tags.
