#!/usr/bin/env python3
"""render-report.py — deterministic Markdown -> styled PDF renderer.

Part of the research-report-design skill. Converts a Markdown research
report into a publication-quality PDF with the skill's design system
(dark cover, amber accents, Plus Jakarta Sans + JetBrains Mono, A4 paged
layout, clickable TOC, PDF bookmarks, running headers/footers).

Usage:
  render-report.py INPUT.md [-o OUTPUT.pdf] [--type report|executive-briefing|technical-report]
      [--title T] [--subtitle S] [--category C] [--date D] [--classification CL]
      [--author A] [--notice N] [--stat "LABEL=VALUE"]... [--html OUT.html] [--no-toc]

Optional front matter: a fenced ```report-meta block at the top of the
Markdown file with JSON keys: title, subtitle, category, date,
classification, author, notice, report_type, stats (list of {label, value}).
CLI flags override front matter.

Conventions supported in the Markdown source:
  - First H1 becomes the cover title and is removed from the body.
  - Blockquotes whose first line starts with "**Type:**" become callouts.
    Types: Key finding, Critical observation, Analytical assessment,
    Important limitation, Evidence boundary, Detection consideration,
    Handling notice.
  - A fenced ```chart block containing JSON
    {"title", "caption", "unit", "data": [{"label", "value", "accent"?}]}
    renders a horizontal bar chart figure (values labelled directly).
  - An image whose alt text starts with "Fig." becomes a figure with caption.
  - "<!--landscape-start-->" ... "<!--landscape-end-->" wraps content
    (typically one wide table) on landscape pages.
"""
import argparse
import base64
import html as html_mod
import json
import os
import re
import sys

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CALLOUT_TYPES = {
    "key finding": "callout",
    "critical observation": "callout",
    "analytical assessment": "callout",
    "important limitation": "callout callout-neutral",
    "evidence boundary": "callout callout-neutral",
    "detection consideration": "callout",
    "handling notice": "callout",
}


def fail(msg):
    print(f"render-report: error: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_front_matter(raw):
    """Extract and strip a ```report-meta JSON block from the raw markdown."""
    m = re.search(r"```report-meta\s*\n(.*?)\n```", raw, re.S)
    if not m:
        return raw, {}
    try:
        meta = json.loads(m.group(1))
        if not isinstance(meta, dict):
            raise ValueError("front matter must be a JSON object")
    except Exception as e:
        fail(f"invalid report-meta block: {e}")
    return raw.replace(m.group(0) + "\n", "", 1), meta


def extract_charts(raw):
    """Replace ```chart blocks with placeholder tokens; return (md, charts)."""
    charts = []

    def repl(m):
        try:
            c = json.loads(m.group(1))
            assert isinstance(c.get("data"), list) and c["data"], "chart needs data"
            for d in c["data"]:
                assert "label" in d and "value" in d, "each datum needs label and value"
                c.setdefault("accent_idx", None)
        except Exception as e:
            fail(f"invalid chart block: {e}")
        idx = len(charts)
        charts.append(c)
        return f"\n<!--CHART{idx}-->\n"

    raw = re.sub(r"```chart\s*\n(.*?)\n```", repl, raw, flags=re.S)
    return raw, charts


def html_bar_chart(chart):
    """Deterministic print-native horizontal bars with direct labels."""
    data = chart["data"]
    unit = chart.get("unit", "")
    vmax = max(float(d["value"]) for d in data)
    parts = ['<div class="chart-block">']
    if chart.get("title"):
        parts.append(f'<div class="chart-title">{html_mod.escape(chart["title"])}</div>')
    parts.append('<table class="bar-chart"><tbody>')
    for d in data:
        width = max(1.0, 100.0 * float(d["value"]) / vmax) if vmax else 1.0
        cls = "bar-fill bar-accent" if d.get("accent") else "bar-fill"
        parts.append(
            '<tr>'
            f'<td class="bar-label">{html_mod.escape(str(d["label"]))}</td>'
            f'<td class="bar-track"><div class="{cls}" style="width:{width:.2f}%"></div></td>'
            f'<td class="bar-value">{html_mod.escape(str(d["value"]))} {html_mod.escape(unit)}</td>'
            '</tr>'
        )
    parts.append('</tbody></table></div>')
    return "".join(parts)


def resolve_image_sources(body_html, md_dir):
    """Rewrite relative <img src> to file URIs against the Markdown directory."""
    import pathlib

    def repl(m):
        src = m.group(1)
        if re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//)", src):
            return m.group(0)
        path = src if os.path.isabs(src) else os.path.join(md_dir, src)
        if not os.path.isfile(path):
            print(f"render-report: warning: image not found: {path}", file=sys.stderr)
            return m.group(0)
        return f'src="{pathlib.Path(path).resolve().as_uri()}"'

    return re.sub(r'src="([^"]+)"', repl, body_html)


def postprocess_html(body_html, charts):
    """Callouts, code panels, figures, landscape wrappers, chart injection."""
    # --- fenced/codehilite panels ---
    def wrap_pre(m):
        block = m.group(0)
        lang = ""
        lm = re.search(r'class="[^"]*language-([\w+-]+)', block)
        if lm:
            lang = lm.group(1)
        label = f'<div class="lang">{html_mod.escape(lang)}</div>' if lang else ""
        return f'<div class="codeblock">{label}{block}</div>'

    body_html = re.sub(
        r'(?:(?P<ch><div class="codehilite">)?<pre>(?:(?!</pre>).)*?</pre>(?:(?P=ch))?)|<div class="codehilite"><pre>.*?</pre></div>',
        lambda m: wrap_pre(m),
        body_html,
        flags=re.S,
    )
    # --- callouts from labelled blockquotes ---
    quote_re = re.compile(r"<blockquote>\s*<p><strong>([^<]+):</strong>(.*?)</p>(.*?)</blockquote>", re.S | re.I)

    def callout(m):
        kind = m.group(1).strip().lower()
        if kind not in CALLOUT_TYPES:
            return m.group(0)
        cls = CALLOUT_TYPES[kind]
        label = html_mod.escape(m.group(1).strip())
        rest = m.group(2) + m.group(3)
        return (
            f'<blockquote class="{cls}"><span class="callout-label">{label}</span>'
            f"<p>{rest.strip()}</p></blockquote>"
        )

    body_html = quote_re.sub(callout, body_html)
    # --- images with Fig. alt text become figures ---
    fig_re = re.compile(r'<p><img alt="((?:Fig|Figure)[^"]*)"([^>]*)></p>')
    body_html = fig_re.sub(
        lambda m: f'<figure><img alt="{m.group(1)}"{m.group(2)}><figcaption><strong>{m.group(1)}</strong></figcaption></figure>',
        body_html,
    )
    # --- landscape wrappers ---
    body_html = re.sub(
        r"<!--\s*landscape-start\s*-->(.*?)<!--\s*landscape-end\s*-->",
        lambda m: f'<div class="content-landscape">{m.group(1)}</div>',
        body_html,
        flags=re.S,
    )
    # --- inject charts ---
    for i, c in enumerate(charts):
        fig = f'<figure class="chart">{html_bar_chart(c)}'
        if c.get("caption"):
            fig += f'<figcaption><strong>{html_mod.escape(c["caption"])}</strong></figcaption>'
        fig += "</figure>"
        body_html = body_html.replace(f"<!--CHART{i}-->", fig)
    return body_html


def build_cover(meta):
    tpl = open(os.path.join(SKILL_ROOT, "templates", "cover-page.html")).read()
    classification = meta.get("classification") or ""
    chip = (
        f'<div class="cover-classification">{html_mod.escape(classification)}</div>'
        if classification
        else ""
    )
    subtitle = (
        f'<p class="cover-subtitle">{html_mod.escape(meta["subtitle"])}</p>'
        if meta.get("subtitle")
        else ""
    )
    stats_html = ""
    stats = meta.get("stats") or []
    if stats:
        if len(stats) > 4:
            print("render-report: warning: more than 4 stats supplied; using the first 4", file=sys.stderr)
            stats = stats[:4]
        cards = "".join(
            f'<div class="stat-card"><div class="stat-value">{html_mod.escape(str(s["value"]))}'
            f'</div><div class="stat-label">{html_mod.escape(str(s["label"]))}</div></div>'
            for s in stats
        )
        stats_html = f'<div class="cover-stats">{cards}</div>'
    notice = (
        f'<div class="cover-notice">{html_mod.escape(meta["notice"])}</div>'
        if meta.get("notice")
        else ""
    )
    tpl = tpl.replace("{{category}}", html_mod.escape(meta.get("category") or "Research Report"))
    tpl = tpl.replace("{{classification_chip}}", chip)
    tpl = tpl.replace("{{title}}", html_mod.escape(meta["title"]))
    tpl = tpl.replace("{{subtitle_html}}", subtitle)
    tpl = tpl.replace("{{stats_html}}", stats_html)
    tpl = tpl.replace("{{author}}", html_mod.escape(meta.get("author") or "Fareed"))
    tpl = tpl.replace("{{date}}", html_mod.escape(meta.get("date") or ""))
    tpl = tpl.replace("{{notice_html}}", notice)
    return tpl


def embed_fonts_data_uri():
    css = ""
    fonts = [
        ("PlusJakartaSans-Regular.ttf", "Plus Jakarta Sans", 400),
        ("PlusJakartaSans-SemiBold.ttf", "Plus Jakarta Sans", 600),
        ("PlusJakartaSans-Bold.ttf", "Plus Jakarta Sans", 700),
        ("PlusJakartaSans-ExtraBold.ttf", "Plus Jakarta Sans", 800),
        ("JetBrainsMono-Regular.ttf", "JetBrains Mono", 400),
        ("JetBrainsMono-Bold.ttf", "JetBrains Mono", 700),
    ]
    for fname, fam, w in fonts:
        p = os.path.join(SKILL_ROOT, "assets", "fonts", fname)
        b64 = base64.b64encode(open(p, "rb").read()).decode()
        css += (
            f'@font-face {{ font-family: "{fam}"; font-weight: {w}; '
            f'src: url(data:font/ttf;base64,{b64}) format("truetype"); }}\n'
        )
    return css


def main():
    ap = argparse.ArgumentParser(description="Render a Markdown research report to styled PDF")
    ap.add_argument("input")
    ap.add_argument("-o", "--output")
    ap.add_argument("--type", default="report", choices=["report", "executive-briefing", "technical-report"])
    ap.add_argument("--title")
    ap.add_argument("--subtitle")
    ap.add_argument("--category")
    ap.add_argument("--date")
    ap.add_argument("--classification", default="")
    ap.add_argument("--author", default="Fareed")
    ap.add_argument("--notice", default="")
    ap.add_argument("--stat", action="append", default=[], metavar="LABEL=VALUE")
    ap.add_argument("--html", dest="html_out", help="also write a self-contained HTML version")
    ap.add_argument("--no-toc", action="store_true")
    args = ap.parse_args()

    if not os.path.isfile(args.input):
        fail(f"input not found: {args.input}")
    raw = open(args.input, encoding="utf-8").read()
    raw, meta = parse_front_matter(raw)
    raw, charts = extract_charts(raw)

    # CLI overrides front matter
    if args.title:
        meta["title"] = args.title
    if args.subtitle:
        meta["subtitle"] = args.subtitle
    if args.category:
        meta["category"] = args.category
    if args.date:
        meta["date"] = args.date
    if args.classification:
        meta["classification"] = args.classification
    if args.notice:
        meta["notice"] = args.notice
    if args.stat:
        meta["stats"] = []
        for s in args.stat:
            if "=" not in s:
                fail(f'--stat expects LABEL=VALUE, got {s!r}')
            label, value = s.split("=", 1)
            meta["stats"].append({"label": label.strip(), "value": value.strip()})
    if not args.author:
        meta.setdefault("author", "Fareed")
    else:
        meta["author"] = args.author
    if args.type != "report":
        meta["report_type"] = args.type

    # First H1 becomes the cover title if none supplied yet
    h1 = re.match(r"\s*#\s+(.+)", raw)
    if h1:
        line = h1.group(0).strip()
        raw = raw.replace(line, "", 1).lstrip("\n")
        meta.setdefault("title", h1.group(1).strip())
    if not meta.get("title"):
        fail("no title: provide an H1 in the Markdown or --title")

    import markdown

    md = markdown.Markdown(
        extensions=["tables", "fenced_code", "toc", "codehilite"],
        extension_configs={
            "toc": {"toc_depth": "2-3", "anchorlink": False},
            "codehilite": {"guess_lang": False, "noclasses": False},
        },
    )
    body = md.convert(raw)
    body = resolve_image_sources(body, os.path.dirname(os.path.abspath(args.input)))
    body = postprocess_html(body, charts)

    css = open(os.path.join(SKILL_ROOT, "assets", "report.css")).read()
    cover = build_cover(meta)

    toc_html = ""
    if not args.no_toc and args.type != "executive-briefing":
        toc_html = md.toc
        toc_html = re.sub(r'<span class="toctitle">.*?</span>', "", toc_html, flags=re.S)

    tmpl_name = {
        "report": "report-template.html",
        "executive-briefing": "executive-briefing.html",
        "technical-report": "technical-report.html",
    }[args.type]
    tpl = open(os.path.join(SKILL_ROOT, "templates", tmpl_name)).read()
    tpl = re.sub(r"<!--.*?-->", "", tpl, flags=re.S)
    variant = "" if args.type == "report" else ""
    out_html = (
        tpl.replace("{{css}}", css)
        .replace("{{cover}}", cover)
        .replace("{{toc}}", toc_html)
        .replace("{{body}}", body)
        .replace("{{title}}", html_mod.escape(meta["title"]))
        .replace("{{author}}", html_mod.escape(meta.get("author") or "Fareed"))
        .replace("{{variant_class}}", variant)
    )

    if args.html_out:
        html_css = css + "\n" + embed_fonts_data_uri()
        standalone = out_html.replace(css, html_css)
        with open(args.html_out, "w", encoding="utf-8") as f:
            f.write(standalone)

    out_pdf = args.output or os.path.splitext(args.input)[0] + ".pdf"
    import weasyprint

    doc = weasyprint.HTML(string=out_html, base_url=SKILL_ROOT + os.sep).render()
    doc.metadata.title = meta["title"]
    doc.metadata.authors = [meta.get("author") or "Fareed"]
    doc.write_pdf(out_pdf)

    size = os.path.getsize(out_pdf)
    print(f"rendered {out_pdf} ({size} bytes, {len(doc.pages)} pages)")
    if args.html_out:
        print(f"html version {args.html_out}")


if __name__ == "__main__":
    main()
