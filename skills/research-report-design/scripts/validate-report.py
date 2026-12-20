#!/usr/bin/env python3
"""validate-report.py — automated quality gate for rendered report PDFs.

Implements the pre-delivery checks of the research-report-design skill:
  1. Both font families embedded (Plus Jakarta Sans, JetBrains Mono).
  2. Page geometry and count sane (A4).
  3. PDF bookmarks present; internal (GoTo) link annotations present.
  4. Technical values from the Markdown source survive into the PDF text
     (hashes, IPs, defanged indicators, long paths).
  5. Visual page inspection via rasterised pages:
     - cover dominant colour matches the design token #111B20;
     - near-empty continuation pages flagged;
     - ink bleeding into the outer left/right margin bands flagged.
  6. Full-text searchability (pdftotext extraction succeeds).

Exit code 0 = all checks pass; 1 = failures listed. Use --json to emit a
machine-readable summary.

Usage:
  validate-report.py --pdf REPORT.pdf --source SOURCE.md [--render-dir DIR] [--json FILE]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

COVER_TOKEN = (0x11, 0x1B, 0x20)
NEAR_EMPTY_INK = 0.007          # <0.7% ink on a content page is suspicious
MARGIN_BAND_FRACTION = 0.030    # outer 3% left/right bands must stay clean
MARGIN_BAND_INK = 0.0025       # ...allowing <0.25% ink (paper/AA noise)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def check_fonts(pdf):
    r = run(["pdffonts", pdf])
    if r.returncode != 0:
        return False, ["pdffonts failed: " + r.stderr.strip()]
    lines = r.stdout.splitlines()[2:]
    problems, seen = [], {"jakarta": 0, "jetbrains": 0}
    not_embedded = []
    unexpected = []
    for ln in lines:
        name = ln.split()[0] if ln.split() else ""
        emb = re.search(r"\s(yes|no)\s+(yes|no)\s+(yes|no)\s+\d+\s+\d+$", ln)
        is_jakarta = "Plus-Jakarta-Sans" in name
        is_jetbrains = "JetBrains-Mono" in name
        if is_jakarta:
            seen["jakarta"] += 1
        if is_jetbrains:
            seen["jetbrains"] += 1
        if name and not (is_jakarta or is_jetbrains):
            unexpected.append(name)
        if emb and emb.group(1) == "no":
            not_embedded.append(name)
    if seen["jakarta"] == 0:
        problems.append("Plus Jakarta Sans not embedded/used")
    if seen["jetbrains"] == 0:
        problems.append("JetBrains Mono not embedded/used")
    problems += [f"font not embedded: {n}" for n in not_embedded]
    problems += [f"unexpected fallback font: {n}" for n in unexpected]
    return (not problems), problems


def check_geometry(pdf):
    r = run(["pdfinfo", pdf])
    if r.returncode != 0:
        return False, ["pdfinfo failed"]
    pages = int(re.search(r"Pages:\s+(\d+)", r.stdout).group(1))
    size = re.search(r"Page size:\s+([\d.]+) x ([\d.]+)", r.stdout)
    problems = []
    if pages < 3:
        problems.append(f"only {pages} pages")
    if size:
        w, h = float(size.group(1)), float(size.group(2))
        if not (560 <= w <= 600 and 820 <= h <= 860 or 560 <= h <= 600 and 820 <= w <= 860):
            problems.append(f"unexpected page size {w}x{h} (expected A4)")
    return (not problems), problems or [f"pages={pages}"]


def check_structure(pdf, expect_toc=True):
    from pypdf import PdfReader

    problems, info = [], {}
    reader = PdfReader(pdf)
    try:
        outline = reader.outline
        flat = []
        stack = list(outline) if outline else []
        while stack:
            item = stack.pop(0)
            if isinstance(item, list):
                stack = list(item) + stack
            else:
                flat.append(item)
        info["bookmarks"] = len(flat)
        if len(flat) < 3:
            problems.append(f"too few PDF bookmarks ({len(flat)})")
    except Exception as e:
        problems.append(f"bookmark check failed: {e}")
    links = 0
    external_links = 0
    for page in reader.pages:
        for a in (page.get("/Annots") or []):
            obj = a.get_object()
            if obj.get("/Subtype") == "/Link":
                links += 1
                action = obj.get("/A")
                if action and action.get("/URI"):
                    external_links += 1
    info["link_annotations"] = links
    info["external_links"] = external_links
    if expect_toc and links < 3:
        problems.append(f"too few link annotations ({links}) — TOC not clickable?")
    return (not problems), problems, info


def value_present(value_nospace, pdf_nospace, max_pieces=6):
    """True if the value is fully covered by <= max_pieces contiguous pieces.

    Table cells wrap across lines, and pdftotext reading order interleaves
    columns, so a wrapped value can appear as a few contiguous fragments in
    the extracted stream. Every character must still be accounted for in
    order; a clipped or truncated value leaves an unconsumable tail.
    """
    i, pieces, n = 0, 0, len(value_nospace)
    while i < n:
        L = n - i
        found = 0
        while L >= 1:
            if value_nospace[i:i + L] in pdf_nospace:
                found = L
                break
            L -= 1
        if found == 0:
            return False
        i += found
        pieces += 1
        if pieces > max_pieces:
            return False
    return True


def check_text_integrity(pdf, source):
    tx = run(["pdftotext", pdf, "-"])
    if tx.returncode != 0 or len(tx.stdout) < 200:
        return False, ["pdftotext extraction failed or nearly empty"], {}
    pdf_text = re.sub(r"\s+", " ", tx.stdout)
    md = re.sub(r"\s+", " ", open(source, encoding="utf-8").read())
    patterns = {
        "hex>=12": r"\b[0-9A-Fa-f]{12,64}\b",
        "ipv4": r"\b\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}(?:\[\.\]|\.)\d{1,3}\b",
        "paths": r"(?:[A-Za-z]:\\|(?<![:/])/)[\w\-./\\]{6,}",
        "domains": r"\b[\w\-]+\[\.\][\w\-]+(?:\[\.\][\w\-]+)*\b",
    }
    missing = []
    counts = {}
    pdf_text_nospace = re.sub(r"\s+", "", tx.stdout)
    md_without_web_urls = re.sub(r"https?://[^\s)]+", "", md)
    for name, pat in patterns.items():
        search_text = md_without_web_urls if name == "paths" else md
        vals = set(m.group(0) for m in re.finditer(pat, search_text))
        counts[name] = len(vals)
        for v in list(vals)[:200]:
            v_ns = re.sub(r"\s+", "", v)
            if v in pdf_text or v_ns in pdf_text_nospace or value_present(v_ns, pdf_text_nospace):
                continue
            missing.append(f"{name}: {v[:60]}")
    problems = missing[:25]
    return (not problems), [f"source value missing from PDF text: {m}" for m in problems], counts


def check_visual(pdf, render_dir):
    """Rasterise every page and inspect colour/ink distribution."""
    from PIL import Image

    problems, info = [], {"pages": {}}
    prefix = os.path.join(render_dir, "pg")
    r = run(["pdftoppm", "-png", "-r", "50", pdf, prefix])
    if r.returncode != 0:
        return False, ["pdftoppm failed"], info
    files = sorted(f for f in os.listdir(render_dir) if f.startswith("pg") and f.endswith(".png"))
    for i, fname in enumerate(files):
        im = Image.open(os.path.join(render_dir, fname)).convert("RGB")
        w, h = im.size
        px = im.load()
        # sample grid for speed
        ink = 0
        total = 0
        left_ink = right_ink = 0
        band = max(1, int(w * MARGIN_BAND_FRACTION))
        for y in range(0, h, 2):
            for x in range(0, w, 2):
                r_, g_, b_ = px[x, y]
                total += 1
                is_ink = (r_ + g_ + b_) < 700
                if is_ink:
                    ink += 1
                    if x < band:
                        left_ink += 1
                    elif x >= w - band:
                        right_ink += 1
        ink_ratio = ink / total
        page_info = {"ink_ratio": round(ink_ratio, 4)}
        if i == 0:
            # cover: dominant colour must match #111B20
            small = im.resize((40, 56))
            from collections import Counter

            dom = Counter(small.get_flattened_data()).most_common(1)[0][0]
            page_info["dominant"] = "#%02X%02X%02X" % dom
            if any(abs(dom[j] - COVER_TOKEN[j]) > 14 for j in range(3)):
                problems.append(f"cover dominant colour {page_info['dominant']} != #111B20")
        else:
            if ink_ratio < NEAR_EMPTY_INK:
                problems.append(f"page {i + 1}: nearly empty (ink {ink_ratio:.4f})")
            if left_ink / total > MARGIN_BAND_INK:
                problems.append(f"page {i + 1}: ink bleeding into left margin band")
            if right_ink / total > MARGIN_BAND_INK:
                problems.append(f"page {i + 1}: ink bleeding into right margin band")
        info["pages"][i + 1] = page_info
    return (not problems), problems, info


def main():
    ap = argparse.ArgumentParser(description="Validate a rendered report PDF")
    ap.add_argument("--pdf", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--render-dir")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--no-toc", action="store_true",
                    help="executive briefing: no contents page or internal TOC links expected")
    args = ap.parse_args()

    if not os.path.isfile(args.pdf):
        sys.exit(f"validate-report: pdf not found: {args.pdf}")
    results = {}

    ok, problems = check_fonts(args.pdf)
    results["fonts_embedded"] = {"ok": ok, "problems": problems}

    ok, problems = check_geometry(args.pdf)
    results["geometry"] = {"ok": ok, "problems": problems}

    ok, problems, info = check_structure(args.pdf, expect_toc=not args.no_toc)
    results["structure"] = {"ok": ok, "problems": problems, **info}

    ok, problems, counts = check_text_integrity(args.pdf, args.source)
    results["text_integrity"] = {"ok": ok, "problems": problems, "source_value_counts": counts}

    render_dir = args.render_dir or tempfile.mkdtemp(prefix="rrd-validate-")
    os.makedirs(render_dir, exist_ok=True)
    ok, problems, info = check_visual(args.pdf, render_dir)
    results["visual"] = {"ok": ok, "problems": problems,
                         "page_count": len(info.get("pages", {})),
                         "cover_dominant": info.get("pages", {}).get(1, {}).get("dominant", "n/a"),
                         "page_measurements": info.get("pages", {})}
    results["render_dir"] = render_dir

    failures = [k for k, v in results.items() if isinstance(v, dict) and v.get("ok") is False]
    results["overall"] = "PASS" if not failures else "FAIL"
    results["failed_checks"] = failures

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(results, f, indent=1)
    print(json.dumps({k: v for k, v in results.items() if k != "visual"}, indent=1)[:2400])
    v = results["visual"]
    print(f"visual: ok={v['ok']} pages={v['page_count']} cover={v['cover_dominant']}")
    for p in v["problems"][:10]:
        print("  - " + p)
    print("OVERALL:", results["overall"])
    if not args.render_dir:
        shutil.rmtree(render_dir, ignore_errors=True)
    sys.exit(0 if results["overall"] == "PASS" else 1)


if __name__ == "__main__":
    main()
