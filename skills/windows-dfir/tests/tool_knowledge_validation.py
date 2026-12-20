#!/usr/bin/env python3
"""Phase 4D validation: tool card coverage, links, required sections, indexes, artifact integration."""
import json, os, re, sys
from pathlib import Path
SK = Path(__file__).resolve().parents[1]
AUDIT = Path(os.environ.get('DFIR_AUDIT_DIR', '/root/dfir-audit'))
FIXTURES = Path(__file__).resolve().parent / 'fixtures'
INV = Path(os.environ.get('DFIR_INVENTORY_JSON', str(FIXTURES / 'TOOL-INVENTORY.json')))
if not INV.exists():
    legacy = Path('/root/.hermes/cache/scratch/TOOL-INVENTORY.json')
    INV = legacy if legacy.exists() else Path('/root/dfir-audit/TOOL-INVENTORY.json')
errors = []; notes = []

def err(msg): errors.append(msg)

inv = json.load(open(INV, encoding='utf-8-sig'))['tools']
inames = [t['name'] for t in inv]
# card files
card_files = [p for p in (SK / 'references/tools').rglob('*.md') if p.name not in ('README.md',)]
if len(card_files) != 108: err(f'expected 108 tool cards, found {len(card_files)}')
# map by first heading
cards = {}
for p in card_files:
    txt = p.read_text(encoding='utf-8', errors='replace')
    m = re.match(r'# (.+)\n', txt)
    name = m.group(1).strip() if m else ''
    if not name: err(f'no title in {p}'); continue
    if name in cards: err(f'duplicate card title {name}')
    cards[name] = (p, txt)
for n in inames:
    if n not in cards: err(f'missing card for inventory entry: {n}')
extra = [n for n in cards if n not in inames]
if extra: err(f'cards not in inventory: {extra}')
required = ['## Purpose and supported forensic artifacts', '## Installed version and verified executable path',
            '## Required dependencies and privileges', '## CLI syntax and supported parameters',
            '## Practical forensic command examples', '## Supported input/output formats and batch capability',
            '## Output interpretation and limitations', '## Common errors and troubleshooting',
            '## Offline vs live analysis', '## Case workspace output path and provenance',
            '## Official documentation and source references']
for n, (p, txt) in cards.items():
    for sec in required:
        if sec not in txt: err(f'{n}: missing section {sec}')
    if 'processing-record' not in txt: err(f'{n}: missing case provenance instruction')
    if 'output\\' not in txt and '\\output\\' not in txt: err(f'{n}: missing output path convention')
    if len(txt) < 1500: err(f'{n}: card unexpectedly short ({len(txt)})')
# no nested skill
nested = [p for p in SK.rglob('SKILL.md') if p != SK / 'SKILL.md']
if nested: err(f'nested SKILL.md: {nested}')
# tool-index links
ti = (SK / 'references/tool-index.md').read_text(encoding='utf-8')
missing_links = []
for n, (p, txt) in cards.items():
    rel = p.relative_to(SK / 'references').as_posix()
    if f']({rel})' not in ti: missing_links.append(n)
if missing_links: err(f'tool-index missing card links for {len(missing_links)} tools: {missing_links[:5]}')
if ti.count('[card](tools/') < 108: err('tool-index has fewer than 108 card links')
# artifact-index (Phase 4E retains all original 107 rows and adds knowledge cards)
ai = (SK / 'references/artifact-index.md').read_text(encoding='utf-8')
rows = 0; linked = 0; badlinks = []; original_rows = 0
for line in ai.splitlines():
    if line.startswith('|') and not line.startswith('|---') and not line.startswith('| Artifact'):
        m = re.search(r'\]\((\.\./artifacts/[^)]+)\)', line)
        if m:
            rows += 1; linked += 1
            if 'ART-ORIG-' in line: original_rows += 1
            if not (SK / 'references' / m.group(1)).resolve().exists(): badlinks.append(m.group(1))
if original_rows != 107: err(f'artifact-index expected 107 original rows, found {original_rows}')
if rows < 107: err(f'artifact-index expected at least 107 card rows, found {rows}')
if badlinks: err(f'artifact-index broken links: {badlinks[:5]}')
# link check in tool-selection, README, category READMEs
for md in [SK / 'references/tool-selection.md', SK / 'references/tools/README.md'] + list((SK / 'references/tools').glob('*/README.md')):
    txt = md.read_text(encoding='utf-8')
    for m in re.finditer(r'\]\(([^)#]+)\)', txt):
        target = m.group(1)
        if target.startswith('http') or target.startswith('/'): continue
        tp = (md.parent / target)
        if not tp.exists(): err(f'{md.relative_to(SK)}: broken link {target}')
# tool-selection required integration content
ts = (SK / 'references/tool-selection.md').read_text(encoding='utf-8')
for needle in ['processing-record', 'output\\<tool-slug>\\<run_id>', 'evidence ID', 'offline evidence', 'Overlap / selection matrix']:
    if needle not in ts: err(f'tool-selection missing required guidance: {needle}')
# matrix coverage
mp = AUDIT / 'windows-dfir-tool-validation-matrix.json'
if not mp.exists():
    mp = FIXTURES / 'tool-validation-matrix.json'
if mp.exists():
    mj = json.load(open(mp))
    if mj.get('inventory_count') != 108: err('validation matrix inventory_count != 108')
    if len(mj.get('tools', [])) != 108: err('validation matrix tools != 108')
    names = {x['tool'] for x in mj.get('tools', [])}
    if names != set(inames): err('validation matrix tool names mismatch inventory')
    notes.append(f"validation matrix: {len(mj.get('tools',[]))} tools, {mj.get('probe_count')} probes, {mj.get('path_metadata_checked')} path checks")
else:
    err('validation matrix not found')
# SKILL progressive references
sk = (SK / 'SKILL.md').read_text(encoding='utf-8')
for needle in ['references/tool-selection.md', 'references/tool-index.md', 'references/tools/README.md']:
    if needle not in sk: err(f'SKILL.md missing pointer {needle}')
if len(sk) > 14000: err(f'SKILL.md large ({len(sk)} chars)')
# summary
print(f'cards={len(cards)} inventory={len(inames)} artifact_rows={rows} artifact_linked={linked}')
for n in notes: print('NOTE:', n)
if errors:
    print('FAIL'); [print(' -', e) for e in errors]; sys.exit(1)
print('PASS: Phase 4D tool knowledge validation')
