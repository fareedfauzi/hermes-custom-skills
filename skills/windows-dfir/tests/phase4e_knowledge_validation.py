#!/usr/bin/env python3
import json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; AUD=Path('/root/dfir-audit')
errors=[]
def need(c,m):
 if not c:errors.append(m)
coverage=json.load(open(AUD/'windows-dfir-knowledge-coverage.json'))
sources=json.load(open(AUD/'windows-dfir-source-validation.json'))
reason=json.load(open(AUD/'windows-dfir-reasoning-test-results.json'))
need(coverage['original_artifact_count']==107,'original count != 107')
need(coverage['new_artifact_count']>=1,'no new artifacts')
need(coverage['total_artifact_count']==coverage['original_artifact_count']+coverage['new_artifact_count'],'total mismatch')
allcards=coverage['original']+coverage['new']
need(len(allcards)==coverage['total_artifact_count'],'card records mismatch')
req=['## Location','## Format','## Important fields','## Timestamp','## Forensic significance','## What it cannot prove','## Correlation','## Relevant installed tools','## Sources']
for c in coverage['original']:
 p=ROOT/c['card']; need(p.exists(),'missing '+c['card'])
 if p.exists():
  s=p.read_text()
  for h in req:need(h in s,f"{c['id']} missing {h}")
for c in coverage['new']:
 p=ROOT/c['card'];need(p.exists(),'missing '+c['card'])
# source ids in cards must be registered
ids={x['id'] for x in sources['sources']}
for c in coverage['original']:
 for sid in c['sources']:need(sid in ids,f"unregistered source {sid} in {c['id']}")
need(len(list((ROOT/'references/applications').glob('*.md')))>=20,'application cards <20')
for f in ['knowledge-index.md','question-artifact-map.md','behavior-evidence-map.md','forensic-reasoning.md','evidence-interpretation.md','correlation.md','windows-internals-normal-behavior.md','attacker-behavior-evidence.md','memory-network-forensics.md','source-registry.md','application-index.md']:
 need((ROOT/'references'/f).exists(),'missing reference '+f)
need(reason['summary']['total']>=20,'reasoning tests <20')
need(reason['summary']['failed']==0,'reasoning tests failed')
idx=(ROOT/'references/artifact-index.md').read_text()
for c in allcards:need(c['id'] in idx,'index missing '+c['id'])
sk=(ROOT/'SKILL.md').read_text(); need('Phase 4E' in sk,'SKILL status missing');need('references/knowledge-index.md' in sk,'SKILL knowledge pointer missing')
print(f"original={coverage['original_artifact_count']} new={coverage['new_artifact_count']} total={coverage['total_artifact_count']} apps={len(list((ROOT/'references/applications').glob('*.md')))} sources={len(sources['sources'])} reasoning={reason['summary']['passed']}/{reason['summary']['total']}")
if errors:
 print('\n'.join('FAIL: '+x for x in errors[:100]));sys.exit(1)
print('PASS: Phase 4E knowledge and reasoning validation')
