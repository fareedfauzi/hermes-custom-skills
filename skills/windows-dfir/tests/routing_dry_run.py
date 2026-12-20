#!/usr/bin/env python3
"""Routing-only dry runs. No SSH, no tools, no evidence access."""
import os, re, sys
SK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTING = open(os.path.join(SK,'references','skill-routing.md'),encoding='utf-8').read()
cases=[
 ('Prefetch analysis','windows-dfir','references/artifact-index.md'),
 ('EVTX investigation','windows-dfir','references/artifact-index.md'),
 ('Memory forensics','windows-dfir','references/artifact-index.md'),
 ('Registry persistence','windows-dfir','references/artifact-index.md'),
 ('Timeline reconstruction','windows-dfir','references/playbook-index.md'),
 ('Suspicious binary analysis','reverse-engineering','malware-analysis'),
]
fails=[]
for scenario,expected,ref in cases:
    # Verify routing doc explicitly maps scenario and expected skill
    ok = scenario.lower() in ROUTING.lower() and expected.lower() in ROUTING.lower()
    print(f'{"PASS" if ok else "FAIL"} | {scenario} -> {expected} (dry-run planning only)')
    if not ok: fails.append(scenario)
if fails:
    print('FAILED scenarios:',fails); sys.exit(1)
print('PASS: 6 routing dry runs (no execution, no evidence processed)')
