#!/usr/bin/env python3
"""Validate windows-dfir skill structure (no evidence/tool execution)."""
import os, re, sys, glob
SK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
errors=[]
skill_path=os.path.join(SK,'SKILL.md')
text=open(skill_path,encoding='utf-8').read()
m=re.match(r'^---\n(.*?)\n---\n',text,re.S)
if not m: errors.append('missing YAML frontmatter')
else:
    fm=m.group(1)
    if not re.search(r'^name:\s*windows-dfir\s*$',fm,re.M): errors.append('frontmatter name != windows-dfir')
    if not re.search(r'^description:\s*"?[^"\n]+"?\s*$',fm,re.M): errors.append('frontmatter missing description')
# token estimate
words=len(re.findall(r"\S+",text)); chars=len(text); est=chars//4
if not (1500 <= est <= 3400): errors.append(f'SKILL.md token estimate {est} outside approx 2000-3000 window (chars={chars}, words={words})')
# no nested SKILL.md
nested=[p for p in glob.glob(SK+'/**/SKILL.md',recursive=True) if os.path.abspath(p)!=os.path.abspath(skill_path)]
if nested: errors.append('nested SKILL.md found: '+', '.join(nested))
# referenced relative files exist
refs=set(re.findall(r'`((?:references|schemas|templates|tests|artifacts|playbooks|scripts)/[^`\s]+)`',text))
for r in sorted(refs):
    if any(ch in r for ch in '<>*'): continue
    if not os.path.exists(os.path.join(SK,r)): errors.append('reference missing: '+r)
required=['references/architecture.md','references/skill-routing.md','references/tool-index.md','references/artifact-index.md','references/playbook-index.md','references/evidence-handling.md','references/investigation-lifecycle.md','references/implementation-status.md','schemas/contracts.md']
for r in required:
    if not os.path.exists(os.path.join(SK,r)): errors.append('required file missing: '+r)
# collision check among skills dirs
skills_root=os.path.dirname(SK)
coll=[]
for dirpath,dirs,files in os.walk(skills_root,followlinks=False):
    if 'SKILL.md' in files:
        p=os.path.join(dirpath,'SKILL.md')
        if os.path.abspath(p)!=os.path.abspath(skill_path):
            try:
                t=open(p,encoding='utf-8').read()
                mm=re.search(r'^name:\s*(.+)$',t,re.M)
                if mm and mm.group(1).strip().strip('"')=='windows-dfir': coll.append(p)
            except Exception: pass
if coll: errors.append('name collision: '+str(coll))
print(f'SKILL chars={chars} est_tokens={est} words={words} refs={len(refs)}')
if errors:
    print('FAIL'); [print(' -',e) for e in errors]; sys.exit(1)
print('PASS: windows-dfir structural validation')
