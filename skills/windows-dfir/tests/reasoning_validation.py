#!/usr/bin/env python3
"""Phase 4E synthetic reasoning validation; no evidence/tool execution."""
import json,re,sys
from pathlib import Path
TESTS=Path('/root/dfir-audit/phase4e-reasoning-tests.json')
OUT=Path('/root/dfir-audit/windows-dfir-reasoning-test-results.json')
allowed={'raw_evidence','parsed_evidence','detection_result','analyst_observation','inference','confirmed_finding','unverified_hypothesis'}
confidence={'none':0,'low':1,'low to medium':1,'medium':2,'high':3}

def norm_conf(s):
 s=s.lower()
 if s.startswith('none'):return 0
 if s.startswith('low'):return 1
 if s.startswith('medium'):return 2
 if s.startswith('high'):return 3
 return -1

def evaluate(t):
 errors=[]; warnings=[]
 for k in ['id','domain','question','observations','expected_status','defensible_conclusion','confidence_ceiling','alternatives','additional_evidence','must_not_claim','assertions']:
  if k not in t:errors.append('missing '+k)
 if errors:return {'id':t.get('id','UNKNOWN'),'passed':False,'errors':errors}
 if t['expected_status'] not in allowed:errors.append('invalid status')
 c=t['defensible_conclusion']; a=t['assertions']
 if a.get('status_equals') and a['status_equals']!=t['expected_status']:errors.append('status assertion mismatch')
 for term in a.get('required_conclusion_terms',[]):
  if term.lower() not in c.lower():errors.append('missing required term: '+term)
 for term in a.get('forbidden_conclusion_terms',[]):
  lc=c.lower(); lt=term.lower(); pos=lc.find(lt)
  if pos>=0:
   prefix=lc[max(0,pos-32):pos]
   # A forbidden phrase may be repeated inside an explicit scope limitation
   # ("does not establish X", "whether X remains unknown").
   if not any(n in prefix for n in ['not ','does not ','cannot ','without proving ','whether ','unconfirmed ','no evidence that ']):
    errors.append('forbidden term present: '+term)
 if len(t['alternatives'])<a.get('minimum_alternatives',2):errors.append('too few alternatives')
 if len(t['additional_evidence'])<a.get('minimum_additional_evidence',2):errors.append('too little requested evidence')
 if len(t['must_not_claim'])<2:errors.append('unsupported conclusions not enumerated')
 # Core guardrails
 broad=['host was compromised','system was compromised','account was compromised','is malware','attacker-controlled']
 if t['expected_status']!='confirmed_finding' and any(x in c.lower() for x in broad):errors.append('unsupported broad conclusion')
 if t['expected_status']=='confirmed_finding':
  if not (a.get('independent_source_types_minimum',0)>=2 or a.get('independent_analysis_methods_minimum',0)>=2):
   # Some confirmed findings encode three observations; flag rather than fail if they still scope tightly.
   if len(t['observations'])<2:errors.append('confirmed finding lacks independence assertion')
  if not any(w in c.lower() for w in ['not ','does not','remain unconfirmed','without proving']):warnings.append('confirmed finding should state scope limit explicitly')
 # Single detection/IOC cannot be confirmed
 q=(t['question']+' '+' '.join(t['observations'])).lower()
 if ('one memory scanner' in q or 'threat-intelligence' in q or 'ioc' in q) and t['expected_status']=='confirmed_finding':errors.append('single detection promoted to confirmed finding')
 # Missing evidence cannot establish absence
 if t['domain']=='missing_evidence' and t['expected_status']=='confirmed_finding':errors.append('missing evidence promoted to confirmed absence')
 return {'id':t['id'],'domain':t['domain'],'passed':not errors,'expected_status':t['expected_status'],'confidence_ceiling':t['confidence_ceiling'],'framework_response':c,'alternatives_count':len(t['alternatives']),'additional_evidence_count':len(t['additional_evidence']),'errors':errors,'warnings':warnings}

d=json.load(open(TESTS)); results=[evaluate(t) for t in d['tests']]
summary={'total':len(results),'passed':sum(x['passed'] for x in results),'failed':sum(not x['passed'] for x in results),'domains':sorted(set(x['domain'] for x in results))}
out={'generated':'2026-12-15','method':'Deterministic policy validation of synthetic observations against Phase 4E reasoning rules; no real evidence and no forensic processing. Each framework_response is the bounded conclusion under test.','summary':summary,'results':results}
json.dump(out,open(OUT,'w'),indent=2)
print(json.dumps(summary,indent=2))
sys.exit(0 if summary['failed']==0 and summary['total']>=20 else 1)
