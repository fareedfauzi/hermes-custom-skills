#!/usr/bin/env python3
"""Read-only Phase 4J objective-routing validation for all 26 playbooks."""
from __future__ import annotations
import json, subprocess, sys
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
CLI=ROOT/"scripts"/"workflow"/"dfir_workflow.py"
CAT=ROOT/"playbooks"/"catalog.json"
OUT=Path("/root/dfir-audit/phase4j-routing-all.json")
cat=json.loads(CAT.read_text(encoding="utf-8"))
checks=[]
for pb in cat["playbooks"]:
    objective=pb["sample_objective"]
    proc=subprocess.run([sys.executable,str(CLI),"select","--objective",objective],capture_output=True,text=True,timeout=60,env={"PYTHONDONTWRITEBYTECODE":"1"})
    try: payload=json.loads(proc.stdout)
    except Exception: payload={"ok":False,"error":{"code":"BAD_JSON","message":proc.stdout[-500:]}}
    selected=((payload.get("result") or {}).get("selected") or {}).get("playbook_id") if isinstance(payload,dict) else None
    checks.append({"playbook_id":pb["id"],"sample_objective":objective,"selected":selected,"passed":proc.returncode==0 and selected==pb["id"],"error":payload.get("error") if isinstance(payload,dict) else None})
summary={"total":len(checks),"passed":sum(c["passed"] for c in checks),"failed":sum(not c["passed"] for c in checks)}
OUT.write_text(json.dumps({"schema":"windows-dfir.phase4j-routing.v1","checks":checks,"summary":summary},indent=2),encoding="utf-8")
print(json.dumps({"summary":summary,"failed":[c for c in checks if not c["passed"]]},indent=2))
raise SystemExit(0 if summary["failed"]==0 else 1)
