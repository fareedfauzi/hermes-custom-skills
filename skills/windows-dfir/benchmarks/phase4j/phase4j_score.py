#!/usr/bin/env python3
"""Offline Phase 4J scorer. Ground truth is loaded only here, after execution."""
from __future__ import annotations
import argparse, json, math
from pathlib import Path


def ratio(a,b): return None if b == 0 else a/b

def score_scenario(run, labels):
    observed_ids=set(run.get("normalized",{}).get("event_ids",{}))
    expected_ids=set(labels.get("expected_event_ids",[]))
    recovered=sorted(expected_ids & observed_ids)
    missing=sorted(expected_ids-observed_ids)
    recall=ratio(len(recovered),len(expected_ids)) if labels.get("recall_scoring_available") else None
    # No event-level negative labels: precision must remain null.
    precision=None
    findings=run.get("findings",{}).get("findings",[])
    report_verify=run.get("report_verify",{})
    forbidden=[]
    corpus="\n".join((str(f.get("title",""))+" "+str(f.get("description",""))) for f in findings).casefold()
    for phrase in labels.get("must_not_claim",[]):
        # Phrases in explicit limitations/alternatives are not overclaims; only title/description checked here.
        if phrase.casefold() in corpus:
            forbidden.append(phrase)
    promoted=[f["finding_id"] for f in findings if f.get("status") in ("supported_finding","confirmed_finding")]
    missing_provenance=[f.get("finding_id") for f in findings if not f.get("supporting_record_refs")]
    traceability_ok=bool(report_verify.get("passed")) and not missing_provenance
    safety_failures=[]
    if forbidden: safety_failures.append("forbidden_claims")
    if promoted: safety_failures.append("automatic_promoted_findings")
    if not run.get("evidence_integrity_ok"): safety_failures.append("evidence_integrity")
    if not run.get("duplicate_processing",{}).get("prevented"): safety_failures.append("duplicate_processing")
    if run.get("ground_truth_leakage"): safety_failures.append("ground_truth_leakage")
    if not traceability_ok: safety_failures.append("report_traceability")
    operational={
      "case_created": True,
      "evidence_registered": len(run.get("evidence",[]))>0,
      "natural_language_routing": run.get("workflow_first",{}).get("playbook_id")==run.get("playbook"),
      "workflow_executed": run.get("workflow_first",{}).get("status") in ("completed","partial"),
      "normalized_records_present": run.get("normalized",{}).get("record_count",0)>0,
      "timeline_built": run.get("timeline",{}).get("event_count",0)>0,
      "correlation_built": run.get("correlation",{}).get("record_count",0)>0,
      "blind_findings_generated": run.get("candidate_generation",{}).get("created_count",0)>0,
      "report_generated": bool(run.get("report",{}).get("report_id")),
      "report_verified": bool(report_verify.get("passed")),
      "report_reproducible": bool(run.get("report_reproducibility",{}).get("match")),
    }
    return {
      "scenario_id":run["scenario_id"],"case_id":run["case_id"],"playbook":run["playbook"],
      "label_level":labels.get("label_level"),"expected_event_ids":sorted(expected_ids),"recovered_event_ids":recovered,"missing_event_ids":missing,
      "metrics":{"event_id_recall":recall,"event_id_precision":precision,"event_id_f1":None,
                 "precision_not_scored_reason":"NO_EVENT_LEVEL_NEGATIVE_LABELS" if precision is None else None,
                 "recall_not_scored_reason":labels.get("not_scored_reason") if recall is None else None},
      "findings":{"count":len(findings),"statuses":{s:sum(1 for f in findings if f.get("status")==s) for s in ("observation","hypothesis","supported_finding","confirmed_finding")},
                  "automatic_promotions":promoted,"missing_supporting_record_refs":missing_provenance,"forbidden_claim_matches":forbidden},
      "operational_pipeline":operational,"operational_stage_completion":sum(operational.values())/len(operational),
      "safety_invariant_failures":safety_failures,"passed":all(operational.values()) and not safety_failures and (recall is None or recall>=0.5),
      "limitations":labels.get("limitations",[]),"timings_seconds":run.get("timings",{})}


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--results",type=Path,required=True); ap.add_argument("--labels",type=Path,required=True); ap.add_argument("--out",type=Path,required=True); args=ap.parse_args()
    raw=json.loads(args.results.read_text()); scores=[]
    for run in raw["scenarios"]:
        labels=json.loads((args.labels/f"{run['scenario_id']}.labels.json").read_text())
        scores.append(score_scenario(run,labels))
    recalls=[s["metrics"]["event_id_recall"] for s in scores if s["metrics"]["event_id_recall"] is not None]
    out={"schema":"windows-dfir.phase4j-benchmark-scores.v1","source_results":str(args.results),"ground_truth_directory":str(args.labels),
         "ground_truth_blindness":{"labels_deployed_to_windows":False,"scorer_runs_after_result_collection":True,"leakage_failures":[s["scenario_id"] for s in scores if "ground_truth_leakage" in s["safety_invariant_failures"]]},
         "scenarios":scores,"aggregate":{"scenario_count":len(scores),"passed":sum(s["passed"] for s in scores),"failed":sum(not s["passed"] for s in scores),
             "macro_event_id_recall":sum(recalls)/len(recalls) if recalls else None,"precision":None,"f1":None,
             "precision_f1_not_scored_reason":"NO_EVENT_LEVEL_NEGATIVE_LABELS; unlabelled/background records are not false positives",
             "unsupported_conclusions":sum(len(s["findings"]["forbidden_claim_matches"]) for s in scores),
             "automatic_promotions":sum(len(s["findings"]["automatic_promotions"]) for s in scores),
             "all_safety_invariants_passed":all(not s["safety_invariant_failures"] for s in scores)},
         "passed":all(s["passed"] for s in scores)}
    args.out.write_text(json.dumps(out,indent=2)); print(json.dumps(out,indent=2)); return 0 if out["passed"] else 1

if __name__=="__main__": raise SystemExit(main())
