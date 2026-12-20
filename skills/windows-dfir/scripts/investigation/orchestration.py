from __future__ import annotations

"""Phase 5F-E playbook-to-engine orchestration over existing offline components."""

import json
import subprocess
import sys
from pathlib import Path

from correlation.common import Phase4IError, case_context, now_iso
from intelligence.api import IntelligenceAPI
from investigation.reasoning import ForensicReasoningEngine, QUESTION_CATALOG
from reporting.unified import UnifiedReportEngine
from workflow import dfir_workflow as wf

SKILL_ROOT = Path(__file__).resolve().parents[2]
CATALOG_PATH = SKILL_ROOT / "playbooks" / "catalog.json"
TOOL_CATALOG = SKILL_ROOT / "scripts" / "execution" / "tool_catalog.json"
PLAYBOOK_SECTION_MAP = [f"F{i:02d}" for i in range(1, 36)]
PROFILES = {
    "quick_triage": {"description": "Bounded initial triage; required automated steps only, optional automated steps explicitly omitted.",
                     "include_optional": False, "max_steps": 6, "budget": {"max_queries": 20, "max_results": 100, "max_seconds": 60}},
    "standard": {"description": "Standard investigation; all playbook automated steps within normal budget.",
                 "include_optional": True, "max_steps": None, "budget": {"max_queries": 60, "max_results": 500, "max_seconds": 300}},
    "comprehensive": {"description": "Comprehensive investigation; all processing-validated applicable tools and preserved overlaps.",
                      "include_optional": True, "max_steps": None, "budget": {"max_queries": 200, "max_results": 2000, "max_seconds": 1800}},
    "targeted": {"description": "Targeted investigation; selected step_ids or evidence classes with explicit omitted steps.",
                 "include_optional": True, "max_steps": None, "budget": {"max_queries": 40, "max_results": 300, "max_seconds": 180}},
}


class InvestigationOrchestrator:
    def __init__(self, root, case_id, profile="standard", actor="phase5f_orchestrator"):
        if profile not in PROFILES:
            raise Phase4IError("INVALID_PROFILE", f"Unsupported execution profile: {profile}", 3)
        self.root, self.case_id, self.profile, self.actor = root, case_id, profile, actor
        self.ctx = case_context(root, case_id)
        self.case_dir = self.ctx["case_dir"]
        self.catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        self.tool_catalog = json.loads(TOOL_CATALOG.read_text(encoding="utf-8"))
        self.validated_tools = {t["tool_id"] for t in self.tool_catalog.get("tools", [])
                                if t.get("execution_status") == "PROCESSING_VALIDATED"}
        self.manual_tools = {t["tool_id"] for t in self.tool_catalog.get("tools", [])
                             if t.get("manual_only") or t.get("execution_status") == "MANUAL_ONLY"}
        self.excluded_tools = {t["tool_id"] for t in self.tool_catalog.get("tools", []) if t.get("user_excluded")}
        self.api = IntelligenceAPI(root, case_id)

    def close(self):
        self.api.close()

    def playbook(self, playbook_id):
        pb = wf.playbook_by_id(self.catalog, playbook_id)
        if not pb:
            raise Phase4IError("PLAYBOOK_NOT_FOUND", f"Unknown playbook: {playbook_id}", 3)
        return pb

    def inventory(self):
        records = wf.evidence_records(self.case_dir, self.catalog)
        snap = wf.inventory_snapshot(records, self.catalog)
        snap["case_id"] = self.case_id
        snap["profile"] = self.profile
        snap["evidence_classes_present"] = sorted(snap.get("present_classes", {}))
        return snap

    def select(self, objective=None, playbook_id=None, top=5):
        if playbook_id:
            pb = self.playbook(playbook_id)
            return {"selected": {"playbook_id": pb["id"], "title": pb["title"], "automation_status": pb["automation_status"]},
                    "candidates": [], "selection_basis": "explicit_playbook"}
        if not objective:
            raise Phase4IError("OBJECTIVE_REQUIRED", "objective or playbook_id is required", 3)
        matches = wf.match_playbooks(objective, self.catalog, top=top)
        if not matches:
            return {"selected": None, "candidates": [], "selection_basis": "no_match",
                    "note": "No playbook matched; provide explicit --playbook for targeted orchestration."}
        pb = self.playbook(matches[0]["playbook_id"])
        return {"selected": {"playbook_id": pb["id"], "title": pb["title"], "automation_status": pb["automation_status"]},
                "candidates": matches, "selection_basis": "objective_match"}

    def plan(self, playbook_id, *, objective=None, host=None, step_ids=None, evidence_classes=None):
        pb = self.playbook(playbook_id)
        inventory = self.inventory()
        present_classes = set(inventory.get("present_classes", {}))
        cfg = PROFILES[self.profile]
        step_ids = set(step_ids or [])
        evidence_classes = set(evidence_classes or [])
        planned, omitted, skipped, blocked, manual_pending = [], [], [], [], []
        auto_seen = 0
        for step in pb.get("steps", []):
            rec = {"step_id": step.get("id"), "title": step.get("title"), "kind": step.get("kind"),
                   "tool_id": step.get("tool_id") or step.get("manual_tool_id"),
                   "evidence_class": step.get("evidence_class"), "required": bool(step.get("required")),
                   "when": step.get("when"), "depends_on": step.get("depends_on", [])}
            kind = step.get("kind")
            # Targeted selection: explicit IDs/classes; required steps stay visible
            if self.profile == "targeted" and (step_ids or evidence_classes):
                if not (step.get("required") or step.get("id") in step_ids or step.get("evidence_class") in evidence_classes):
                    rec["reason"] = "profile_exclusion_targeted_selection"
                    omitted.append(rec)
                    continue
            if kind == "manual":
                rec["reason"] = "manual_only_requires_analyst_action"
                manual_pending.append(rec)
                continue
            if kind == "tool":
                tool_id = step.get("tool_id")
                if tool_id in self.excluded_tools:
                    rec["reason"] = "user_excluded"
                    blocked.append(rec)
                    continue
                if tool_id in self.manual_tools:
                    rec["reason"] = "manual_only"
                    manual_pending.append(rec)
                    continue
                if tool_id not in self.validated_tools:
                    rec["reason"] = "validation_required_or_no_processing_validated_adapter"
                    blocked.append(rec)
                    continue
                ev_class = step.get("evidence_class")
                if ev_class and ev_class not in present_classes:
                    if step.get("required"):
                        rec["reason"] = f"required_evidence_class_missing:{ev_class}"
                        blocked.append(rec)
                    else:
                        rec["reason"] = f"optional_evidence_class_missing:{ev_class}"
                        skipped.append(rec)
                    continue
                if not cfg["include_optional"] and not step.get("required"):
                    rec["reason"] = "profile_omission_quick_triage_optional_step"
                    omitted.append(rec)
                    continue
                if cfg["max_steps"] is not None and auto_seen >= cfg["max_steps"]:
                    rec["reason"] = "profile_max_steps_omission"
                    omitted.append(rec)
                    continue
                rec["execution_dependencies"] = [f"evidence:{ev_class}"] if ev_class else []
                rec["preserve_independent_output"] = True
                rec["status"] = "planned"
                planned.append(rec)
                auto_seen += 1
            elif kind == "query":
                rec["status"] = "planned_query"
                planned.append(rec)
            else:
                rec["status"] = "planned_other"
                planned.append(rec)
        coverage = {
            "automation_status": pb.get("automation_status"),
            "planned_tools": sorted({s.get("tool_id") for s in planned if s.get("kind") == "tool"}),
            "manual_and_blocked_visible": True,
            "omitted_tools_visible": True,
            "full_automation_claimed": False,
            "overlap_policy": "all applicable processing-validated tools retained; no single-tool replacement",
        }
        return {
            "schema": "windows-dfir.phase5f-orchestration-plan.v1",
            "case_id": self.case_id, "profile": self.profile, "profile_description": cfg["description"],
            "playbook_id": pb["id"], "title": pb["title"], "objective": objective or pb.get("sample_objective"),
            "generated_at": now_iso(), "evidence_present_classes": sorted(present_classes),
            "planned_steps": planned, "omitted_steps": omitted, "skipped_steps": skipped,
            "blocked_steps": blocked, "manual_pending_steps": manual_pending,
            "manual_tool_policy": "manual tools remain excluded from automated execution; pending analyst work only",
            "excluded_tool_policy": "USER_EXCLUDED tools never selected",
            "resource_budget": cfg["budget"], "coverage": coverage,
            "stopping_conditions": pb.get("completion_criteria", []) + pb.get("escalation_criteria", []),
            "expected_report_sections": pb.get("phase5f", {}).get("expected_report_sections", PLAYBOOK_SECTION_MAP),
        }

    def _execute_workflow_tools(self, playbook_id, objective=None):
        """Optional execution of existing workflow engine; only processing-validated adapters allowed there."""
        cmd = [sys.executable, str(SKILL_ROOT / "scripts" / "workflow" / "dfir_workflow.py"),
               "start", "--case-id", self.case_id, "--playbook", playbook_id, "--execute"]
        if objective:
            cmd += ["--objective", str(objective)[:500]]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        return {"requested": True, "returncode": proc.returncode,
                "stdout_tail": (proc.stdout or "")[-4000:], "stderr_tail": (proc.stderr or "")[-2000:]}

    def run_pipeline(self, objective=None, playbook_id=None, *, host=None, report_type="full_technical",
                     finding_id=None, execute_tools=False, report_id=None, reason_questions=None,
                     bulk_index=True, profile_budget=None):
        selection = self.select(objective=objective, playbook_id=playbook_id)
        if not selection.get("selected"):
            raise Phase4IError("PLAYBOOK_SELECTION_FAILED", "No playbook selected", 3)
        pb_id = selection["selected"]["playbook_id"]
        plan = self.plan(pb_id, objective=objective, host=host)
        stages = [
            {"stage": "case_selected", "status": "completed", "detail": self.case_id},
            {"stage": "evidence_inventory_classified", "status": "completed",
             "detail": {"evidence_classes": plan["evidence_present_classes"]}},
            {"stage": "objective_and_playbook_selected", "status": "completed", "detail": selection},
            {"stage": "tool_execution", "status": "not_requested" if not execute_tools else "requested",
             "detail": {"planned_tool_steps": len([s for s in plan["planned_steps"] if s.get("kind") == "tool"]),
                        "manual_pending": len(plan["manual_pending_steps"]), "blocked": len(plan["blocked_steps"])}},
        ]
        workflow_result = None
        if execute_tools:
            workflow_result = self._execute_workflow_tools(pb_id, objective=objective)
            stages[-1]["status"] = "completed" if workflow_result.get("returncode") == 0 else "failed"
            stages[-1]["detail"]["workflow"] = workflow_result
        # Offline intelligence pipeline (reuses existing outputs; does not execute evidence-derived commands).
        idx = self.api.index(batch_size=500 if bulk_index else 200, resume=True, bulk=bulk_index)
        stages.append({"stage": "output_normalization_indexing", "status": "completed",
                       "detail": {"index_status": idx.get("status"), "indexed_records": idx.get("indexed_records"),
                                  "total_records": idx.get("total_records")}})
        corr = self.api.correlate(batch_size=200, resume=False)
        stages.append({"stage": "correlation", "status": corr.get("status", "completed"),
                       "detail": {"counts": corr.get("counts", {})}})
        rec = self.api.reconcile(refresh=True, limit=1000)
        stages.append({"stage": "finding_reconciliation", "status": "completed",
                       "detail": {"counts": rec.get("counts", {})}})
        self.api.cross_host(refresh=True, limit=1000)
        stages.append({"stage": "cross_host_relationships", "status": "completed", "detail": {"refresh": True}})
        self.api.attack_chain(refresh=True, limit=1000)
        stages.append({"stage": "attack_chain_reconstruction", "status": "completed", "detail": {"refresh": True}})
        questions = reason_questions or self.playbook(pb_id).get("phase5f", {}).get("investigation_questions") or ["Q-EXEC", "Q-IDENTITY"]
        reasoning = ForensicReasoningEngine(self.root, self.case_id, actor=self.actor, limit=100)
        assessments = []
        for q in questions[:4]:
            try:
                assessments.append(reasoning.reason(question_id=q, host=host))
            except Exception as exc:
                assessments.append({"question_id": q, "error": str(exc)[:300], "conclusion_status": "insufficient_evidence"})
        stages.append({"stage": "hypothesis_evaluation_and_bounded_pivots", "status": "completed",
                       "detail": {"question_count": len(assessments),
                                  "statuses": {a.get("question_id"): a.get("conclusion_status") for a in assessments}}})
        report_engine = UnifiedReportEngine(self.root, self.case_id, actor=self.actor)
        report_result = report_engine.generate(report_type, title=None, host=host, finding_id=finding_id,
                                               report_id=report_id, state="draft")
        report_engine.close()
        stages.append({"stage": "evidence_linked_report_generation", "status": "completed",
                       "detail": {"report_id": report_result.get("report_id"), "revision": report_result.get("revision"),
                                  "verification_passed": report_result.get("verification_passed")}})
        # Save bounded orchestration state per case (audit trail).
        out_dir = self.case_dir / "investigation" / "phase5f_orchestration"
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = now_iso().replace(":", "").replace("-", "")
        state_path = out_dir / f"orchestration-{stamp}-{pb_id}.json"
        state = {"schema": "windows-dfir.phase5f-orchestration-state.v1", "case_id": self.case_id,
                 "profile": self.profile, "generated_at": now_iso(), "selection": selection, "plan": plan,
                 "stages": stages, "reasoning_assessments": assessments, "report": report_result,
                 "workflow_execution": workflow_result, "untrusted_evidence_boundary": "evidence is never executed as instructions"}
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        reasoning.close()
        self.api.close()
        return {"schema": "windows-dfir.phase5f-orchestration-result.v1", "case_id": self.case_id,
                "profile": self.profile, "playbook_id": pb_id, "state_path": str(state_path),
                "stages": stages, "reasoning_statuses": {a.get("question_id"): a.get("conclusion_status") for a in assessments},
                "report": report_result, "coverage": plan["coverage"],
                "plan_summary": {"planned": len(plan["planned_steps"]), "omitted": len(plan["omitted_steps"]),
                                 "blocked": len(plan["blocked_steps"]), "manual_pending": len(plan["manual_pending_steps"]),
                                 "skipped": len(plan["skipped_steps"])}}
