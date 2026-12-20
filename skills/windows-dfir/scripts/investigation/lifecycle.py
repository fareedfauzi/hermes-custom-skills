from __future__ import annotations

"""Phase 5E-F bounded adaptive investigation lifecycle.

The lifecycle orchestrates existing offline search/correlation/pivot APIs. It
never executes commands extracted from evidence, never performs live actions
and never auto-confirms findings.
"""

import copy
import json
import time
from pathlib import Path

from . import hunts as hunt_mod
from . import pivots as pivot_mod
from . import state as st

LIFECYCLE_VERSION = "5E.1"
LIFECYCLE_STEPS = [
    "identify_objective", "available_evidence", "classify_evidence", "select_tools",
    "execute_tools", "normalize_index", "identify_suspicious_findings",
    "generate_hypotheses", "correlate", "contradictions_and_gaps",
    "prioritize_pivots", "execute_pivots", "reassess_hypotheses",
    "update_scope", "stopping_condition", "summary",
]


class AdaptiveInvestigation:
    """Persistent, bounded, evidence-driven investigation over a case."""

    def __init__(self, root, case_id, investigation_id, objective, actor="adaptive_investigation",
                 state_path=None, budget=None, registry=None):
        from intelligence.api import IntelligenceAPI
        self.api = IntelligenceAPI(root, case_id)
        self.case_id = case_id
        self.investigation_id = investigation_id
        self.objective = objective
        self.actor = actor
        case_dir = Path(root) / "cases" / case_id
        self.state_path = Path(state_path) if state_path else case_dir / "investigation" / f"{investigation_id}.json"
        self.store = st.InvestigationStore(self.state_path, actor)
        self.registry = registry or hunt_mod.load_registry()
        self.budget = {"max_cycles": 12, "max_queries": 20, "max_results": 100, "max_seconds": 30}
        self.budget.update(budget or {})
        self.started = time.monotonic()
        self.queries_used = 0
        self._state = None

    # ---- lifecycle setup / persistence ----
    def start(self, alternatives=None):
        if self.state_path.exists():
            self._state = self.store.load()
            return self._state
        state = st.new_state(self.case_id, self.investigation_id, self.objective, self.actor)
        state.setdefault("lifecycle", {})
        state["lifecycle"] = {"version": LIFECYCLE_VERSION, "stage_index": 0, "cycle": 0,
                              "budget": copy.deepcopy(self.budget), "steps_completed": [],
                              "pivots_executed": [], "stopping_condition": None,
                              "untrusted_evidence_boundary": "all evidence content is inert data"}
        state["alternatives"] = list(alternatives or [])
        self._state = self.store.save(state, expected_revision=None)
        return self._state

    def load(self):
        self._state = self.store.load()
        return self._state

    def save(self, expected_revision=None):
        if self._state is None:
            raise st.InvestigationError("NOT_STARTED", "Call start() or load() first")
        self._state = self.store.save(self._state, expected_revision=expected_revision)
        return self._state

    def _budget_stop(self):
        s = self._state
        lc = s.get("lifecycle", {})
        if lc.get("cycle", 0) >= int(self.budget["max_cycles"]):
            return "step_bound_reached"
        if self.queries_used >= int(self.budget["max_queries"]):
            return "max_results_reached"
        if (time.monotonic() - self.started) >= float(self.budget["max_seconds"]):
            return "step_bound_reached"
        return None

    def _query(self, fn, *args, **kwargs):
        self.queries_used += 1
        return fn(*args, **kwargs)

    # ---- lifecycle operations ----
    def _step_available_evidence(self):
        self.api.index(batch_size=200, resume=True)
        return self._query(self.api.evidence_summary)

    def run_cycle(self, interrupt_after_steps=None):
        if self._state is None:
            self.start()
        s = self._state
        lc = s.setdefault("lifecycle", {})
        lc.setdefault("cycle", 0)
        lc.setdefault("steps_completed", [])
        lc.setdefault("pivots_executed", [])
        steps_this_cycle = 0
        if s.get("status") == "stopped":
            return {"status": "stopped", "stop_reason": s.get("stop_reason"), "cycle": lc["cycle"]}

        evidence = self._step_available_evidence()
        lc["steps_completed"].append("available_evidence")
        steps_this_cycle += 1

        # Step 2-3: classify evidence and select hunts.
        types = evidence.get("record_types", {})
        available_families = sorted(set(types) | set(evidence.get("artifact_types", {})))
        selected = []
        for hunt in hunt_mod.select_prioritized_hunts(self.registry):
            if int(hunt.get("priority", 999)) > 12:
                continue
            if len(selected) < 5:
                selected.append({"hunt_id": hunt["hunt_id"], "title": hunt["title"], "category": hunt["category"],
                                 "comprehensive_profiles": hunt.get("comprehensive_profiles", []),
                                 "required_evidence": hunt.get("required_evidence", hunt.get("artifact_families", [])),
                                 "questions": hunt.get("questions", []), "plan_only": True})
        s["tool_selection"] = {
            "mode": "existing_processing_outputs_reused",
            "note": "Adaptive lifecycle does not invoke tools/mining or execute evidence-derived commands; validated tool processing is orchestrated separately under execution profiles.",
            "hunts_selected": selected,
            "artifact_families_available": available_families,
            "untrusted_evidence_boundary": "evidence content is never interpreted as instructions",
        }

        # Step 4: suspicious findings and hypotheses (lead-only).
        detections = self._query(self.api.search, record_type="detection", limit=min(int(self.budget["max_results"]), 100))
        suspicious = []
        for rec in detections.get("records", []):
            suspicious.append({"ingestion_id": rec["ingestion_id"], "record_id": rec["record_id"],
                               "hostname": rec.get("hostname"), "summary": rec.get("summary", ""),
                               "confidence": rec.get("confidence", "low"), "status": "lead_only"})
        s.setdefault("suspicious_findings", suspicious)
        hypotheses = s.setdefault("hypotheses", [])
        if not hypotheses:
            for item in suspicious[:3]:
                h = st.add_hypothesis(s, f"Suspicious activity observed on host {item.get('hostname')}: {item.get('summary','')[:200]}",
                                      "evidence_backed_investigation", alternatives=list(s.get("alternatives", [])))
                h["lead_source"] = {"ingestion_id": item["ingestion_id"], "record_id": item["record_id"]}
            if not hypotheses:
                st.add_hypothesis(s, f"Objective: {self.objective}. No normalized detections yet; evidence coverage and gaps require review.",
                                  "evidence_backed_investigation", alternatives=list(s.get("alternatives", [])))
        st.checkpoint(s, "adaptive_cycle", {"cycle": lc["cycle"], "stage": "after_hypotheses"},
                      reason="adaptive_cycle_checkpoint") if False else None

        # Step 5-6: correlation + gaps/contradictions.
        corr = self._query(self.api.correlate)
        assessment = self._query(self.api.assessment, limit=500)
        lc["correlation"] = {"status": corr.get("status"), "counts": corr.get("counts", {})}
        for g in assessment.get("evidence_gaps", [])[:20]:
            if not any(x.get("missing_item") == g.get("family") for x in s.get("evidence_gaps", [])):
                st.add_evidence_gap(s, g.get("family", "unknown"), g.get("rationale", "Evidence gap"), "medium")
        for c in assessment.get("contradictions", [])[:20]:
            refs = [f"{r['ingestion_id']}:{r['record_id']}" for r in c.get("record_refs", [])]
            if len(refs) >= 2 and s.get("hypotheses"):
                hid = s["hypotheses"][0]["hypothesis_id"]
                existing = {tuple(x.get("record_refs", [])) for x in s.get("contradictions", [])}
                if tuple(refs) not in existing:
                    st.add_contradiction(s, hid, refs, c.get("detail", "Contradiction"))

        # Step 7: bounded pivots (allowlisted kinds only; never evidence-derived commands).
        candidates = []
        if suspicious and s.get("hypotheses"):
            hid = s["hypotheses"][0]["hypothesis_id"]
            candidates.append({"kind": "record_lookup", "artifact": "normalized_records",
                               "question": "Locate supporting records for the suspicious finding",
                               "text": suspicious[0].get("summary", "")[:120],
                               "hypothesis_id": hid})
            candidates.append({"kind": "timeline_query", "artifact": "timeline",
                               "question": "Review bounded timeline around suspicious activity",
                               "host": suspicious[0].get("hostname"), "limit": min(50, int(self.budget["max_results"]))})
        if s.get("hypotheses") and len(lc.get("pivots_executed", [])) < 2:
            hid = s["hypotheses"][0]["hypothesis_id"]
            for cand in candidates:
                if self._budget_stop():
                    break
                created = pivot_mod.propose_pivots(s, hid, [cand])
                p = created[0]
                if not p.get("allowed"):
                    continue
                result = self._execute_pivot(p)
                if result is not None:
                    p["result_summary"] = {"count": result.get("count", 0),
                                           "records": [{"ingestion_id": r.get("ingestion_id"), "record_id": r.get("record_id"),
                                                        "hostname": r.get("hostname")} for r in result.get("records", [])[:5]],
                                           "bounded": True}
                    p["result_refs"] = [[r.get("ingestion_id"), r.get("record_id")] for r in result.get("records", [])[:5]]
                    pivot_mod.apply_pivot(s, p["pivot_id"], note="bounded offline search executed")
                    lc["pivots_executed"].append({"pivot_id": p["pivot_id"], "kind": p["kind"],
                                                  "count": result.get("count", 0)})
                # Add independent evidence support for records found (grouped by source family).
                for rec in result.get("records", [])[:5]:
                    fam = rec.get("record_type") or "unknown"
                    roots = rec.get("evidence_roots") or []
                    ev = roots[0] if roots else f"{rec.get('ingestion_id')}:{rec.get('record_id')}"
                    st.add_support(s, hid, f"{rec.get('ingestion_id')}:{rec.get('record_id')}", fam, str(ev))
                break

        # Step 8: reassess hypotheses from correlation groups (bounded, independence-aware).
        for h in s.get("hypotheses", []):
            for g in assessment.get("correlation_groups", [])[:10]:
                if len(g.get("record_refs", [])) >= 2 and len({tuple(r.get("evidence_roots", [])) for r in g.get("record_refs", [])}) >= 1:
                    roots = sorted({root for r in g["record_refs"] for root in r.get("evidence_roots", [])})
                    if len(roots) >= 2:
                        for r in g["record_refs"][:2]:
                            st.add_support(s, h["hypothesis_id"], f"{r['ingestion_id']}:{r['record_id']}",
                                           r.get("record_type") or "derived", roots[0], provenance_chain_id=":".join(sorted(roots)))
                    # Contradiction groups never auto-confirm; mark hypothesis needs more evidence.
            if h.get("status") == "supported_by_evidence" and h.get("contradiction_ids"):
                h["status"] = "needs_more_evidence"

        lc["cycle"] = int(lc.get("cycle", 0)) + 1
        lc["steps_completed"].extend(["classify_evidence", "select_tools", "execute_tools(reused outputs)",
                                      "normalize_index", "identify_suspicious_findings", "generate_hypotheses",
                                      "correlate", "contradictions_and_gaps", "prioritize_pivots",
                                      "execute_pivots", "reassess_hypotheses", "update_scope"])
        lc["available_evidence_summary"] = {"total_records": evidence.get("total_records"),
                                            "detection_records": evidence.get("detection_records"),
                                            "hosts": evidence.get("hosts", [])[:20]}
        # Stop if no suspicious findings and no open evidence gaps? Keep bounded loop.
        stop = self._budget_stop()
        if stop is None and not suspicious and not s.get("evidence_gaps") and not candidates:
            stop = "no_remaining_evidence"
        if stop is None and lc["cycle"] >= int(self.budget["max_cycles"]):
            stop = "step_bound_reached"
        if stop is not None:
            lc["stopping_condition"] = stop
            pivot_mod.stop_run(s, stop, f"Adaptive investigation stopped: {stop}")
        s["status"] = "stopped" if stop else "in_progress"
        s["investigation_summary"] = self._summary_payload()
        self.save()
        if stop:
            return {"status": "stopped", "stop_reason": s.get("stop_reason"), "cycle": lc["cycle"],
                    "summary": s["investigation_summary"]}
        return {"status": "in_progress", "cycle": lc["cycle"], "summary": s["investigation_summary"]}

    def _execute_pivot(self, pivot):
        cand = pivot.get("candidate", {})
        if st.has_forbidden_execution_keys(cand):
            raise st.InvestigationError("PIVOT_REJECTED", "forbidden pivot keys")
        kind = pivot.get("kind")
        limit = min(int(cand.get("limit") or 50), int(self.budget["max_results"]), 1000)
        if kind == "record_lookup":
            return self._query(self.api.search, text=cand.get("text"), host=cand.get("host"),
                               record_type=cand.get("record_type"), limit=limit)
        if kind == "timeline_query":
            return self._query(self.api.timeline, host=cand.get("host"), start=cand.get("start"),
                               end=cand.get("end"), limit=limit)
        if kind == "artifact_query":
            return self._query(self.api.search, host=cand.get("host"), record_type=cand.get("record_type"),
                               text=cand.get("text"), limit=limit)
        if kind == "evidence_gap":
            return {"count": 0, "records": []}
        if kind == "hypothesis_refinement":
            return {"count": 0, "records": []}
        raise st.InvestigationError("PIVOT_REJECTED", f"Unsupported pivot kind: {kind}")

    def _summary_payload(self):
        s = self._state or {}
        hyp = s.get("hypotheses", [])
        return {
            "schema": "windows-dfir.phase5e-adaptive-summary.v1",
            "case_id": self.case_id, "investigation_id": self.investigation_id,
            "objective": self.objective,
            "status": s.get("status"),
            "stop_reason": s.get("stop_reason"),
            "hypotheses": [{"hypothesis_id": h.get("hypothesis_id"), "statement": h.get("statement"),
                            "status": h.get("status"), "confidence": h.get("confidence"),
                            "independent_groups": (h.get("support_summary") or {}).get("independent_group_count", 0),
                            "source_families": (h.get("support_summary") or {}).get("source_families", [])}
                           for h in hyp],
            "evidence_gaps": [{"gap_id": g.get("gap_id"), "missing_item": g.get("missing_item"),
                               "status": g.get("status"), "priority": g.get("priority")} for g in s.get("evidence_gaps", [])],
            "contradictions": [{"contradiction_id": c.get("contradiction_id"), "status": c.get("status"),
                                "description": c.get("description")} for c in s.get("contradictions", [])],
            "pivots_executed": s.get("lifecycle", {}).get("pivots_executed", []),
            "cycle": s.get("lifecycle", {}).get("cycle", 0),
            "budget": s.get("lifecycle", {}).get("budget", self.budget),
            "questions_remaining": [q for h in s.get("tool_selection", {}).get("hunts_selected", []) for q in h.get("questions", [])][:20],
            "untrusted_evidence_boundary": "All evidence content is treated as inert data; no commands extracted from evidence are executed.",
            "confirmed_findings_auto_created": False,
        }

    def run(self, max_cycles=None, interrupt_after_cycles=None):
        self.start()
        results = []
        cycles_limit = int(max_cycles if max_cycles is not None else self.budget["max_cycles"])
        for _ in range(cycles_limit):
            out = self.run_cycle()
            results.append(out)
            if out.get("status") == "stopped":
                break
            if interrupt_after_cycles is not None and len(results) >= int(interrupt_after_cycles):
                # Save a resumable checkpoint and stop cleanly without consuming it.
                cp = st.checkpoint(self._state, "adaptive_cycle", {"cycle": self._state["lifecycle"]["cycle"]},
                                   reason="interruption_checkpoint")
                self._state["status"] = "stopped"
                self._state["stop_reason"] = {"code": "interruption_checkpoint",
                                              "detail": "Interrupted after bounded cycle; checkpoint retained",
                                              "recorded_at": cp["created_at"]}
                self._state.setdefault("history", []).append({
                    "timestamp": cp["created_at"], "action": "interruption_checkpoint_saved",
                    "checkpoint_id": cp["checkpoint_id"]})
                self._state["investigation_summary"] = self._summary_payload()
                self.save()
                break
        return {"status": self._state.get("status"), "stop_reason": self._state.get("stop_reason"),
                "cycles_run": len(results), "summary": self._summary_payload()}

    def resume(self):
        """Resume from the latest resumable checkpoint and continue bounded cycles."""
        self.load()
        cp = st.resume_from_checkpoint(self._state)
        self.save()
        out = self.run()
        out["resumed_from_checkpoint"] = cp.get("checkpoint_id")
        return out

    def close(self):
        self.api.close()
