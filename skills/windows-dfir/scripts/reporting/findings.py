from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from correlation.common import (Phase4IError, Phase4ILock, case_context, load_evidence_map, load_investigations,
                                now_iso, open_ro, parse_jsonish, read_json_file, subdir_inside, write_json_file)
from correlation.engine import source_family

FINDING_STATUSES = {"observation", "hypothesis", "supported_finding", "confirmed_finding"}
CLAIM_SCOPES = {"observation", "narrow_technical_fact", "behavioral_inference", "compromise_or_impact", "intent", "human_attribution", "authorization"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
MAX_RECORD_REFS = 500


def _store_path(case_dir: Path) -> Path:
    return subdir_inside(case_dir, "findings") / "findings.json"


def load_store(case_dir: Path, case_id: str) -> dict:
    path = _store_path(case_dir)
    if path.is_file():
        store = read_json_file(path)
        if store.get("case_id") != case_id:
            raise Phase4IError("CASE_ISOLATION_VIOLATION", "Findings store case_id mismatch", 3)
        return store
    return {"schema": "windows-dfir-phase4i-findings.v1", "case_id": case_id, "created_at": now_iso(),
            "updated_at": now_iso(), "revision": 0, "findings": []}


def save_store(case_dir: Path, store: dict, actor: str) -> None:
    store["updated_at"] = now_iso()
    store["revision"] = int(store.get("revision", 0)) + 1
    with Phase4ILock(case_dir, actor):
        write_json_file(_store_path(case_dir), store)


def _next_finding_id(store: dict) -> str:
    nums = []
    for f in store.get("findings", []):
        m = re.fullmatch(r"F-(\d+)", str(f.get("finding_id", "")))
        if m:
            nums.append(int(m.group(1)))
    return f"F-{(max(nums) + 1 if nums else 1):03d}"


def _load_record_refs(case_dir: Path, case_id: str, record_ids: list[str]) -> dict:
    ids = list(dict.fromkeys(str(r) for r in record_ids if r))
    if not ids:
        return {"records": [], "missing": []}
    conn = open_ro(case_dir / "parsed" / "case.sqlite3", case_id)
    try:
        ev_map = {}
        for row in conn.execute("SELECT ingestion_id, record_id, evidence_id FROM record_evidence"):
            ev_map.setdefault((row["ingestion_id"], row["record_id"]), []).append(row["evidence_id"])
        records, missing = [], []
        for rid in ids:
            row = conn.execute("""SELECT r.record_id, r.ingestion_id, r.record_type, r.record_subtype, r.artifact_type,
                                         r.evidence_status, r.time_quality, r.primary_timestamp_utc, r.hostname,
                                         i.tool_id AS source_tool, i.parser_id, so.relative_path AS source_relative_path,
                                         so.sha256 AS source_sha256, so.absolute_path AS source_absolute_path
                                  FROM v_latest_records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
                                  LEFT JOIN source_outputs so ON so.source_output_id=r.source_output_id
                                  WHERE r.record_id=? LIMIT 1""", (rid,)).fetchone()
            if not row:
                missing.append(rid)
                continue
            d = dict(row)
            d["evidence_ids"] = sorted(set(ev_map.get((d["ingestion_id"], rid), [])))
            records.append(d)
        return {"records": records, "missing": missing}
    finally:
        conn.close()


def _evidence_group(case_dir: Path, evidence_map: dict, eid: str) -> str:
    sha = str((evidence_map.get(eid) or {}).get("sha256") or "").lower()
    return "EG-" + sha[:16] if re.fullmatch(r"[0-9a-f]{64}", sha) else "EG-" + str(eid)


def _load_correlation(case_dir: Path) -> dict:
    p = case_dir / "correlation" / "correlation.json"
    if p.is_file():
        try:
            return read_json_file(p)
        except Exception:
            return {}
    return {}


def _validate_timeline_event_ids(case_dir: Path, case_id: str, event_ids: list[str]) -> list[str]:
    if not event_ids:
        return []
    db = case_dir / "timeline" / "timeline.sqlite3"
    if not db.is_file():
        raise Phase4IError("TIMELINE_NOT_BUILT", "Cannot validate timeline_event_ids without a built timeline")
    conn = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        found = []
        for eid in event_ids:
            row = conn.execute("SELECT 1 FROM timeline_events WHERE timeline_event_id=?", (eid,)).fetchone()
            if row:
                found.append(eid)
            else:
                raise Phase4IError("TIMELINE_EVENT_NOT_FOUND", f"Timeline event not found: {eid}")
        return found
    finally:
        conn.close()


def _compute_evidence_and_confidence(case_dir: Path, case_id: str, finding: dict) -> dict:
    case_ev = load_evidence_map(case_dir)
    refs = list(dict.fromkeys(finding.get("supporting_record_refs", [])))
    loaded = _load_record_refs(case_dir, case_id, refs)
    if loaded["missing"]:
        raise Phase4IError("RECORD_NOT_FOUND", f"Supporting record refs not found: {loaded['missing']}")
    records = loaded["records"]
    groups, families, tools, ev_ids = set(), set(), set(), set()
    per_group_tools = {}
    det_only = bool(records)
    any_untimed = False
    for r in records:
        for eid in r["evidence_ids"]:
            ev_ids.add(eid)
            g = _evidence_group(case_dir, case_ev, eid)
            groups.add(g)
            per_group_tools.setdefault(g, set()).add(r.get("source_tool") or "")
        families.add(source_family(r))
        tools.add(r.get("source_tool") or "")
        if r.get("evidence_status") != "detection_result":
            det_only = False
        if not r.get("primary_timestamp_utc") or r.get("time_quality") != "exact":
            any_untimed = True
    duplicate_groups = sorted(g for g, ts in per_group_tools.items() if len(ts) > 1)
    corr = _load_correlation(case_dir)
    related_contradictions = []
    for con in corr.get("contradictions", []):
        crids = set(con.get("record_ids") or [])
        if crids & set(refs) or con.get("contradiction_id") in finding.get("contradiction_ids", []):
            related_contradictions.append(con.get("contradiction_id"))
    related_contradictions = sorted(set(related_contradictions + list(finding.get("contradiction_ids", []))))
    unresolved = [c for c in related_contradictions if c not in finding.get("resolved_contradictions", [])]
    contradicts = bool(finding.get("contradictory_record_refs") or unresolved)
    scope = finding.get("claim_scope") or "narrow_technical_fact"
    det_only = bool(records) and det_only

    # Confidence dimensions (Phase 4E model; minimum necessary dimension; no numeric averaging).
    dims = {
        "source_integrity": "high" if records and all(r.get("source_sha256") for r in records) else ("medium" if records else "none"),
        "extraction_accuracy": "high" if records else "none",
        "event_occurrence": "none",
        "temporal_placement": ("high" if records and not any_untimed else ("medium" if records else "none")),
        "entity_attribution": "medium" if records else "none",
        "human_attribution": "low" if records else "none",
        "causation": "low" if scope in ("behavioral_inference", "compromise_or_impact", "intent", "human_attribution") else "medium",
        "intent": "low" if records else "none",
        "authorization": "low" if records else "none",
        "content": "low" if records else "none",
        "security_impact": "low" if records else "none",
    }
    factors = []
    if not records:
        dims["event_occurrence"] = "none"
    elif det_only:
        dims["event_occurrence"] = "low"
        factors.append("CC-001:single_detection_or_alert")
    elif len(families) >= 2 and len(groups) >= 2:
        dims["event_occurrence"] = "high"
        factors.append("CC-010:two_or_more_independent_source_types")
    else:
        dims["event_occurrence"] = "medium"
        factors.append("CC-002:single_artifact_or_unresolved_alternatives")
    if contradicts:
        dims["event_occurrence"] = _lower(dims["event_occurrence"], "medium")
        factors.append("CC-011:unresolved_material_contradiction")
    if any_untimed and scope in ("behavioral_inference", "compromise_or_impact", "intent", "human_attribution"):
        dims["temporal_placement"] = _lower(dims["temporal_placement"], "medium")
        factors.append("CC-008:ambiguous_time_or_timezone")
    if scope == "observation" or scope == "narrow_technical_fact":
        required = ["source_integrity", "extraction_accuracy", "event_occurrence", "temporal_placement"]
    elif scope == "behavioral_inference":
        required = ["source_integrity", "extraction_accuracy", "event_occurrence", "temporal_placement", "entity_attribution", "causation"]
    else:
        required = ["source_integrity", "extraction_accuracy", "event_occurrence", "temporal_placement", "entity_attribution", "human_attribution", "causation", "intent", "authorization", "content", "security_impact"]
    overall = min((dims[k] for k in required), key=lambda x: {"none": 0, "low": 1, "medium": 2, "high": 3}[x])
    finding["supporting_evidence_ids"] = sorted(ev_ids)
    finding["supporting_evidence_groups"] = sorted(groups)
    finding["independent_evidence_groups"] = len(groups)
    finding["independent_source_types"] = sorted(families)
    finding["independent_source_type_count"] = len(families)
    finding["duplicate_source_groups"] = duplicate_groups
    finding["duplicate_source_tools_not_independent"] = bool(duplicate_groups)
    finding["record_count"] = len(records)
    finding["related_correlation_contradiction_ids"] = related_contradictions
    finding["unresolved_contradiction_ids"] = unresolved
    finding["confidence_dimensions"] = dims
    finding["confidence"] = overall
    finding["confidence_factors"] = factors
    finding["supporting_record_details"] = [
        {"record_id": r["record_id"], "ingestion_id": r["ingestion_id"], "source_tool": r["source_tool"],
         "artifact_type": r["artifact_type"], "source_relative_path": r["source_relative_path"],
         "source_sha256": r["source_sha256"],         "evidence_ids": r["evidence_ids"], "evidence_status": r["evidence_status"],
         "hostname": r.get("hostname"), "timestamp_utc": r["primary_timestamp_utc"], "time_quality": r["time_quality"]} for r in records[:100]
    ]
    return {"records": records, "groups": sorted(groups), "families": sorted(families), "det_only": det_only,
            "any_untimed": any_untimed, "unresolved": unresolved, "duplicate_groups": duplicate_groups}


def _lower(a: str, cap: str) -> str:
    order = {"none": 0, "low": 1, "medium": 2, "high": 3}
    return cap if order[a] > order[cap] else a


def add_finding(root, case_id: str, actor: str, payload: dict) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    status = payload.get("status") or "hypothesis"
    if status not in ("observation", "hypothesis"):
        raise Phase4IError("PROMOTION_REQUIRED", "New findings must start as observation or hypothesis; use finding-promote with analyst review")
    if not payload.get("title") or not payload.get("description"):
        raise Phase4IError("INVALID_FINDING", "title and description are required")
    scope = payload.get("claim_scope") or "narrow_technical_fact"
    if scope not in CLAIM_SCOPES:
        raise Phase4IError("INVALID_FINDING", f"claim_scope must be one of {sorted(CLAIM_SCOPES)}")
    severity = payload.get("severity") or "info"
    if severity not in SEVERITIES:
        raise Phase4IError("INVALID_FINDING", f"severity must be one of {sorted(SEVERITIES)}")
    timeline_events = _validate_timeline_event_ids(case_dir, case_id, payload.get("timeline_event_ids", []))
    store = load_store(case_dir, case_id)
    finding = {
        "finding_id": _next_finding_id(store),
        "case_id": case_id,
        "title": str(payload["title"])[:300],
        "description": str(payload["description"])[:4000],
        "status": status,
        "claim_scope": scope,
        "severity": severity,
        "supporting_record_refs": list(dict.fromkeys(payload.get("supporting_record_refs", [])))[:MAX_RECORD_REFS],
        "contradictory_record_refs": list(dict.fromkeys(payload.get("contradictory_record_refs", []))),
        "contradiction_ids": list(dict.fromkeys(payload.get("contradiction_ids", []))),
        "resolved_contradictions": [],
        "related_entities": payload.get("related_entities", []),
        "timeline_event_ids": timeline_events,
        "mitre_mappings": payload.get("mitre_mappings", []),
        "alternatives": payload.get("alternatives", []),
        "evidence_gaps": payload.get("evidence_gaps", []),
        "limitations": payload.get("limitations", []),
        "recommended_actions": payload.get("recommended_actions", []),
        "investigation_id": payload.get("investigation_id"),
        "workflow_hypothesis_id": payload.get("workflow_hypothesis_id"),
        "workflow_evidence_refs": payload.get("workflow_evidence_refs", []),
        "created_at": now_iso(), "updated_at": now_iso(), "created_by": actor,
        "reviewed_by": None, "reviewed_at": None, "review_note": None,
        "promotion_history": [],
    }
    _compute_evidence_and_confidence(case_dir, case_id, finding)
    store.setdefault("findings", []).append(finding)
    save_store(case_dir, store, actor)
    return finding


def list_findings(root, case_id: str, status: str | None = None) -> dict:
    ctx = case_context(root, case_id)
    store = load_store(ctx["case_dir"], case_id)
    items = store.get("findings", [])
    if status:
        if status not in FINDING_STATUSES:
            raise Phase4IError("INVALID_FINDING_STATUS", f"Unknown finding status: {status}")
        items = [f for f in items if f.get("status") == status]
    return {"case_id": case_id, "count": len(items), "summary": _summary(items), "findings": items}


def show_finding(root, case_id: str, finding_id: str) -> dict:
    ctx = case_context(root, case_id)
    store = load_store(ctx["case_dir"], case_id)
    for f in store.get("findings", []):
        if f.get("finding_id") == finding_id:
            return f
    raise Phase4IError("FINDING_NOT_FOUND", f"Finding not found: {finding_id}")


def _summary(items: list[dict]) -> dict:
    from collections import Counter
    return {"total": len(items), "by_status": dict(Counter(f.get("status") for f in items)),
            "by_severity": dict(Counter(f.get("severity") for f in items)),
            "by_claim_scope": dict(Counter(f.get("claim_scope") for f in items)),
            "by_confidence": dict(Counter(f.get("confidence") for f in items))}


def update_finding(root, case_id: str, finding_id: str, actor: str, updates: dict) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    store = load_store(case_dir, case_id)
    f = next((x for x in store.get("findings", []) if x.get("finding_id") == finding_id), None)
    if not f:
        raise Phase4IError("FINDING_NOT_FOUND", f"Finding not found: {finding_id}")
    for key in ("description", "severity", "claim_scope"):
        if key in updates and updates[key] is not None:
            if key == "severity" and updates[key] not in SEVERITIES:
                raise Phase4IError("INVALID_FINDING", "Invalid severity")
            if key == "claim_scope" and updates[key] not in CLAIM_SCOPES:
                raise Phase4IError("INVALID_FINDING", "Invalid claim_scope")
            f[key] = updates[key]
    for key in ("supporting_record_refs", "contradictory_record_refs", "alternatives", "evidence_gaps", "limitations",
                "recommended_actions", "mitre_mappings", "related_entities", "timeline_event_ids", "contradiction_ids"):
        if key in updates and updates[key]:
            if key == "timeline_event_ids":
                validity = _validate_timeline_event_ids(case_dir, case_id, updates[key])
                f[key] = list(dict.fromkeys(list(f.get(key, [])) + validity))
            else:
                existing = list(f.get(key, [])) if isinstance(f.get(key), list) else []
                f[key] = existing + [x for x in updates[key] if x not in existing]
    if updates.get("resolve_contradictions"):
        f["resolved_contradictions"] = sorted(set(f.get("resolved_contradictions", [])) + list(updates["resolve_contradictions"]))
    if updates.get("contradictory_record_refs") and f.get("status") == "confirmed_finding":
        f["status"] = "supported_finding"
        f.setdefault("promotion_history", []).append({"timestamp": now_iso(), "actor": actor, "action": "demoted_for_contradiction",
                                                       "note": "Contradictory evidence added; analyst re-review required."})
    f["updated_at"] = now_iso()
    _compute_evidence_and_confidence(case_dir, case_id, f)
    save_store(case_dir, store, actor)
    return f


def promote_finding(root, case_id: str, finding_id: str, actor: str, new_status: str, reviewer: str,
                    review_note: str, *, deterministic_fact: bool = False, deterministic_basis: str | None = None,
                    rationale: str | None = None) -> dict:
    if new_status not in ("supported_finding", "confirmed_finding"):
        raise Phase4IError("INVALID_PROMOTION", "Promotion target must be supported_finding or confirmed_finding")
    if not str(reviewer or "").strip() or not str(review_note or "").strip():
        raise Phase4IError("ANALYST_REVIEW_REQUIRED", "Promotion requires analyst reviewer and review_note")
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    store = load_store(case_dir, case_id)
    f = next((x for x in store.get("findings", []) if x.get("finding_id") == finding_id), None)
    if not f:
        raise Phase4IError("FINDING_NOT_FOUND", f"Finding not found: {finding_id}")
    ev = _compute_evidence_and_confidence(case_dir, case_id, f)
    if new_status == "supported_finding":
        if not f.get("supporting_record_refs"):
            raise Phase4IError("SUPPORT_REQUIRED", "supported_finding requires at least one verified supporting record reference")
        if f.get("status") == "confirmed_finding":
            raise Phase4IError("INVALID_PROMOTION", "Cannot demote a confirmed finding via promotion")
        f["status"] = "supported_finding"
        f["reviewed_by"] = reviewer
        f["reviewed_at"] = now_iso()
        f["review_note"] = review_note
        f.setdefault("promotion_history", []).append({"timestamp": now_iso(), "actor": actor, "action": "promoted_to_supported_finding",
                                                       "reviewer": reviewer, "review_note": review_note, "rationale": rationale})
        f["updated_at"] = now_iso()
        _compute_evidence_and_confidence(case_dir, case_id, f)
        save_store(case_dir, store, actor)
        return f
    # confirmed_finding
    if f.get("status") != "supported_finding":
        raise Phase4IError("PROMOTION_STAGE_REQUIRED", "confirmed_finding requires prior supported_finding status")
    if f.get("status") == "confirmed_finding":
        raise Phase4IError("ALREADY_CONFIRMED", "Finding is already confirmed")
    if ev["unresolved"] or f.get("contradictory_record_refs"):
        raise Phase4IError("UNRESOLVED_CONTRADICTION", "Cannot confirm with unresolved contradictory evidence", details={"contradictions": ev["unresolved"]})
    scope = f.get("claim_scope") or "narrow_technical_fact"
    indep_types = len(ev["families"])
    indep_groups = len(ev["groups"])
    if not f.get("supporting_record_refs"):
        raise Phase4IError("SUPPORT_REQUIRED", "confirmed_finding requires supporting record references")
    if deterministic_fact:
        if not str(deterministic_basis or "").strip():
            raise Phase4IError("DETERMINISTIC_BASIS_REQUIRED", "deterministic_fact requires deterministic_basis")
        if scope not in ("observation", "narrow_technical_fact"):
            raise Phase4IError("DETERMINISTIC_SCOPE_REQUIRED", "Deterministic single-source confirmation is limited to observation/narrow_technical_fact scope")
    elif not (indep_types >= 2 and indep_groups >= 2):
        raise Phase4IError("CORROBORATION_REQUIRED",
                           "confirmed_finding requires at least two materially independent source types/evidence groups or a validated deterministic narrow fact",
                           details={"independent_source_types": ev["families"], "independent_evidence_groups": ev["groups"]})
    if scope in ("compromise_or_impact", "intent", "human_attribution", "authorization") and indep_types < 2:
        raise Phase4IError("CORROBORATION_REQUIRED", "Broad claims require at least two materially independent source types")
    f["status"] = "confirmed_finding"
    f["reviewed_by"] = reviewer
    f["reviewed_at"] = now_iso()
    f["review_note"] = review_note
    f["confirmation_basis"] = {
        "deterministic_fact": bool(deterministic_fact),
        "deterministic_basis": deterministic_basis if deterministic_fact else None,
        "independent_source_types": ev["families"],
        "independent_evidence_groups": ev["groups"],
        "rationale": rationale,
    }
    f.setdefault("promotion_history", []).append({"timestamp": now_iso(), "actor": actor, "action": "promoted_to_confirmed_finding",
                                                   "reviewer": reviewer, "review_note": review_note, "rationale": rationale,
                                                   "deterministic_fact": bool(deterministic_fact)})
    f["updated_at"] = now_iso()
    _compute_evidence_and_confidence(case_dir, case_id, f)
    save_store(case_dir, store, actor)
    return f


def sync_workflow_hypotheses(root, case_id: str, actor: str) -> dict:
    ctx = case_context(root, case_id)
    case_dir = ctx["case_dir"]
    investigations = load_investigations(case_dir)
    store = load_store(case_dir, case_id)
    existing_keys = {(f.get("investigation_id"), f.get("workflow_hypothesis_id")) for f in store.get("findings", []) if f.get("workflow_hypothesis_id")}
    created, skipped = [], 0
    for inv in investigations:
        inv_id = inv.get("investigation_id")
        for hyp in inv.get("hypotheses", []):
            skill_key = (inv_id, hyp.get("hypothesis_id"))
            if skill_key in existing_keys:
                skipped += 1
                continue
            finding = {
                "finding_id": _next_finding_id(store),
                "case_id": case_id,
                "title": f"Workflow hypothesis {hyp.get('hypothesis_id')} from {inv_id}",
                "description": str(hyp.get("statement") or "")[:4000],
                "status": "hypothesis",
                "claim_scope": "behavioral_inference",
                "severity": "info",
                "supporting_record_refs": [],
                "contradictory_record_refs": [],
                "contradiction_ids": [],
                "resolved_contradictions": [],
                "related_entities": [],
                "timeline_event_ids": [],
                "mitre_mappings": [],
                "alternatives": hyp.get("alternatives", []),
                "evidence_gaps": [],
                "limitations": ["Imported from a Phase 4H workflow hypothesis; no normalized record references were inferred from free-text refs."],
                "recommended_actions": [],
                "investigation_id": inv_id,
                "workflow_hypothesis_id": hyp.get("hypothesis_id"),
                "workflow_evidence_refs": hyp.get("evidence_refs", []),
                "workflow_hypothesis_status": hyp.get("status"),
                "created_at": now_iso(), "updated_at": now_iso(), "created_by": actor,
                "reviewed_by": None, "reviewed_at": None, "review_note": None,
                "promotion_history": [{"timestamp": now_iso(), "actor": actor, "action": "imported_from_workflow"}],
            }
            _compute_evidence_and_confidence(case_dir, case_id, finding)
            store["findings"].append(finding)
            existing_keys.add(skill_key)
            created.append(finding["finding_id"])
    if created:
        save_store(case_dir, store, actor)
    return {"case_id": case_id, "imported": len(created), "imported_finding_ids": created, "skipped_existing": skipped,
            "investigations_scanned": len(investigations)}
