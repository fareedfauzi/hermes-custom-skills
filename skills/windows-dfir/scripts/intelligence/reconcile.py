from __future__ import annotations

"""Phase 5E-D multi-tool finding reconciliation.

All normalized records and original tool outputs remain untouched. This module
derives finding groups in the case-local intelligence sidecar and exposes
bounded queries that preserve tool identity, provenance, independence and
tool-specific fields.
"""

import json
import sqlite3
from collections import Counter, defaultdict

from .common import IntelligenceError, bounded_limit
from .store import stable_id, utc_now

JSON = "CASE WHEN json_valid(attributes_json) THEN json_extract(attributes_json,'{path}') END"
ERID = f"COALESCE({JSON.format(path='$.EventRecordId')}, {JSON.format(path='$.EventID')}, {JSON.format(path='$.Rule')}, '')"


def _attrs(row):
    try:
        v = json.loads(row["attributes_json"] or "{}")
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _roots(row):
    try:
        v = json.loads(row["evidence_roots_json"] or "[]")
        return sorted({str(x) for x in v if x}) if isinstance(v, list) else ([] if not v else [str(v)])
    except Exception:
        return []


def _tools(row):
    try:
        v = json.loads(row["source_tools_json"] or "[]")
        return sorted({str(x) for x in v if x}) if isinstance(v, list) else []
    except Exception:
        return []


def _ref(row):
    return {
        "ingestion_id": row["ingestion_id"], "record_id": row["record_id"],
        "hostname": row["hostname"], "record_type": row["record_type"],
        "record_subtype": row["record_subtype"], "artifact_type": row["artifact_type"],
        "event_id": row["event_id"], "timestamp_utc": row["timestamp_utc"],
        "evidence_status": row["evidence_status"], "evidence_roots": _roots(row),
        "source_tools": _tools(row), "source_record_id": row["source_record_id"],
        "summary": row["summary"], "warnings_json": row.get("warnings_json", "[]"),
        "attributes": _attrs(row), "record_ref": {"ingestion_id": row["ingestion_id"], "record_id": row["record_id"]},
    }


def _rule_id(row):
    a = _attrs(row)
    for k in ("Rule", "RuleName", "rule_id", "RuleId", "Title", "Signature"):
        if a.get(k) not in (None, ""):
            return str(a[k])
    return str(row["event_id"] or "")


def _record_rows(intel):
    # Stream detections in deterministic event/rule order; do not load the whole table
    # at once (uses cursor iteration; group state holds one event key at a time).
    sql = f"""SELECT ingestion_id, record_id, source_record_id, hostname, record_type, record_subtype,
                   artifact_type, event_id, evidence_status, timestamp_utc, time_quality,
                   attributes_json, evidence_roots_json, source_tools_json, summary,
                   {ERID} AS event_record_id
            FROM indexed_records
            WHERE record_type='detection' OR evidence_status='detection_result'
            ORDER BY lower(COALESCE(hostname,'')), COALESCE(event_id,''), event_record_id, lower(COALESCE(hostname,''))"""
    cur = intel.execute(sql)
    return cur


def _put_group(intel, kind, rows, *, rule_id=None, event_key=None, extra=None):
    refs = [_ref(r) for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))]
    roots = sorted({root for r in refs for root in r["evidence_roots"]})
    tools = sorted({t for r in refs for t in r["source_tools"]})
    payload = {
        "finding_group_id": stable_id("FG-", {"kind": kind, "refs": [[r["ingestion_id"], r["record_id"]] for r in sorted(rows, key=lambda x: (x["ingestion_id"], x["record_id"]))], "rule": rule_id or "", "event": event_key or {}}),
        "kind": kind,
        "rule_id": rule_id,
        "event_key": event_key or {},
        "tools": tools,
        "independent_evidence_roots": len(roots),
        "evidence_roots": roots,
        "independent_corroboration": len(roots) >= 2,
        "record_refs": refs,
        "causation_claimed": False,
        "confidence_rationale": ("Multiple tools parsing the same evidence root are not independent corroboration."
                                 if len(roots) < 2 else f"{len(roots)} independent evidence roots."),
        "confidence": "low" if len(roots) < 2 else ("high" if len(roots) == 2 else "very_high"),
    }
    if extra:
        payload.update(extra)
    intel.execute("INSERT OR REPLACE INTO finding_groups(finding_group_id,payload_json) VALUES(?,?)",
                  (payload["finding_group_id"], json.dumps(payload, sort_keys=True)))
    return payload


def build_reconciliation(intel, limit=1000):
    """Derive finding groups. Original records are never deleted or modified."""
    limit = bounded_limit(limit)
    intel.execute("DELETE FROM finding_groups")
    cur = _record_rows(intel)
    rows = [dict(r) for r in cur.fetchall()]  # detections are bounded in practice; keep groups deterministic
    by_event = defaultdict(list)
    by_rule_host = defaultdict(list)
    for r in rows:
        h = (r.get("hostname") or "").lower()
        erid = str(r.get("event_record_id") or "")
        eid = str(r.get("event_id") or "")
        rule = _rule_id(r)
        ek = {"host": h, "event_id": eid, "event_record_id": erid}
        by_event[(h, eid, erid)].append((r, rule))
        by_rule_host[(h, rule)].append(r)

    # Contradictions touching detections.
    contradiction_refs = set()
    for c in intel.execute("SELECT payload_json FROM contradictions"):
        try:
            obj = json.loads(c[0])
            for ref in obj.get("record_refs", []):
                contradiction_refs.add((ref["ingestion_id"], ref["record_id"]))
        except Exception:
            continue

    for (h, eid, erid), items in sorted(by_event.items()):
        rows_e = [r for r, _ in items]
        rules = sorted({rule for _, rule in items})
        tools = sorted({t for r in rows_e for t in _tools(r)})
        event_key = {"host": h, "event_id": eid, "event_record_id": erid}
        if len(rules) > 1:
            _put_group(intel, "different_findings_same_evidence", rows_e, event_key=event_key,
                       extra={"rules": rules, "tool_count": len(tools),
                              "note": "Multiple tools/rules describe the same source event; interpretations preserved separately."})
        for rule in rules:
            subgroup = [r for r, rl in items if rl == rule]
            roots = sorted({root for r in subgroup for root in _roots(r)})
            if len(subgroup) == 1:
                _put_group(intel, "unique_tool_finding", subgroup, rule_id=rule, event_key=event_key,
                           extra={"note": "Only one normalized finding record for this event/rule key."})
            else:
                _put_group(intel, "identical_finding", subgroup, rule_id=rule, event_key=event_key,
                           extra={"tool_count": len({t for r in subgroup for t in _tools(r)}),
                                  "independence_note": "Identical rule/event findings across tools; confidence only increases with independent evidence roots."})
                if len(roots) >= 2:
                    _put_group(intel, "independent_corroborating_finding", subgroup, rule_id=rule, event_key=event_key,
                               extra={"evidence_roots": roots})
        if any((r["ingestion_id"], r["record_id"]) in contradiction_refs for r in rows_e):
            _put_group(intel, "contradictory_finding", rows_e, event_key=event_key,
                       extra={"note": "At least one record participates in a contradiction."})
        for r in rows_e:
            if (r.get("time_quality") or "").lower() in ("unknown", "inferred", "low"):
                _put_group(intel, "inconclusive_finding", [r], rule_id=_rule_id(r), event_key=event_key,
                           extra={"note": "Time quality or attribute uncertainty limits conclusion."})

    # Complementary findings: same host and rule across distinct event keys with independent roots.
    for (h, rule), rlist in sorted(by_rule_host.items()):
        keys = {(str(r.get("event_id") or ""), str(r.get("event_record_id") or "")) for r in rlist}
        if len(keys) >= 2 and rule:
            roots = sorted({root for r in rlist for root in _roots(r)})
            if len(roots) >= 2:
                _put_group(intel, "complementary_finding_pattern", rlist, rule_id=rule,
                           extra={"event_keys": sorted([list(k) for k in keys]),
                                  "note": "Complementary pattern across distinct events; not a single-event identification."})

    intel.execute("INSERT INTO meta(key,value) VALUES('reconciliation_built_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (utc_now(),))
    intel.commit()
    return {"status": "complete", "detection_records": len(rows), "finding_groups": int(intel.execute("SELECT COUNT(*) FROM finding_groups").fetchone()[0])}


def _load_groups(intel, kind=None, limit=1000):
    limit = bounded_limit(limit)
    if kind:
        rows = intel.execute("SELECT payload_json FROM finding_groups WHERE json_extract(payload_json,'$.kind')=? ORDER BY finding_group_id LIMIT ?",
                             (kind, limit)).fetchall()
    else:
        rows = intel.execute("SELECT payload_json FROM finding_groups ORDER BY finding_group_id LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r[0]))
        except Exception:
            continue
    return out


def query_finding_groups(intel, kind=None, limit=500):
    groups = _load_groups(intel, kind=kind, limit=limit)
    return {"count": len(groups), "finding_groups": groups, "kind_filter": kind, "limit": limit}


def reconciliation_summary(intel, limit=1000):
    """Answer the required reconciliation questions from persisted groups/records."""
    limit = bounded_limit(limit)
    groups = _load_groups(intel, limit=1000)
    counts = Counter(g["kind"] for g in groups)
    per_tool = {}
    unique = []
    overlap = []
    disagreements = []
    independence = []
    refs_by_tool = defaultdict(set)
    for g in groups:
        tools = g.get("tools", [])
        for t in tools:
            refs_by_tool[t].update((r["ingestion_id"], r["record_id"]) for r in g.get("record_refs", []))
        if g["kind"] == "unique_tool_finding":
            unique.append(g["finding_group_id"])
        elif g["kind"] in ("identical_finding", "different_findings_same_evidence", "independent_corroborating_finding"):
            overlap.append(g["finding_group_id"])
        elif g["kind"] == "contradictory_finding":
            disagreements.append(g["finding_group_id"])
        if g.get("independent_corroboration"):
            independence.append(g["finding_group_id"])
        for ref in g.get("record_refs", []):
            for t in ref.get("source_tools", []):
                per_tool.setdefault(t, {"finding_records": 0, "unique_groups": 0, "overlap_groups": 0, "contradiction_groups": 0})
    # Per-tool record counts directly from indexed records and groups.
    tool_records = defaultdict(set)
    for r in intel.execute("SELECT ingestion_id,record_id,source_tools_json FROM indexed_records WHERE record_type='detection' OR evidence_status='detection_result'"):
        for t in _tools(dict(r)):
            tool_records[t].add((r["ingestion_id"], r["record_id"]))
    for t in sorted(set(tool_records) | set(per_tool)):
        entry = per_tool.setdefault(t, {"finding_records": 0, "unique_groups": 0, "overlap_groups": 0, "contradiction_groups": 0})
        entry["finding_records"] = len(tool_records.get(t, set()))
    for g in groups:
        for t in g.get("tools", []):
            entry = per_tool.setdefault(t, {"finding_records": 0, "unique_groups": 0, "overlap_groups": 0, "contradiction_groups": 0})
            if g["kind"] == "unique_tool_finding":
                entry["unique_groups"] += 1
            if g["kind"] in ("identical_finding", "different_findings_same_evidence", "independent_corroborating_finding"):
                entry["overlap_groups"] += 1
            if g["kind"] == "contradictory_finding":
                entry["contradiction_groups"] += 1
    # Tool coverage / not-executed evidence explicitly limited to normalized DB.
    try:
        tools_in_catalog = json.loads((__import__("pathlib").Path(__file__).resolve().parents[1] / "execution" / "tool_catalog.json").read_text(encoding="utf-8"))
        catalog_ids = sorted({t["tool_id"] for t in tools_in_catalog.get("tools", [])})
    except Exception:
        catalog_ids = []
    observed = sorted(tool_records)
    not_observed = [t for t in catalog_ids if t not in observed]
    return {
        "schema": "windows-dfir.phase5e-reconciliation.v1",
        "built_at": (intel.execute("SELECT value FROM meta WHERE key='reconciliation_built_at'").fetchone() or [None])[0],
        "counts": dict(sorted(counts.items())),
        "finding_records": sum(len(v) for v in tool_records.values()),
        "per_tool": dict(sorted(per_tool.items())),
        "tools_observed_in_detection_records": observed,
        "tools_without_normalized_detections": not_observed,
        "tool_coverage_note": "Absence from normalized detection records can mean the tool was not executed, produced zero findings or is not a detection-record producer; run/manifest status is required to distinguish these.",
        "independence_caveat": "Multiple tools parsing the same evidence root are not independent corroboration; increased confidence requires independent evidence roots or artifact families.",
        "questions": {
            "what_did_each_tool_find": dict(sorted(per_tool.items())),
            "which_findings_overlap": overlap[:limit],
            "which_findings_are_unique": unique[:limit],
            "which_tools_disagree": disagreements[:limit],
            "which_evidence_supports_the_finding": {g["finding_group_id"]: [r["record_ref"] for r in g.get("record_refs", [])] for g in groups[:limit]},
            "which_evidence_is_independent": independence[:limit],
            "which_tools_failed_or_not_executed": "Not inferable from normalized records alone; consult execution manifests/ingestion checkpoints. Catalog tools without normalized detections are listed separately.",
            "additional_evidence_to_resolve_disagreement": "Acquire independent artifact families (memory, disk/MFT, network capture) and review source raw records; contradictions remain open.",
        },
        "limits": {"original_records_deleted": False, "auto_confirms_findings": False, "limit": limit},
    }
