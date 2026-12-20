from __future__ import annotations

"""Phase 5F-B structural and provenance verification for canonical reports.

Verification proves schema/reference/provenance consistency only. A valid
reference does not prove that the referenced evidence semantically supports the
conclusion; analyst review remains required for significant conclusions.
"""

import hashlib
import json
import sqlite3
from pathlib import Path

from correlation.common import case_context, load_evidence_map
from reporting.unified import (CONCLUSION_CLASSES, CONFIDENCE_LABELS, FINDING_STATUSES, REPORT_SCHEMA,
                               REPORT_TYPES, SECTION_STATUSES)
from reporting.findings import load_store as load_findings_store


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_report(report):
    if isinstance(report, dict):
        return report, None
    p = Path(report)
    if p.is_dir():
        p = p / "report.json"
    return json.loads(p.read_text(encoding="utf-8")), p.parent


def verify_report(report, root=None, case_id=None):
    obj, report_dir = _load_report(report)
    checks = []

    def check(code, condition, detail=""):
        checks.append({"code": code, "passed": bool(condition), "detail": str(detail)[:700]})

    case = case_id or obj.get("case_id")
    check("schema_present", obj.get("schema") == REPORT_SCHEMA, obj.get("schema"))
    check("case_scope", bool(case) and obj.get("case_id") == case, {"report": obj.get("case_id"), "expected": case})
    check("report_type_valid", obj.get("report_type") in REPORT_TYPES, obj.get("report_type"))
    check("report_id_and_revision_present", bool(obj.get("report_id")) and isinstance(obj.get("revision"), int) and obj.get("revision") >= 1)
    check("state_valid", obj.get("state") in ("draft", "reviewed", "finalized"), obj.get("state"))
    check("metadata_present", isinstance(obj.get("metadata"), dict))
    check("limitations_present", isinstance(obj.get("limitations"), list) and len(obj["limitations"]) > 0)
    sections = obj.get("sections") or []
    check("sections_present", isinstance(sections, list) and len(sections) > 0, len(sections) if isinstance(sections, list) else type(sections).__name__)
    check("section_statuses_valid", all(s.get("status") in SECTION_STATUSES for s in sections if isinstance(s, dict)),
          [s.get("status") for s in sections if isinstance(s, dict) and s.get("status") not in SECTION_STATUSES][:5])
    if obj.get("report_type") == "full_technical":
        ids = [s.get("section_id") for s in sections]
        expected = [f"F{i:02d}" for i in range(1, 36)]
        check("full_technical_all_35_sections", all(x in ids for x in expected),
              [x for x in expected if x not in ids])
    canonical = obj.get("canonical_state") or {}
    refs = canonical.get("evidence_refs") or {}
    check("evidence_ref_registry_present", isinstance(refs, dict) and (len(refs) > 0 or not sections), len(refs))
    bad_ref_fields = []
    cross_case = []
    for rid, ref in refs.items():
        if not isinstance(ref, dict):
            bad_ref_fields.append({"ref_id": rid, "reason": "not_object"})
            continue
        required = ("ref_id", "kind", "case_id")
        if any(not ref.get(k) for k in required) or not (ref.get("evidence_id") or ref.get("record_id") or ref.get("source_sha256")):
            bad_ref_fields.append({"ref_id": rid, "missing": [k for k in required if not ref.get(k)]})
        if ref.get("case_id") != obj.get("case_id"):
            cross_case.append({"ref_id": rid, "case_id": ref.get("case_id")})
    check("evidence_ref_fields_and_anchors", not bad_ref_fields, bad_ref_fields[:10])
    check("no_cross_case_evidence_refs", not cross_case, cross_case[:10])
    # All references used in sections, findings, conclusions exist.
    used = []
    for s in sections:
        used += list(s.get("evidence_refs") or [])
        for item in s.get("items") or []:
            if isinstance(item, dict):
                used += list(item.get("evidence_refs") or [])
    findings = canonical.get("findings") or []
    conclusions = canonical.get("conclusions") or []
    for f in findings:
        used += list(f.get("evidence_refs") or [])
    for c in conclusions:
        used += list(c.get("evidence_refs") or [])
    missing_refs = sorted({r for r in used if r not in refs})
    check("all_used_refs_resolve", not missing_refs, missing_refs[:15])
    check("findings_statuses_valid", all(f.get("status") in FINDING_STATUSES for f in findings),
          [f.get("finding_id") for f in findings if f.get("status") not in FINDING_STATUSES][:10])
    check("confidence_labels_valid", all(f.get("confidence") in CONFIDENCE_LABELS or f.get("confidence") is None for f in findings),
          [f.get("confidence") for f in findings if f.get("confidence") not in CONFIDENCE_LABELS and f.get("confidence") is not None][:10])
    check("conclusion_classes_valid", all(c.get("classification") in CONCLUSION_CLASSES for c in conclusions),
          [c.get("classification") for c in conclusions if c.get("classification") not in CONCLUSION_CLASSES][:10])
    missing_concl_refs = [c.get("conclusion_id") for c in conclusions if not c.get("evidence_refs")]
    check("conclusions_have_evidence_refs", not missing_concl_refs, missing_concl_refs[:10])
    unsupported = [c.get("conclusion_id") for c in conclusions if c.get("classification") == "unsupported_assertion"]
    check("no_unsupported_assertion_conclusions", not unsupported, unsupported[:10])
    unreviewed_confirmed = [f.get("finding_id") for f in findings
                            if f.get("status") == "confirmed_finding" and not (f.get("review") or {}).get("reviewed_by")]
    check("confirmed_findings_have_analyst_review", not unreviewed_confirmed, unreviewed_confirmed[:10])
    contradictory_confirmed = [f.get("finding_id") for f in findings
                               if f.get("status") == "confirmed_finding" and f.get("unresolved_contradiction_ids")]
    check("confirmed_conclusions_not_contradictory", not contradictory_confirmed, contradictory_confirmed[:10])
    contradictions = canonical.get("intelligence", {}).get("contradictions") or []
    if obj.get("report_type") == "full_technical":
        f30 = next((s for s in sections if s.get("section_id") == "F30"), None)
        f30_text = json.dumps(f30 or {}, default=str)
        missing_con = [c.get("contradiction_id") for c in contradictions if c.get("contradiction_id") and c.get("contradiction_id") not in f30_text]
        check("contradictions_surfaced_in_report", not missing_con, missing_con[:10])
    # Independence assumption checks.
    indep_bad = []
    for f in findings:
        if f.get("duplicate_source_groups") and not f.get("duplicate_source_tools_not_independent"):
            indep_bad.append(f.get("finding_id"))
        if f.get("duplicate_source_tools_not_independent") and f.get("independent_evidence_groups", 0) > 1 and len(f.get("duplicate_source_groups", [])) >= f.get("independent_evidence_groups", 0):
            # Warn as failure only when duplicate source roots are the whole independent set.
            indep_bad.append(f.get("finding_id"))
    check("evidence_independence_flags_consistent", not indep_bad, indep_bad[:10])
    # Case-local disk verification where possible.
    if root and case:
        try:
            ctx = case_context(root, case)
            case_dir = ctx["case_dir"]
            ev_map = load_evidence_map(case_dir)
            bad_ev, missing_evidence = [], []
            for rid, ref in refs.items():
                if ref.get("kind") == "evidence" and ref.get("evidence_id"):
                    eid = ref["evidence_id"]
                    if eid not in ev_map:
                        missing_evidence.append({"ref_id": rid, "evidence_id": eid})
                    elif ref.get("source_sha256") and (ev_map[eid].get("sha256") or "").lower() != str(ref["source_sha256"]).lower():
                        bad_ev.append({"ref_id": rid, "evidence_id": eid})
            check("referenced_evidence_exists", not missing_evidence, missing_evidence[:10])
            check("referenced_evidence_hash_matches", not bad_ev, bad_ev[:10])
            state_sha = canonical.get("evidence", {}).get("source_db_sha256")
            db = case_dir / "parsed" / "case.sqlite3"
            if state_sha and db.is_file():
                check("report_source_state_not_stale", _sha_file(db) == state_sha,
                      {"report": state_sha, "current": _sha_file(db)})
            # Normalized record refs must exist in source DB (or index if source absent).
            rec_ids = [(ref.get("ingestion_id"), ref.get("record_id")) for ref in refs.values()
                       if ref.get("kind") == "normalized_record" and ref.get("record_id")]
            missing_recs = []
            if rec_ids and db.is_file():
                conn = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
                try:
                    for iid, rid in rec_ids[:500]:
                        row = conn.execute("SELECT 1 FROM records WHERE record_id=? AND (? IS NULL OR ingestion_id=?) LIMIT 1",
                                           (rid, iid, iid)).fetchone()
                        if not row:
                            missing_recs.append({"ingestion_id": iid, "record_id": rid})
                finally:
                    conn.close()
            check("referenced_normalized_records_exist", not missing_recs, missing_recs[:10])
            # Findings match findings store where store exists.
            try:
                store = load_findings_store(case_dir, case)
                smap = {f["finding_id"]: f for f in store.get("findings", [])}
                mismatch = [f.get("finding_id") for f in findings if f.get("finding_id") in smap and
                            (f.get("status") != smap[f["finding_id"]].get("status") or
                             f.get("confidence") != smap[f["finding_id"]].get("confidence"))]
                extra = [f.get("finding_id") for f in findings if f.get("finding_id") not in smap]
                check("findings_match_case_store", not mismatch and not extra, {"mismatch": mismatch, "not_in_store": extra})
            except Exception as exc:
                check("findings_store_available", False, str(exc)[:200])
            if report_dir:
                exports = obj.get("exports") or {}
                bad_exports = []
                for name, meta in exports.items():
                    if name == "report.json":
                        continue
                    p = report_dir / meta.get("relative_path", "")
                    if not p.is_file() or _sha_file(p) != meta.get("sha256"):
                        bad_exports.append(name)
                check("export_hashes_match", not bad_exports, bad_exports[:10])
        except Exception as exc:
            check("case_local_verification_available", False, str(exc)[:300])
    passed = all(c["passed"] for c in checks)
    return {
        "schema": "windows-dfir.phase5f-report-verification.v1",
        "report_id": obj.get("report_id"), "revision": obj.get("revision"),
        "case_id": obj.get("case_id"), "passed": passed,
        "scope": "structural_and_provenance_consistency",
        "semantic_limitation": "A valid evidence reference does not automatically prove that the referenced evidence supports the conclusion. Semantic correctness requires analyst review.",
        "summary": {"total_checks": len(checks), "passed_checks": sum(1 for c in checks if c["passed"]),
                    "failed_checks": sum(1 for c in checks if not c["passed"])},
        "checks": checks,
    }
