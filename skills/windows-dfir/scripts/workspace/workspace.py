#!/usr/bin/env python3
"""Phase 5B Workspace Engine: additive per-case read-model, indexes, coverage, comparison and bounded queries."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
from pathlib import Path

from .common import (SCRIPTS_DIR, WorkspaceError, case_dir, ensure_workspace_db, readonly_db, now_iso,
                     read_json, sha256_file, write_json_atomic_safe)  # noqa: F401

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
from normalization.errors import NormalizationError  # noqa: E402
from normalization.sqlite_store import aggregate, query_records  # noqa: E402

TOOL_CATALOG = SCRIPTS_DIR / "execution" / "tool_catalog.json"
PARSER_REGISTRY_DOC = None

KIND_TO_CLASS = {
    "evtx": "evtx",
    "registry_hive": "registry_hive", "amcache": "registry_hive", "shimcache": "registry_hive",
    "prefetch": "prefetch", "mft": "mft", "usn_journal": "mft",
    "disk_image_e01": "disk_image", "disk_image_ex01": "disk_image", "disk_image_l01": "disk_image",
    "disk_image_vhd": "disk_image", "disk_image_vhdx": "disk_image", "disk_image_vmdk": "disk_image",
    "disk_image_vdi": "disk_image", "raw_image": "disk_image",
    "memory_dump": "memory_dump", "pcap": "pcap", "pcapng": "pcap",
    "archive_zip": "archive", "archive_7z": "archive", "archive_other": "archive",
    "collection_kape": "collection_kape", "collection_velociraptor": "collection_velociraptor",
    "browser_profile": "browser_profile", "browser_history": "browser_profile",
    "application_log": "log", "text_data": "log", "lnk": "lnk", "sqlite": "sqlite",
    "document": "document", "other": "other", "srum": "srum", "wxt": "wxt", "ole": "ole",
}
CLASS_TO_TOOLS = {
    "evtx": ["evtxecmd", "hayabusa", "chainsaw", "apt-hunter", "zircolite", "takajo"],
    "registry_hive": ["recmd", "regripper", "appcompatcacheparser", "amcacheparser", "rla", "juntei"],
    "prefetch": ["pecmd", "juntei"],
    "mft": ["mftecmd", "rbcmd"],
    "disk_image": [],
    "archive": ["7-zip"],
    "pcap": ["tshark"],
    "browser_profile": ["hindsight", "sqlecmd", "juntei"],
    "log": ["ripgrep"],
    "lnk": ["lecmd"],
    "sqlite": ["sqlecmd", "juntei"],
    "memory_dump": ["memprocfs", "volatility-3"],
    "srum": ["srumecmd"],
    "wxt": ["wxtcmd"],
    "ole": ["oledump"],
}
CLASS_MANUAL = {
    "evtx": ["fulleventlogview", "event-log-explorer", "irflow-timeline-windows"],
    "disk_image": ["ftk-imager", "autopsy", "arsenal-image-mounter", "hxd"],
    "memory_dump": ["magnet-ram-capture", "volatility-workbench"],
    "registry_hive": ["registry-explorer", "registry-explorer", "hxd"],
    "prefetch": ["timeline-explorer", "irflow-timeline-windows"],
    "browser_profile": ["browsinghistoryview", "db-browser-for-sqlite"],
    "mft": ["timeline-explorer"],
    "pcap": ["wireshark", "networkminer"],
    "archive": ["cyberchef", "hxd"],
    "other": ["cyberchef"],
}
UNVALIDATED_CANDIDATES = {"evtx": []}


def _catalog() -> dict:
    if not TOOL_CATALOG.is_file():
        return {"tools": []}
    return json.loads(TOOL_CATALOG.read_text(encoding="utf-8-sig"))


def validated_tool_ids() -> set[str]:
    return {t["tool_id"] for t in _catalog().get("tools", []) if t.get("execution_status") == "PROCESSING_VALIDATED"}


def evidence_class(rec: dict) -> str:
    k = rec.get("evidence_kind") or ""
    if k in KIND_TO_CLASS:
        return KIND_TO_CLASS[k]
    et = rec.get("evidence_type") or "other"
    return {"evtx": "evtx", "disk_image": "disk_image", "memory_dump": "memory_dump", "hive": "registry_hive",
            "pcap": "pcap", "archive": "archive", "browser_profile": "browser_profile"}.get(et, "other")


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
    os.replace(tmp, path)


def _safe_json(text, default):
    try:
        return json.loads(text) if text else default
    except Exception:
        return default


def _job_result_class(job: dict, record_count: int | None, has_ingestion: bool) -> tuple[str, str | None, str | None]:
    """Return (result_class, failure_class, failure_reason) for an execution job."""
    status = job.get("status")
    code = job.get("error_code") or ""
    if status == "succeeded":
        if has_ingestion:
            if record_count and record_count > 0:
                return "succeeded_with_records", None, None
            return "succeeded_zero_findings", None, None
        return "succeeded_raw_only", "normalization_unavailable", "raw output preserved but no normalized ingestion exists"
    if status == "timed_out":
        return "failed", "timeout", job.get("error_message") or "tool timed out"
    if status == "cancelled":
        return "cancelled", "cancelled", job.get("error_message") or "cancelled"
    if status == "interrupted":
        return "interrupted", "interrupted", job.get("error_message") or "worker interrupted"
    if code == "NO_OUTPUT_PRODUCED":
        return "partial", "no_output", job.get("error_message")
    if code in ("DEPENDENCY_OR_PATH_ERROR", "EVIDENCE_INTEGRITY_FAILED", "EVIDENCE_CHANGED_DURING_RUN"):
        return "failed", "dependency_or_integrity", job.get("error_message")
    if code == "TOOL_EXIT_NONZERO":
        return "failed", "tool_error", job.get("error_message")
    return "failed", "tool_error", job.get("error_message") or code or "tool failed"


def _record_count_for_run(conn, run_id: str) -> tuple[int | None, bool, str | None]:
    row = conn.execute("SELECT ingestion_id, record_count, status FROM ingestions WHERE run_id=? ORDER BY ended_at DESC, ingestion_id DESC LIMIT 1", (run_id,)).fetchone()
    if not row:
        return None, False, None
    return int(row["record_count"]), True, row["ingestion_id"]


def _rule_id(attrs: dict, summary: str | None) -> str | None:
    for k in ("RuleName", "RuleTitle", "Title", "Rule", "rule_name", "rule_id", "SigmaRule"):
        v = attrs.get(k)
        if v not in (None, ""):
            return str(v)[:240]
    return None


def build_workspace(root: Path, case_id: str, actor: str = "workspace") -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    conn, db_path, backups = ensure_workspace_db(case_path, case_id)
    try:
        # Rebuild derived workspace tables atomically for this case. Authoritative evidence/jobs/JSONL stay untouched.
        conn.execute("BEGIN IMMEDIATE")
        for table in ("workspace_evidence_members", "workspace_evidence", "workspace_artifacts", "workspace_tool_runs",
                      "workspace_detections", "workspace_tool_comparison", "workspace_coverage", "workspace_jobs"):
            conn.execute(f"DELETE FROM {table} WHERE case_id=?", (case_id,))
        evidence_recs = []
        for p in sorted((case_path / "evidence").glob("E-*.json")):
            try:
                rec = read_json(p)
            except Exception:
                continue
            if rec.get("case_id") != case_id:
                continue
            evidence_recs.append(rec)
            cls = evidence_class(rec)
            conn.execute(
                """INSERT INTO workspace_evidence(evidence_id,case_id,host_id,hostname,evidence_kind,evidence_type,role,parent_evidence_id,
                   evidence_set_id,source_path,storage_path,size_bytes,sha256,classification_json,collection_json,read_only,status,registered_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (rec.get("evidence_id"), case_id, rec.get("host_id"), rec.get("hostname"), rec.get("evidence_kind") or rec.get("evidence_type") or "other",
                 rec.get("evidence_type") or "other", "derived" if rec.get("derived_from") else "primary",
                 (rec.get("derived_from") or {}).get("parent_evidence_ids", [None])[0] if isinstance(rec.get("derived_from"), dict) else rec.get("parent_evidence_ids", [None])[0] if rec.get("parent_evidence_ids") else None,
                 (rec.get("container") or {}).get("format") and (rec.get("evidence_id") + ":set"),
                 rec.get("source_path"), rec.get("storage_path"), rec.get("size_bytes"), rec.get("sha256"),
                 json.dumps({"classification": rec.get("classification", {}), "class": cls}, ensure_ascii=False),
                 json.dumps({"collection_root": (rec.get("collection") or {}).get("collection_root"),
                             "container": rec.get("container")}, ensure_ascii=False),
                 1, rec.get("status", "registered"), rec.get("registered_at"), now_iso()))
            for m in (rec.get("collection") or {}).get("members", []) or []:
                if m.get("kind") == "file":
                    conn.execute("INSERT OR REPLACE INTO workspace_evidence_members(case_id,evidence_id,relative_path,size_bytes,sha256,role) VALUES(?,?,?,?,?,?)",
                                 (case_id, rec["evidence_id"], m.get("relative_path"), m.get("size_bytes"), m.get("sha256"), "collection_member"))
            for seg in (rec.get("container") or {}).get("segments", []) or []:
                conn.execute("INSERT OR REPLACE INTO workspace_evidence_members(case_id,evidence_id,relative_path,size_bytes,sha256,role) VALUES(?,?,?,?,?,?)",
                             (case_id, rec["evidence_id"], seg.get("name") or seg.get("path"), seg.get("size_bytes"), seg.get("sha256"), "container_segment"))
        # Artifacts from extraction manifest index (and fallback scan).
        artifacts = []
        idx = case_path / "artifacts" / "artifact-index.jsonl"
        lines = []
        if idx.is_file():
            lines = [x for x in idx.read_text(encoding="utf-8").splitlines() if x.strip()]
        for line in lines:
            try:
                entry = json.loads(line)
            except Exception:
                continue
            if entry.get("case_id") != case_id:
                continue
            run_id = entry.get("extraction_run_id")
            root_dir = Path(entry.get("artifact_root", ""))
            for e in entry.get("entries", []):
                rel = e.get("relative_path")
                aid = "A-" + hashlib.sha256(f"{run_id}:{rel}".encode()).hexdigest()[:20]
                artifacts.append({"artifact_id": aid, "case_id": case_id, "evidence_id": entry.get("evidence_id"),
                                  "parent_evidence_id": entry.get("evidence_id"), "extraction_run_id": run_id,
                                  "relative_path": rel, "size_bytes": e.get("size_bytes"), "sha256": e.get("sha256"),
                                  "kind": "artifact", "status": "available", "created_at": entry.get("created_at") or now_iso(),
                                  "provenance": {"absolute_path": str(root_dir / "files" / rel), "manifest_path": entry.get("manifest_path")}})
        for a in artifacts:
            conn.execute("""INSERT OR REPLACE INTO workspace_artifacts(artifact_id,case_id,evidence_id,parent_evidence_id,extraction_run_id,relative_path,size_bytes,sha256,kind,provenance_json,status,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (a["artifact_id"], case_id, a["evidence_id"], a["parent_evidence_id"], a["extraction_run_id"], a["relative_path"], a["size_bytes"], a["sha256"], a["kind"], json.dumps(a["provenance"], ensure_ascii=False), a["status"], a["created_at"]))
        # Tool runs from execution jobs.
        job_run_rows = []
        for jp in sorted((case_path / "execution" / "runs").glob("R-*/job.json")):
            try:
                job = read_json(jp)
            except Exception:
                continue
            if job.get("case_id") != case_id:
                continue
            run_id = job.get("run_id") or jp.parent.name
            rc, has_ing, ing_id = _record_count_for_run(conn, run_id)
            result_class, failure_class, _ = _job_result_class(job, rc, has_ing)
            outputs = job.get("outputs") or []
            started = job.get("started_at") or job.get("queued_at"); ended = job.get("ended_at") or job.get("finished_at")
            duration = None
            try:
                if started and ended:
                    from datetime import datetime
                    duration = round((datetime.fromisoformat(ended.replace("Z", "+00:00")) - datetime.fromisoformat(started.replace("Z", "+00:00"))).total_seconds(), 3)
            except Exception:
                duration = (job.get("progress") or {}).get("elapsed_seconds")
            exe_sha = job.get("executable_sha256")
            if not exe_sha and job.get("tool_path") and Path(job["tool_path"]).is_file():
                try:
                    exe_sha = sha256_file(Path(job["tool_path"]))
                except Exception:
                    exe_sha = None
            manifest = {"job_error_message": job.get("error_message"), "argv": job.get("argv", []),
                        "stdout_path": job.get("stdout_path"), "stderr_path": job.get("stderr_path"),
                        "stdout_sha256": job.get("stdout_sha256"), "stderr_sha256": job.get("stderr_sha256"),
                        "evidence_check": job.get("evidence_check"), "staged_input": job.get("staged_input"),
                        "case_job_id": job.get("case_job_id")}
            row = {"run_id": run_id, "case_id": case_id, "job_id": job.get("case_job_id"), "tool_id": job.get("tool_id"),
                   "tool_name": job.get("tool_name"), "tool_version": job.get("tool_version"), "executable_sha256": exe_sha,
                   "evidence_ids": job.get("evidence_ids") or [], "profile": (job.get("request") or {}).get("profile", "targeted"),
                   "status": job.get("status"), "result_class": result_class, "failure_class": failure_class,
                   "exit_code": job.get("exit_code"), "started_at": started, "ended_at": ended, "duration_seconds": duration,
                   "options": (job.get("request") or {}).get("options") or {}, "rules": job.get("rules") or {},
                   "raw_outputs": outputs, "normalized_ingestion_id": ing_id, "error_code": job.get("error_code"),
                   "error_message": job.get("error_message"), "reused": 0, "parser_version": None,
                   "manifest": manifest, "updated_at": now_iso()}
            job_run_rows.append(row)
        # Include comprehensive skipped tasks from workspace/jobs/*.json; distinguish skipped/unsupported/manual.
        for jp in sorted((case_path / "workspace" / "jobs").glob("*.json")) if (case_path / "workspace" / "jobs").is_dir() else []:
            try:
                pj = read_json(jp)
            except Exception:
                continue
            for task in pj.get("tasks", []) or []:
                if task.get("status") in ("skipped_unsupported", "manual_required", "skipped_missing_evidence", "skipped_not_applicable", "dependency_blocked"):
                    rid = f"SKIP-{pj.get('job_id')}-{task.get('tool_id')}"
                    job_run_rows.append({"run_id": rid, "case_id": case_id, "job_id": pj.get("job_id"), "tool_id": task.get("tool_id"),
                                         "tool_name": task.get("tool_id"), "tool_version": None, "executable_sha256": None,
                                         "evidence_ids": [task.get("evidence_id")], "profile": pj.get("profile", "comprehensive"),
                                         "status": task.get("status"), "result_class": task.get("result_class") or task.get("status"),
                                         "failure_class": task.get("failure_class") or task.get("reason"),
                                         "exit_code": None, "started_at": pj.get("created_at"), "ended_at": pj.get("updated_at"),
                                         "duration_seconds": 0, "options": {}, "rules": {}, "raw_outputs": [], "normalized_ingestion_id": None,
                                         "error_code": task.get("error_code") or task.get("reason"), "error_message": task.get("error_message") or task.get("reason"), "reused": 0,
                                         "parser_version": None, "manifest": {"skip_reason": task.get("reason"), "blocked_by": task.get("blocked_by"), "input_from": task.get("input_from")}, "updated_at": now_iso()})
        run_rows = job_run_rows
        for r in run_rows:
            conn.execute("""INSERT OR REPLACE INTO workspace_tool_runs(run_id,case_id,job_id,tool_id,tool_name,tool_version,executable_sha256,
                          evidence_ids_json,profile,status,result_class,failure_class,exit_code,started_at,ended_at,duration_seconds,
                          options_json,rules_json,raw_outputs_json,normalized_ingestion_id,error_code,error_message,reused,parser_version,manifest_json,updated_at)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (r["run_id"], case_id, r["job_id"], r["tool_id"], r["tool_name"], r["tool_version"], r["executable_sha256"],
                          json.dumps(r["evidence_ids"]), r["profile"], r["status"], r["result_class"], r["failure_class"], r["exit_code"],
                          r["started_at"], r["ended_at"], r["duration_seconds"], json.dumps(r["options"]), json.dumps(r["rules"]),
                          json.dumps(r["raw_outputs"]), r["normalized_ingestion_id"], r["error_code"], r["error_message"], r["reused"],
                          r["parser_version"], json.dumps(r["manifest"], default=str), r["updated_at"]))
        # Detections from normalized latest records (read-only query on same DB tables).
        evidence_sha = {e.get("evidence_id"): e.get("sha256") for e in evidence_recs}
        detection_rows = []
        try:
            det_sql = """SELECT r.*, s.relative_path AS source_relative_path, s.absolute_path AS source_absolute_path
                         FROM v_latest_records r JOIN source_outputs s ON s.source_output_id=r.source_output_id
                         WHERE r.evidence_status='detection_result' OR r.record_type='detection'"""
            for row in conn.execute(det_sql).fetchall():
                d = dict(row); attrs = _safe_json(d.get("attributes_json"), {})
                rid = d["record_id"]; run_id = d["run_id"]
                evid_row = conn.execute("SELECT evidence_id FROM record_evidence WHERE ingestion_id=? AND record_id=? LIMIT 1", (d["ingestion_id"], rid)).fetchone()
                ev_id = evid_row["evidence_id"] if evid_row else None
                ts = d.get("primary_timestamp_utc") or ""
                sec = ts[:19] if ts else ""
                mat = f"{d.get('hostname') or ''}|{d.get('event_id') or ''}|{sec}|{d.get('user_name') or ''}|{d.get('path_normalized') or ''}"
                ckey = "evt:" + hashlib.sha256(mat.encode("utf-8")).hexdigest()[:24]
                det_id = "D-" + hashlib.sha256(f"{run_id}:{rid}".encode()).hexdigest()[:24]
                rule = _rule_id(attrs, d.get("summary"))
                raw_ref = f"{run_id}:{d.get('source_relative_path')}"
                detection_rows.append({"detection_id": det_id, "case_id": case_id, "run_id": run_id, "tool_id": d.get("source_tool") or "",
                                       "tool_version": None, "rule_id": rule, "rule_version": None, "record_id": rid, "evidence_id": ev_id,
                                       "artifact_type": d.get("artifact_type"), "event_id": str(d.get("event_id") or ""),
                                       "hostname": d.get("hostname"), "timestamp_utc": d.get("primary_timestamp_utc"),
                                       "comparison_key": ckey, "raw_output_ref": raw_ref, "summary": d.get("summary"),
                                       "claim": "detection_result", "parser_mapping": f"normalized:{d['ingestion_id']}", "created_at": now_iso()})
        except sqlite3.Error:
            detection_rows = []
        for d in detection_rows:
            conn.execute("""INSERT OR REPLACE INTO workspace_detections(detection_id,case_id,run_id,tool_id,tool_version,rule_id,rule_version,record_id,evidence_id,artifact_type,event_id,hostname,timestamp_utc,comparison_key,raw_output_ref,summary,claim,parser_mapping,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (d["detection_id"], case_id, d["run_id"], d["tool_id"], d["tool_version"], d["rule_id"], d["rule_version"], d["record_id"], d["evidence_id"], d["artifact_type"], d["event_id"], d["hostname"], d["timestamp_utc"], d["comparison_key"], d["raw_output_ref"], d["summary"], d["claim"], d["parser_mapping"], d["created_at"]))
        # Cross-tool comparison: group detections by comparison key; never deduplicate away original rows.
        groups = {}
        for d in detection_rows:
            groups.setdefault(d["comparison_key"], []).append(d)
        comparison_rows = []
        for key, items in groups.items():
            tools = sorted({x["tool_id"] for x in items if x["tool_id"]})
            evids = sorted({x["evidence_id"] for x in items if x["evidence_id"]})
            shas = sorted({evidence_sha.get(e) or f"evidence:{e}" for e in evids})
            rules = sorted({x["rule_id"] for x in items if x["rule_id"]})
            if len(tools) <= 1:
                status = "unique"
            elif len(shas) > 1:
                status = "overlapping"
            else:
                status = "overlapping"
            same_source = 1 if len(shas) <= 1 else 0
            comp_id = "C-" + hashlib.sha256(key.encode()).hexdigest()[:24]
            comparisons = {"comparison_id": comp_id, "case_id": case_id, "group_key": key, "overlap_status": status,
                           "detection_ids": [x["detection_id"] for x in items], "distinct_tools": tools, "rule_ids": rules,
                           "same_source_evidence": bool(same_source), "independent_source_groups": shas,
                           "limitations": "Tool agreement on the same evidence is not independent corroboration; contradictory-field analysis is not automatic in Phase 5B."}
            comparison_rows.append(comparisons)
            conn.execute("""INSERT OR REPLACE INTO workspace_tool_comparison(comparison_id,case_id,group_key,overlap_status,detection_ids_json,distinct_tools_json,rule_ids_json,same_source_evidence,independent_source_groups_json,limitations,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                         (comp_id, case_id, key, status, json.dumps(comparisons["detection_ids"]), json.dumps(tools), json.dumps(rules), same_source, json.dumps(shas), comparisons["limitations"], now_iso()))
        # Coverage per present evidence class (computed from evidence and job records, never canned success).
        valid = validated_tool_ids()
        classes = {}
        for e in evidence_recs:
            c = evidence_class(e)
            classes.setdefault(c, []).append(e["evidence_id"])
        coverage_rows = []
        for cls, evids in sorted(classes.items()):
            applicable = [t for t in CLASS_TO_TOOLS.get(cls, []) if t in valid]
            executed = {}
            failed = []; skipped = []
            for ev_id in evids:
                for r in run_rows:
                    if ev_id not in (r["evidence_ids"] or []):
                        continue
                    if r["tool_id"] in applicable:
                        if r["status"] == "succeeded":
                            executed[r["tool_id"]] = r["result_class"] or "succeeded"
                        elif r["status"] in ("failed", "timed_out", "cancelled", "interrupted"):
                            failed.append({"tool": r["tool_id"], "evidence_id": ev_id, "run_id": r["run_id"], "reason": r["failure_class"] or r["error_code"]})
                        elif str(r["status"]).startswith("skipped") or r["status"] == "manual_required":
                            skipped.append({"tool": r["tool_id"], "evidence_id": ev_id, "reason": r["error_message"] or r["status"]})
            for tid, reason in UNVALIDATED_CANDIDATES.get(cls, []):
                skipped.append({"tool": tid, "reason": reason})
            manual = CLASS_MANUAL.get(cls, [])
            limitations = []
            if not applicable:
                limitations.append("No processing-validated adapter applicable in Phase 5B")
            if cls == "memory_dump":
                limitations.append("Memory analysis not processing-validated in Phase 5B; registered only")
            if cls == "disk_image":
                limitations.append("Disk image extraction uses TSK read-only via dedicated extraction run; no disk-image playbook validation")
            rec_count = 0
            try:
                placeholders = ",".join("?" for _ in evids)
                rec_count = int(conn.execute(f"SELECT COUNT(*) FROM v_latest_records r JOIN record_evidence e ON e.ingestion_id=r.ingestion_id AND e.record_id=r.record_id WHERE e.evidence_id IN ({placeholders})", evids).fetchone()[0])
            except sqlite3.Error:
                rec_count = 0
            parser_cov = sorted({r["tool_id"] for r in run_rows if r["normalized_ingestion_id"] and any(e in evids for e in (r["evidence_ids"] or []))})
            cov = {"coverage_id": f"COV-{cls}", "case_id": case_id, "evidence_class": cls, "evidence_ids": evids,
                   "applicable_tools": applicable, "executed": executed, "failed": failed, "skipped": skipped,
                   "manual_required": manual, "missing_evidence": [], "normalized_record_count": rec_count,
                   "parser_coverage": parser_cov, "limitations": "; ".join(limitations), "generated_at": now_iso()}
            coverage_rows.append(cov)
            conn.execute("""INSERT OR REPLACE INTO workspace_coverage(coverage_id,case_id,evidence_class,evidence_ids_json,applicable_tools_json,executed_json,failed_json,skipped_json,manual_required_json,missing_evidence_json,normalized_record_count,parser_coverage_json,limitations,generated_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (cov["coverage_id"], case_id, cls, json.dumps(evids), json.dumps(applicable), json.dumps(executed), json.dumps(failed), json.dumps(skipped), json.dumps(manual), json.dumps([]), rec_count, json.dumps(parser_cov), cov["limitations"], cov["generated_at"]))
        # Workspace jobs projection from job files.
        for jp in sorted((case_path / "workspace" / "jobs").glob("*.json")) if (case_path / "workspace" / "jobs").is_dir() else []:
            try:
                pj = read_json(jp)
            except Exception:
                continue
            tasks = pj.get("tasks", []) or []
            counts = {"completed": 0, "failed": 0, "skipped": 0, "pending": 0}
            for t in tasks:
                if t.get("status") in ("completed", "succeeded", "succeeded_with_records", "succeeded_zero_findings", "completed_reused"):
                    counts["completed"] += 1
                elif t.get("status") in ("failed", "partial", "timed_out", "interrupted"):
                    counts["failed"] += 1
                elif t.get("status") in ("pending", "running"):
                    counts["pending"] += 1
                else:
                    counts["skipped"] += 1
            conn.execute("""INSERT OR REPLACE INTO workspace_jobs(job_id,case_id,profile,status,total_jobs,completed,failed,skipped,pending,created_at,updated_at,manifest_json)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (pj.get("job_id"), case_id, pj.get("profile"), pj.get("status"), len(tasks), counts["completed"], counts["failed"], counts["skipped"], counts["pending"], pj.get("created_at"), pj.get("updated_at") or now_iso(), json.dumps(pj, default=str)))
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    # Exports (JSONL canonical copies) + compact manifest.
    ws_dir = case_path / "workspace"; ws_dir.mkdir(parents=True, exist_ok=True)
    ev_rows = [dict(r) for r in conn.execute("SELECT * FROM workspace_evidence WHERE case_id=? ORDER BY evidence_id", (case_id,)).fetchall()]
    run_rows_out = [dict(r) for r in conn.execute("SELECT * FROM workspace_tool_runs WHERE case_id=? ORDER BY run_id", (case_id,)).fetchall()]
    det_rows_out = [dict(r) for r in conn.execute("SELECT * FROM workspace_detections WHERE case_id=? ORDER BY detection_id", (case_id,)).fetchall()]
    comp_rows_out = [dict(r) for r in conn.execute("SELECT * FROM workspace_tool_comparison WHERE case_id=? ORDER BY comparison_id", (case_id,)).fetchall()]
    cov_rows_out = [dict(r) for r in conn.execute("SELECT * FROM workspace_coverage WHERE case_id=? ORDER BY evidence_class", (case_id,)).fetchall()]
    art_rows_out = [dict(r) for r in conn.execute("SELECT * FROM workspace_artifacts WHERE case_id=? ORDER BY artifact_id", (case_id,)).fetchall()]
    _write_jsonl(ws_dir / "evidence.jsonl", ev_rows)
    _write_jsonl(ws_dir / "artifacts.jsonl", art_rows_out)
    _write_jsonl(ws_dir / "tool-runs.jsonl", run_rows_out)
    _write_jsonl(ws_dir / "detections.jsonl", det_rows_out)
    _write_jsonl(ws_dir / "comparisons.jsonl", comp_rows_out)
    _write_jsonl(ws_dir / "coverage.jsonl", cov_rows_out)
    host_counts = {}
    for e in ev_rows:
        k = e.get("hostname") or e.get("host_id") or "unknown"
        host_counts[k] = host_counts.get(k, 0) + 1
    class_counts = {}
    for c in cov_rows_out:
        class_counts[c["evidence_class"]] = len(json.loads(c["evidence_ids_json"]))
    data_files = {}
    for fn in ("evidence.jsonl", "artifacts.jsonl", "tool-runs.jsonl", "detections.jsonl", "comparisons.jsonl", "coverage.jsonl"):
        fp = ws_dir / fn
        data_files[fn] = {"sha256": sha256_file(fp), "size_bytes": fp.stat().st_size}
    manifest = {"schema": "windows-dfir.workspace-manifest.v1", "schema_version": "1.0", "case_id": case_id,
                "workspace_api_version": "5C.1", "generated_at": now_iso(), "database": str(db_path.resolve()),
                "counts": {"evidence": len(ev_rows), "artifacts": len(art_rows_out), "tool_runs": len(run_rows_out),
                           "detections": len(det_rows_out), "comparisons": len(comp_rows_out), "coverage_classes": len(cov_rows_out)},
                "hosts": host_counts, "evidence_classes": class_counts,
                "tool_status_counts": _count_by(run_rows_out, "status"), "result_class_counts": _count_by(run_rows_out, "result_class"),
                "data_files": data_files, "limitations": ["Workspace is a read-model over authoritative case evidence, execution runs, ingestions and reports.",
                                                            "Multiple tools processing the same evidence are tool agreement, not independent evidence.",
                                                            "Skipped/unsupported/manual/failed tools are recorded, not treated as clean evidence."]}
    write_json_atomic_safe(ws_dir / "workspace.json", manifest)
    conn.close()
    return {"ok": True, "case_id": case_id, "workspace": manifest, "database": str(db_path.resolve()), "backups": backups}


def _count_by(rows: list[dict], key: str) -> dict:
    out = {}
    for r in rows:
        k = r.get(key) or "unknown"
        out[k] = out.get(k, 0) + 1
    return out


def workspace_status(root: Path, case_id: str) -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    conn, db = readonly_db(case_path, case_id)
    try:
        manifest_path = case_path / "workspace" / "workspace.json"
        if manifest_path.is_file():
            return {"ok": True, "case_id": case_id, "manifest": read_json(manifest_path), "source": "workspace.json", "database": str(db)}
        # derive minimal counts if workspace-build not run yet
        counts = {}
        for name, table in [("evidence", "workspace_evidence"), ("artifacts", "workspace_artifacts"), ("tool_runs", "workspace_tool_runs"),
                            ("detections", "workspace_detections"), ("comparisons", "workspace_tool_comparison"), ("coverage", "workspace_coverage")]:
            try:
                counts[name] = int(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE case_id=?", (case_id,)).fetchone()[0])
            except sqlite3.Error:
                counts[name] = 0
        return {"ok": True, "case_id": case_id, "counts": counts, "source": "live_sqlite", "database": str(db),
                "note": "Run workspace-build for a full manifest and JSONL exports."}
    finally:
        conn.close()


def _bounded(limit: int, maximum: int = 1000) -> int:
    if limit < 1 or limit > maximum:
        raise WorkspaceError("INVALID_LIMIT", f"limit must be 1..{maximum}", 2)
    return limit


def evidence_list(root: Path, case_id: str, kind: str | None = None, host: str | None = None, limit: int = 200, cursor: str | None = None) -> dict:
    _bounded(limit)
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = ["case_id=?"]; params = [case_id]
        if kind:
            where.append("(evidence_kind=? OR evidence_type=?)"); params += [kind, kind]
        if host:
            where.append("(host_id=? OR lower(hostname)=lower(?))"); params += [host, host]
        offset = 0
        if cursor:
            try:
                import base64
                offset = int(json.loads(base64.urlsafe_b64decode(cursor + "===").decode())["offset"])
            except Exception:
                raise WorkspaceError("INVALID_CURSOR", "Invalid cursor", 2)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM workspace_evidence WHERE {' AND '.join(where)} ORDER BY evidence_id LIMIT ? OFFSET ?", (*params, limit + 1, offset)).fetchall()]
        more = len(rows) > limit; rows = rows[:limit]
        next_cursor = None
        if more:
            import base64
            next_cursor = base64.urlsafe_b64encode(json.dumps({"offset": offset + limit}, separators=(",", ":")).encode()).decode().rstrip("=")
        for r in rows:
            for k in ("classification_json", "collection_json"):
                try: r[k[:-5]] = json.loads(r.pop(k))
                except Exception: pass
        return {"ok": True, "case_id": case_id, "evidence": rows, "count": len(rows), "next_cursor": next_cursor}
    finally:
        conn.close()


def artifacts_list(root: Path, case_id: str, evidence_id: str | None = None, limit: int = 200) -> dict:
    _bounded(limit)
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = ["case_id=?"]; params = [case_id]
        if evidence_id:
            where.append("evidence_id=?"); params.append(evidence_id)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM workspace_artifacts WHERE {' AND '.join(where)} ORDER BY created_at, artifact_id LIMIT ?", (*params, limit)).fetchall()]
        for r in rows:
            try: r["provenance"] = json.loads(r.pop("provenance_json"))
            except Exception: pass
        return {"ok": True, "case_id": case_id, "artifacts": rows, "count": len(rows)}
    finally:
        conn.close()


def run_list(root: Path, case_id: str, tool_id: str | None = None, status: str | None = None, evidence_id: str | None = None, limit: int = 200) -> dict:
    _bounded(limit)
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = ["case_id=?"]; params = [case_id]
        if tool_id:
            where.append("tool_id=?"); params.append(tool_id)
        if status:
            where.append("status=?"); params.append(status)
        if evidence_id:
            where.append("evidence_ids_json LIKE ?"); params.append('%"' + evidence_id + '"%')
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM workspace_tool_runs WHERE {' AND '.join(where)} ORDER BY updated_at DESC, run_id DESC LIMIT ?", (*params, limit)).fetchall()]
        for r in rows:
            for k in ("evidence_ids_json", "options_json", "rules_json", "raw_outputs_json", "manifest_json"):
                try: r[k[:-5]] = json.loads(r.pop(k))
                except Exception: r.pop(k, None)
        return {"ok": True, "case_id": case_id, "tool_runs": rows, "count": len(rows)}
    finally:
        conn.close()


def coverage_view(root: Path, case_id: str, evidence_class: str | None = None) -> dict:
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = ["case_id=?"]; params = [case_id]
        if evidence_class:
            where.append("evidence_class=?"); params.append(evidence_class)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM workspace_coverage WHERE {' AND '.join(where)} ORDER BY evidence_class", params).fetchall()]
        for r in rows:
            for k in ("evidence_ids_json", "applicable_tools_json", "executed_json", "failed_json", "skipped_json", "manual_required_json", "missing_evidence_json", "parser_coverage_json"):
                try: r[k[:-5]] = json.loads(r.pop(k))
                except Exception: r.pop(k, None)
        gaps = []
        for r in rows:
            if r.get("failed") or r.get("skipped") or r.get("manual_required") or not r.get("applicable_tools"):
                gaps.append({"evidence_class": r["evidence_class"], "failed": len(r.get("failed", [])), "skipped": len(r.get("skipped", [])),
                             "manual_required": len(r.get("manual_required", [])), "applicable_tools": len(r.get("applicable_tools", [])),
                             "limitations": r.get("limitations")})
        return {"ok": True, "case_id": case_id, "coverage": rows, "gaps": gaps}
    finally:
        conn.close()


def compare_view(root: Path, case_id: str, group_key: str | None = None, tool_id: str | None = None, evidence_id: str | None = None, limit: int = 100) -> dict:
    _bounded(limit, 500)
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = ["case_id=?"]; params = [case_id]
        if group_key:
            where.append("group_key=?"); params.append(group_key)
        rows = [dict(r) for r in conn.execute(f"SELECT * FROM workspace_tool_comparison WHERE {' AND '.join(where)} ORDER BY comparison_id LIMIT ?", (*params, limit + 1)).fetchall()]
        truncated = len(rows) > limit; rows = rows[:limit]
        out = []
        for r in rows:
            for k in ("detection_ids_json", "distinct_tools_json", "rule_ids_json", "independent_source_groups_json"):
                try: r[k[:-5]] = json.loads(r.pop(k))
                except Exception: r.pop(k, None)
            dwhere = ["case_id=?"]; dparams = [case_id]
            if tool_id:
                dwhere.append("tool_id=?"); dparams.append(tool_id)
            if evidence_id:
                dwhere.append("evidence_id=?"); dparams.append(evidence_id)
            ds = [dict(x) for x in conn.execute(f"SELECT * FROM workspace_detections WHERE case_id=? AND comparison_key=? ORDER BY tool_id, detection_id LIMIT 200", (case_id, r["group_key"])).fetchall()]
            r["detections"] = ds
            out.append(r)
        return {"ok": True, "case_id": case_id, "comparisons": out, "count": len(out), "truncated": truncated,
                "limitations": ["Comparison groups are analytic agreement clues; original tool detections are never deleted or deduplicated away."]}
    finally:
        conn.close()


def _bound_strings(value, max_chars: int = 1024):
    """Bound response text so bounded queries never return huge evidence strings."""
    if isinstance(value, str):
        return value if len(value) <= max_chars else value[:max_chars] + "...[truncated]"
    if isinstance(value, list):
        return [_bound_strings(x, max_chars) for x in value]
    if isinstance(value, dict):
        return {k: _bound_strings(v, max_chars) for k, v in value.items()}
    return value


def records_query(root: Path, case_id: str, view: str, filters: list[dict], limit: int, cursor: str | None, sort: str, descending: bool, host: str | None = None) -> dict:
    if limit < 1 or limit > 1000:
        raise WorkspaceError("INVALID_LIMIT", "limit must be 1..1000", 2)
    root = Path(root); case_path = case_dir(root, case_id)
    if host:
        filters = list(filters) + [{"field": "hostname", "op": "eq", "value": host}]
    conn, _ = readonly_db(case_path, case_id)
    try:
        result = query_records(conn, view, filters, limit, cursor, sort, descending)
        result["records"] = [_bound_strings(r) for r in result.get("records", [])]
        result["bounded"] = {"max_string_chars": 1024, "limit_max": 1000}
        return {"ok": True, "case_id": case_id, **result}
    except NormalizationError as exc:
        raise WorkspaceError(exc.code, exc.message, exc.exit_code) from exc
    finally:
        conn.close()


def record_show(root: Path, case_id: str, record_id: str, ingestion_id: str | None = None, excerpt: bool = False, max_chars: int = 2048) -> dict:
    if not 1 <= max_chars <= 8192:
        raise WorkspaceError("INVALID_EXCERPT_LIMIT", "max_chars must be 1..8192", 2)
    root = Path(root); case_path = case_dir(root, case_id)
    conn, _ = readonly_db(case_path, case_id)
    try:
        where = "r.record_id=?"; params = [record_id]
        if ingestion_id:
            where += " AND r.ingestion_id=?"; params.append(ingestion_id)
        rows = conn.execute(f"""SELECT r.ingestion_id,r.record_id,r.source_record_id,r.source_locator_json,s.relative_path,s.absolute_path,
                                 s.sha256,s.size_bytes,s.format,s.parser_role,i.run_id,i.tool_id,i.tool_version
                                 FROM records r JOIN source_outputs s ON s.source_output_id=r.source_output_id
                                 JOIN ingestions i ON i.ingestion_id=r.ingestion_id WHERE {where} ORDER BY i.ended_at DESC LIMIT 2""", params).fetchall()
        if not rows:
            raise WorkspaceError("RECORD_NOT_FOUND", f"Record not found: {record_id}", 2)
        if len(rows) > 1 and not ingestion_id:
            raise WorkspaceError("AMBIGUOUS_RECORD", "Record exists in multiple ingestions; provide ingestion_id", 2)
        row = dict(rows[0]); row["source_locator"] = json.loads(row.pop("source_locator_json"))
        source = Path(row["absolute_path"])
        try:
            source.resolve(strict=True).relative_to(case_path.resolve(strict=True))
        except Exception:
            raise WorkspaceError("SOURCE_UNAVAILABLE", "Source is missing or outside the case", 3)
        current = sha256_file(source)
        row["current_sha256"] = current; row["hash_matches"] = current == row["sha256"]
        if excerpt:
            ex = None
            if source.suffix.casefold() in (".txt", ".log", ".csv", ".jsonl", ".json", ".xml"):
                target = row["source_locator"].get("line") or row["source_locator"].get("row") or row["source_locator"].get("index")
                if isinstance(target, int) and 1 <= target <= 10_000_000:
                    try:
                        with open(source, "r", encoding="utf-8-sig", errors="strict") as f:
                            for i, line in enumerate(f, 1):
                                if i == target:
                                    ex = line[:max_chars]; break
                    except Exception:
                        ex = None
            row["excerpt"] = ex
        row = _bound_strings(row, 1024)
        if excerpt and row.get("excerpt") is not None:
            # Preserve the explicitly bounded excerpt (already <= max_chars); never expand it.
            row["excerpt"] = ex if ex is not None else row.get("excerpt")
        return {"ok": True, "case_id": case_id, "record": row}
    finally:
        conn.close()
