#!/usr/bin/env python3
"""Phase 4I local synthetic selftest: correlation, timeline, findings and reports."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from normalization.sqlite_store import connect, migrate  # noqa: E402

CASE_ID = "20260101-phase4i"
CLI = ROOT / "scripts" / "correlation" / "dfir_correlate.py"
RESULTS = []


def check(name, condition, detail=""):
    passed = bool(condition)
    RESULTS.append({"check": name, "passed": passed, "detail": str(detail)[:700]})
    print(("PASS " if passed else "FAIL ") + name + ("" if passed else f" | {str(detail)[:300]}"))


def cli(root, args, expect=0):
    cmd = [sys.executable, str(CLI), "--root", str(root), "--actor", "phase4i-selftest", *args]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
    try:
        payload = json.loads(p.stdout)
    except Exception:
        payload = {"ok": False, "raw": p.stdout[-1500:], "stderr": p.stderr[-1000:]}
    return p.returncode, payload


def add_job(case_dir, run_id, job_id, tool, evidence_ids, outputs=None):
    p = case_dir / "execution" / "runs" / run_id / "job.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"schema_version": "1.0", "run_id": run_id, "case_id": CASE_ID, "host_id": "H-001",
                             "evidence_ids": evidence_ids, "tool_id": tool, "tool_version": "fixture-1.0",
                             "status": "succeeded", "phase": "finished", "case_job_id": job_id,
                             "started_at": "2026-01-01T00:00:00Z", "finished_at": "2026-01-01T00:00:01Z",
                             "exit_code": 0, "outputs": outputs or [], "request": {"options": {}}}), encoding="utf-8")


def build_case(root: Path):
    case_dir = root / "cases" / CASE_ID
    for sub in ("evidence", "hosts", "custody", "parsed", "investigations", "execution/runs"):
        (case_dir / sub).mkdir(parents=True, exist_ok=True)
    (case_dir / "case.json").write_text(json.dumps({"schema_version": "1.0", "case_id": CASE_ID, "title": "Synthetic Phase 4I validation",
                                                    "description": "Constructed non-sensitive synthetic correlation/timeline/report test case",
                                                    "scope": "synthetic only", "authorization_basis": "constructed synthetic test data",
                                                    "requester": "selftest", "status": "open", "tags": ["phase4i", "synthetic"],
                                                    "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"}), encoding="utf-8")
    hosts = [{"case_id": CASE_ID, "host_id": "H-001", "hostname": "HOST-A", "ip": "10.0.0.10", "os": "Windows synthetic", "role": "workstation"},
             {"case_id": CASE_ID, "host_id": "H-002", "hostname": "HOST-B", "ip": "10.0.0.20", "os": "Windows synthetic", "role": "server"}]
    for h in hosts:
        (case_dir / "hosts" / f"{h['host_id']}.json").write_text(json.dumps(h), encoding="utf-8")
    evidence = [
        {"evidence_id": "E-001", "case_id": CASE_ID, "name": "new-user-security.evtx", "evidence_type": "evtx", "host_id": "H-001", "sha256": "1" * 64, "size_bytes": 69632, "integrity_status": "ok", "source_path": "synthetic/E-001.evtx"},
        {"evidence_id": "E-002", "case_id": CASE_ID, "name": "duplicate-evidence.evtx", "evidence_type": "evtx", "host_id": "H-001", "sha256": "1" * 64, "size_bytes": 69632, "integrity_status": "ok", "source_path": "synthetic/E-002.evtx", "notes": "duplicate content of E-001"},
        {"evidence_id": "E-003", "case_id": CASE_ID, "name": "CALC.EXE-TEST.pf", "evidence_type": "file", "host_id": "H-001", "sha256": "3" * 64, "size_bytes": 11094, "integrity_status": "ok", "source_path": "synthetic/E-003.pf"},
        {"evidence_id": "E-004", "case_id": CASE_ID, "name": "MFT_Generated.bin", "evidence_type": "file", "host_id": "H-001", "sha256": "4" * 64, "size_bytes": 98304, "integrity_status": "ok", "source_path": "synthetic/E-004.bin"},
        {"evidence_id": "E-005", "case_id": CASE_ID, "name": "SYSTEM", "evidence_type": "hive", "host_id": "H-001", "sha256": "5" * 64, "size_bytes": 15466496, "integrity_status": "ok", "source_path": "synthetic/E-005.hive"},
        {"evidence_id": "E-006", "case_id": CASE_ID, "name": "capture.pcapng", "evidence_type": "pcap", "host_id": "H-001", "sha256": "6" * 64, "size_bytes": 2048, "integrity_status": "ok", "source_path": "synthetic/E-006.pcapng"},
        {"evidence_id": "E-007", "case_id": CASE_ID, "name": "memory.raw", "evidence_type": "memory_dump", "host_id": "H-002", "sha256": "7" * 64, "size_bytes": 4096, "integrity_status": "ok", "source_path": "synthetic/E-007.raw"},
        {"evidence_id": "E-008", "case_id": CASE_ID, "name": "hostb.evtx", "evidence_type": "evtx", "host_id": "H-002", "sha256": "8" * 64, "size_bytes": 65536, "integrity_status": "ok", "source_path": "synthetic/E-008.evtx"},
    ]
    for e in evidence:
        (case_dir / "evidence" / f"{e['evidence_id']}.json").write_text(json.dumps(e), encoding="utf-8")
    (case_dir / "custody" / "custody.jsonl").write_text("\n".join(json.dumps(x) for x in [
        {"custody_id": "C-001", "timestamp": "2026-01-01T00:00:00Z", "actor": "selftest", "action": "registered", "evidence_id": "E-001", "details": {"sha256": "1" * 64}},
        {"custody_id": "C-002", "timestamp": "2026-01-01T00:00:01Z", "actor": "selftest", "action": "verified", "evidence_id": "E-001", "details": {"result": "ok"}},
    ]) + "\n", encoding="utf-8")
    db = case_dir / "parsed" / "case.sqlite3"
    conn = connect(db)
    migrate(conn, db)
    ingestions = {}
    ing_counts = {"evtx": 4, "pf": 3, "mft": 1, "reg": 1, "net": 1, "hay": 3, "hostb": 2, "dup": 1}
    def add_ing(key, run_id, job_id, tool, ev_ids, sha):
        ing_id = "I-20260101-000000-" + key
        run_id = "R-20260101-000000-" + run_id
        ingestions[key] = (ing_id, run_id, job_id, tool, ev_ids, sha)
        conn.execute("""INSERT INTO ingestions (ingestion_id, case_id, run_id, case_job_id, tool_id, tool_version, parser_id, parser_version,
                        normalized_schema_version, status, started_at, ended_at, record_count, rejected_count, warning_count, duplicate_count,
                        source_file_count, report_path, records_jsonl_path, rejected_jsonl_path, source_manifest_path, supersedes_ingestion_id, metadata_json)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (ing_id, CASE_ID, run_id, job_id, tool, "fixture-1.0", tool + "_fixture_v1", "2.0", "2.0", "succeeded",
                      "2026-01-01T00:00:00Z", "2026-01-01T00:00:02Z", ing_counts.get(key, 0), 0, 0, 0, 1, "report.json", "records.jsonl", "rejected.jsonl", "manifest.json", None,
                      json.dumps({"validation_status": "fixture_validated"})))
        so_id = "SO-" + key
        conn.execute("""INSERT INTO source_outputs (source_output_id, ingestion_id, run_id, relative_path, absolute_path, sha256, size_bytes,
                        output_kind, format, parser_role, pre_parse_sha256, post_parse_sha256, status)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     (so_id, ing_id, run_id, tool + ".csv", str(case_dir / "output" / (tool + ".csv")), sha, 1000, "output", "csv", "data", sha, sha, "ok"))
        add_job(case_dir, run_id, job_id, tool, ev_ids, [{"relative_path": tool + ".csv", "size_bytes": 1000, "sha256": sha, "kind": "output"}])
        return ing_id, run_id, job_id, tool, ev_ids, sha, so_id
    ingestions_spec = {
        "evtx": ("evtx", "aaaaaa", "J-001", "evtxecmd", ["E-001"], "a" * 64),
        "pf": ("pf", "bbbbbb", "J-002", "pecmd", ["E-003"], "b" * 64),
        "mft": ("mft", "cccccc", "J-003", "mftecmd", ["E-004"], "c" * 64),
        "reg": ("reg", "dddddd", "J-004", "recmd", ["E-005"], "d" * 64),
        "net": ("net", "eeeeee", "J-005", "tshark", ["E-006"], "e" * 64),
        "hay": ("hay", "ffffff", "J-006", "hayabusa", ["E-001"], "f" * 64),
        "hostb": ("hostb", "111111", "J-007", "evtxecmd", ["E-008"], "1" * 64),
        "dup": ("dup", "222222", "J-008", "hayabusa", ["E-002"], "2" * 64),
    }
    ing_rows = {}
    for k, spec in ingestions_spec.items():
        ing_id, run_id, job_id, tool, ev_ids, sha, so_id = add_ing(*spec)
        ing_rows[k] = {"ingestion_id": ing_id, "run_id": run_id, "job_id": job_id, "tool": tool, "so_id": so_id, "sha": sha, "ev": ev_ids}

    rec_map = {}
    def rec(key, ing_key, **kw):
        ing = ing_rows[ing_key]
        rid = kw.pop("record_id", None) or str(uuid.uuid5(uuid.NAMESPACE_URL, f"{CASE_ID}:{key}"))
        rec_map[key] = rid
        defaults = {"record_type": "event", "record_subtype": "windows_event", "artifact_type": "windows_event_log",
                    "evidence_status": "parsed_evidence", "case_id": CASE_ID, "run_id": ing["run_id"], "ingestion_id": ing["ingestion_id"]}
        defaults.update(kw)
        cols = ["ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "case_job_id", "record_type", "record_subtype",
                "artifact_type", "event_id", "evidence_status", "source_output_id", "source_index", "source_locator_json",
                "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "timezone_source", "host_id", "hostname", "user_name",
                "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized", "file_name", "extension", "hash_md5", "hash_sha1",
                "hash_sha256", "hash_ssdeep", "src_ip", "src_port", "dst_ip", "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json"]
        vals = {
            "ingestion_id": ing["ingestion_id"], "record_id": rid, "source_record_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "src:" + rid)),
            "case_id": CASE_ID, "run_id": ing["run_id"], "case_job_id": ing["job_id"],
            "record_type": defaults["record_type"], "record_subtype": defaults["record_subtype"], "artifact_type": defaults["artifact_type"],
            "event_id": defaults.get("event_id"), "evidence_status": defaults["evidence_status"], "source_output_id": ing["so_id"],
            "source_index": 1, "source_locator_json": json.dumps({"kind": "csv_row", "row": 2}),
            "primary_timestamp_utc": defaults.get("primary_timestamp_utc"), "primary_timestamp_raw": defaults.get("primary_timestamp_raw"),
            "time_quality": defaults.get("time_quality", "unknown"), "timezone_source": defaults.get("timezone_source"),
            "host_id": defaults.get("host_id"), "hostname": defaults.get("hostname"), "user_name": defaults.get("user_name"),
            "sid": defaults.get("sid"), "pid": defaults.get("pid"), "process_guid": defaults.get("process_guid"),
            "parent_pid": defaults.get("parent_pid"), "path_raw": defaults.get("path_raw"), "path_normalized": defaults.get("path_normalized"),
            "file_name": defaults.get("file_name"), "extension": defaults.get("extension"), "hash_md5": defaults.get("hash_md5"),
            "hash_sha1": defaults.get("hash_sha1"), "hash_sha256": defaults.get("hash_sha256"), "hash_ssdeep": None,
            "src_ip": defaults.get("src_ip"), "src_port": defaults.get("src_port"), "dst_ip": defaults.get("dst_ip"),
            "dst_port": defaults.get("dst_port"), "domain": defaults.get("domain"), "url": defaults.get("url"),
            "action": defaults.get("action"), "summary": defaults.get("summary"),
            "attributes_json": json.dumps(defaults.get("attributes", {})), "warnings_json": "[]",
        }
        conn.execute(f"INSERT INTO records ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [vals[c] for c in cols])
        for ev in ing["ev"]:
            conn.execute("INSERT INTO record_evidence (ingestion_id, record_id, evidence_id, role) VALUES (?,?,?,?)", (ing["ingestion_id"], rid, ev, "source"))
        ts = defaults.get("primary_timestamp_utc")
        q = "exact" if defaults.get("time_quality") == "exact" and ts else "unknown"
        if defaults.get("primary_timestamp_raw"):
            conn.execute("""INSERT INTO record_times (ingestion_id, record_id, ordinal, semantic, source_field, raw_value, utc_value,
                            offset_minutes, timezone_name, epoch_name, precision, quality, conversion_status, assumption)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (ing["ingestion_id"], rid, 0, "event_recorded", "TimeCreated", defaults.get("primary_timestamp_raw"), ts,
                          0 if ts else None, defaults.get("timezone_source"), None, "subsecond", q, "converted" if ts else "timezone_unknown", None))
        return rid

    # EVTX: auth event, process child, conflict pairs, detection duplicate
    R1 = rec("R1", "evtx", event_id="4624", host_id="H-001", hostname="HOST-A", user_name="alice", sid="S-1-5-21-1-1001",
             primary_timestamp_utc="2026-01-01T10:00:00.000000Z", primary_timestamp_raw="2026-01-01T10:00:00Z", time_quality="exact",
             timezone_source="UTC", src_ip="10.0.0.20", attrs_placeholder=None, summary="An account was successfully logged on",
             attributes={"EventRecordId": "10", "LogonType": "10", "SubjectUserName": "alice", "SubjectUserSid": "S-1-5-21-1-1001"})
    R2 = rec("R2", "evtx", record_type="process", record_subtype="process_create", event_id="4688", host_id="H-001", hostname="HOST-A",
             user_name="alice", sid="S-1-5-21-1-1001", pid=200, parent_pid=100, process_guid="11111111-1111-5111-8111-111111111111",
             primary_timestamp_utc="2026-01-01T10:01:00.000000Z", primary_timestamp_raw="2026-01-01T10:01:00Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Temp\\child.exe", path_normalized="c:\\temp\\child.exe", summary="Process creation (synthetic parent=100 child=200)",
             attributes={"EventRecordId": "11", "ParentProcessId": "100", "ProcessId": "200", "ParentProcessGuid": "22222222-2222-5222-8222-222222222222"})
    R12 = rec("R12", "evtx", event_id="4732", host_id="H-001", hostname="HOST-A", primary_timestamp_utc="2026-01-01T10:00:00.000000Z",
              primary_timestamp_raw="2026-01-01T10:00:00Z", time_quality="exact", timezone_source="UTC", summary="local group member added (tool A)",
              attributes={"EventRecordId": "55", "EventID": "4732"})
    R13 = rec("R13", "hay", record_subtype="hayabusa_rule_parsed", event_id="4732", host_id="H-001", hostname="HOST-A",
              primary_timestamp_utc="2026-01-01T10:00:10.000000Z", primary_timestamp_raw="2026-01-01T10:00:10Z", time_quality="exact",
              timezone_source="UTC", summary="local group member added (tool B timing differs)",
              attributes={"EventRecordId": "55", "EventID": "4732"})
    R14 = rec("R14", "evtx", event_id="4720", host_id="H-001", hostname="HOST-A", primary_timestamp_utc="2026-01-01T10:05:00.000000Z",
              primary_timestamp_raw="2026-01-01T10:05:00Z", time_quality="exact", timezone_source="UTC", summary="user created (event-id mismatch test)",
              attributes={"EventRecordId": "56", "EventID": "4720"})
    R15 = rec("R15", "hay", record_subtype="hayabusa_rule_parsed", event_id="4728", host_id="H-001", hostname="HOST-A",
              primary_timestamp_utc="2026-01-01T10:05:00.000000Z", primary_timestamp_raw="2026-01-01T10:05:00Z", time_quality="exact",
              timezone_source="UTC", summary="group change (event-id mismatch test)", attributes={"EventRecordId": "56", "EventID": "4728"})
    R5 = rec("R5", "hay", record_type="detection", record_subtype="hayabusa_rule_hit", artifact_type="windows_event_detection",
             evidence_status="detection_result", event_id="4720", host_id="H-001", hostname="HOST-A", user_name="alice",
             primary_timestamp_utc="2026-01-01T10:00:30.000000Z", primary_timestamp_raw="2026-01-01T10:00:30Z", time_quality="exact",
             timezone_source="UTC", summary="Local User Account Created (detection_result)", attributes={"RuleTitle": "Local User Account Created"})
    # Prefetch: parent process, reused-PID record, second execution with path/hash
    R3 = rec("R3", "pf", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch", host_id="H-001", hostname="HOST-A",
             pid=100, process_guid="22222222-2222-5222-8222-222222222222", primary_timestamp_utc="2026-01-01T09:59:00.000000Z",
             primary_timestamp_raw="2026-01-01T09:59:00Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Windows\\System32\\cmd.exe", path_normalized="c:\\windows\\system32\\cmd.exe", summary="cmd.exe prefetch (synthetic parent)")
    R4 = rec("R4", "pf", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch", host_id="H-001", hostname="HOST-A",
             pid=200, parent_pid=999, process_guid="33333333-3333-5333-8333-333333333333", primary_timestamp_utc="2026-01-01T15:00:00.000000Z",
             primary_timestamp_raw="2026-01-01T15:00:00Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Windows\\System32\\notepad.exe", path_normalized="c:\\windows\\system32\\notepad.exe", summary="notepad prefetch pid reuse")
    EVIL_SHA = "a" * 64
    R7 = rec("R7", "pf", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch", host_id="H-001", hostname="HOST-A",
             pid=400, parent_pid=100, process_guid="44444444-4444-5444-8444-444444444444", primary_timestamp_utc="2026-01-01T10:01:30.000000Z",
             primary_timestamp_raw="2026-01-01T10:01:30Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Temp\\evil.exe", path_normalized="c:\\temp\\evil.exe", hash_sha256=EVIL_SHA, summary="evil.exe prefetch execution evidence")
    R8 = rec("R8", "mft", record_type="file", record_subtype="filesystem_entry", artifact_type="ntfs_mft", host_id="H-001", hostname="HOST-A",
             primary_timestamp_utc="2026-01-01T10:01:35.000000Z", primary_timestamp_raw="2026-01-01T10:01:35Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Temp\\evil.exe", path_normalized="c:\\temp\\evil.exe", file_name="evil.exe", hash_sha256=EVIL_SHA, summary="evil.exe MFT entry")
    R9 = rec("R9", "reg", record_type="registry", record_subtype="batch_result", artifact_type="registry", host_id="H-001", hostname="HOST-A",
             primary_timestamp_utc="2026-01-01T10:01:40.000000Z", primary_timestamp_raw="2026-01-01T10:01:40Z", time_quality="exact", timezone_source="UTC",
             path_raw="C:\\Temp\\evil.exe", path_normalized="c:\\temp\\evil.exe", summary="Run key Updater references C:\\Temp\\evil.exe",
             attributes={"KeyPath": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", "ValueName": "Updater", "ValueData": "C:\\Temp\\evil.exe"})
    R10 = rec("R10", "net", record_type="network", record_subtype="tls_flow", artifact_type="network", host_id="H-001", hostname="HOST-A",
              process_guid="11111111-1111-5111-8111-111111111111", primary_timestamp_utc="2026-01-01T10:02:00.000000Z",
              primary_timestamp_raw="2026-01-01T10:02:00Z", time_quality="exact", timezone_source="UTC", dst_ip="203.0.113.5",
              domain="example.test", summary="TLS connection to example.test")
    R16 = rec("R16", "hostb", event_id="4624", host_id="H-002", hostname="HOST-B", user_name="alice", sid="S-1-5-21-1-1001",
              primary_timestamp_utc="2026-01-01T10:03:00.000000Z", primary_timestamp_raw="2026-01-01T10:03:00Z", time_quality="exact", timezone_source="UTC",
              src_ip="10.0.0.10", summary="Remote logon on HOST-B", attributes={"EventRecordId": "78", "LogonType": "3", "SubjectUserName": "alice"})
    R17 = rec("R17", "hostb", event_id="4624", host_id="H-002", hostname="HOST-B", user_name="bob", primary_timestamp_utc=None,
              primary_timestamp_raw="2026-01-01 11:00:00", time_quality="unknown", timezone_source=None, summary="Untimed naive-time event")
    R18 = rec("R18", "dup", record_type="detection", record_subtype="hayabusa_rule_hit", artifact_type="windows_event_detection",
              evidence_status="detection_result", event_id="4720", host_id="H-001", hostname="HOST-A", user_name="alice",
              primary_timestamp_utc="2026-01-01T10:00:30.000000Z", primary_timestamp_raw="2026-01-01T10:00:30Z", time_quality="exact",
              timezone_source="UTC", summary="Duplicate evidence detection_result", attributes={"RuleTitle": "Local User Account Created"})
    for k in ing_rows:
        pass
    conn.commit()
    # synthetic Phase 4H investigation for workflow integration
    inv = {"schema_version": "1.0", "investigation_id": "INV-20260101-000000-aaaaaa", "case_id": CASE_ID,
           "playbook_id": "windows-event-log-investigation", "playbook_number": 19,
           "objective": "Synthetic Phase 4I workflow integration hypothesis", "actor": "phase4i-selftest", "status": "completed",
           "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
           "steps": [{"id": "manual_evtx", "title": "Visual EVTX review", "kind": "manual", "manual_tool_id": "fulleventlogview", "status": "pending", "required": False, "when": "always"}],
           "manual_recommendations": [{"tool_id": "fulleventlogview", "name": "FullEventLogView", "status": "pending_manual", "note": "Review raw event messages", "evidence_to_open": "EVTX export", "reason": "Manual EVTX inspection for context"}],
           "hypotheses": [{"hypothesis_id": "H-001", "statement": "H: The detected local account creation may indicate suspicious activity and requires corroboration.", "status": "unverified_hypothesis", "evidence_refs": ["R1", "R5"], "alternatives": ["Legitimate user provisioning"]}],
           "notes": [{"note_id": "N-001", "text": "Synthetic workflow note"}], "history": []}
    (case_dir / "investigations" / "INV-20260101-000000-aaaaaa.json").write_text(json.dumps(inv, indent=2), encoding="utf-8")
    conn.close()
    return {"case_dir": case_dir, "records": rec_map, "evidence": [e["evidence_id"] for e in evidence], "ingestions": ing_rows}


def main():
    with tempfile.TemporaryDirectory(prefix="dfir-phase4i-") as temp:
        root = Path(temp)
        data = build_case(root)
        recs = data["records"]
        case_dir = data["case_dir"]

        # timeline build
        rc, p = cli(root, ["timeline-build", "--case-id", CASE_ID])
        check("timeline build succeeds", rc == 0 and p.get("ok") and p["result"]["event_count"] == 16, p)
        summary = p.get("result", {})
        check("timeline preserves untimed/time quality and detects clock discrepancy", summary.get("untimed_count") == 1 and summary.get("timed_count") == 15 and summary.get("clock_discrepancy_count") == 1 and summary.get("clock_discrepancies")[0]["record_ids"] == sorted([recs["R12"], recs["R13"]]), summary)
        # query filters/pagination/annotations
        rc, q = cli(root, ["timeline-query", "--case-id", CASE_ID, "--host", "HOST-A", "--limit", "2"])
        check("timeline query host filter/pagination bounded", rc == 0 and q.get("ok") and q["result"]["count"] == 2 and q["result"]["next_cursor"] and all(e["hostname"] == "HOST-A" for e in q["result"]["events"]), q.get("result", {}).get("next_cursor"))
        rc, q2 = cli(root, ["timeline-query", "--case-id", CASE_ID, "--limit", "2", "--cursor", q["result"]["next_cursor"]])
        check("timeline cursor pagination works", rc == 0 and q2.get("ok") and len(q2["result"]["events"]) == 2 and not ({e["timeline_event_id"] for e in q["result"]["events"]} & {e["timeline_event_id"] for e in q2["result"]["events"]}), q2.get("result", {}).get("count"))
        rc, qe = cli(root, ["timeline-query", "--case-id", CASE_ID, "--entity-type", "user", "--entity-value", "alice", "--limit", "50"])
        check("timeline entity filter resolves user activity", rc == 0 and qe.get("ok") and qe["result"]["count"] >= 3 and any(e["record_id"] == recs["R1"] for e in qe["result"]["events"]), qe.get("result", {}).get("count"))
        rc, qe = cli(root, ["timeline-query", "--case-id", CASE_ID, "--entity-type", "user", "--entity-value", "alice", "--start", "2026-01-01T10:00:00Z", "--end", "2026-01-01T10:01:00Z", "--limit", "50"])
        def in_range(ts):
            import datetime as _dt
            d = _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return _dt.datetime(2026, 1, 1, 10, 0, 0, tzinfo=_dt.timezone.utc) <= d <= _dt.datetime(2026, 1, 1, 10, 1, 0, tzinfo=_dt.timezone.utc)
        check("timeline time-range filter works", rc == 0 and qe.get("ok") and qe["result"]["count"] >= 1 and all(in_range(e["timestamp_utc"]) for e in qe["result"]["events"]), qe.get("result", {}).get("events"))
        rc, qu = cli(root, ["timeline-query", "--case-id", CASE_ID, "--include-untimed", "--limit", "50"])
        check("timeline untimed event retained with null UTC and flagged", rc == 0 and any(e["timestamp_utc"] is None and e["timestamp_uncertain"] and e["record_id"] == recs["R17"] for e in qu["result"]["events"]), qu.get("result", {}).get("count"))
        rc, qs = cli(root, ["timeline-query", "--case-id", CASE_ID, "--significant-only", "--limit", "50"])
        check("significant events rules deterministic", rc == 0 and qs.get("ok") and qs["result"]["count"] > 0 and all(e["significant"] for e in qs["result"]["events"]) and all(e["significant_reason"] for e in qs["result"]["events"]), qs.get("result", {}).get("count"))
        rc, bad = cli(root, ["timeline-query", "--case-id", CASE_ID, "--limit", "1001"])
        check("timeline query limit cap enforced", rc != 0 and bad.get("error", {}).get("code") == "INVALID_QUERY", bad)
        # annotation
        r1_ev = next(e["timeline_event_id"] for e in qe["result"]["events"] if e["record_id"] == recs["R1"]) if qe.get("result", {}).get("events") else "T-missing"
        rc, ann = cli(root, ["timeline-annotate", "--case-id", CASE_ID, "--record-id", recs["R1"], "--text", "Analyst note: verify account context", "--kind", "question"])
        check("timeline annotation persists", rc == 0 and ann.get("ok") and ann["result"]["annotation_id"].startswith("ANN-"), ann)
        rc, q3 = cli(root, ["timeline-query", "--case-id", CASE_ID, "--event-id", "4624", "--entity-type", "user", "--entity-value", "alice", "--limit", "50"])
        check("timeline query returns annotations", rc == 0 and any(e["record_id"] == recs["R1"] and e.get("annotations") and e["annotations"][0]["text"].startswith("Analyst note") for e in q3["result"]["events"]), q3.get("result", {}).get("events"))
        for fmt in ("csv", "json", "md"):
            rc, ex = cli(root, ["timeline-export", "--case-id", CASE_ID, "--format", fmt, "--limit", "20", "--include-untimed"])
            check(f"timeline {fmt} export bounded and hashed", rc == 0 and ex.get("ok") and ex["result"]["count"] == 16 and len(ex["result"]["sha256"]) == 64 and Path(ex["result"]["path"]).is_file(), ex)

        # correlation
        rc, c = cli(root, ["correlate", "--case-id", CASE_ID])
        check("correlation build succeeds", rc == 0 and c.get("ok"), c)
        corr_path = case_dir / "correlation" / "correlation.json"
        corr = json.loads(corr_path.read_text(encoding="utf-8"))
        types = corr["relationship_counts"]
        check("correlation detects duplicate evidence/tool sources as non-independent", len(corr["evidence_independence"]["duplicate_evidence_groups"]) >= 1 and any("evtxecmd" in g["tools"] and "hayabusa" in g["tools"] for g in corr["evidence_independence"]["duplicate_source_groups"]), corr["evidence_independence"])
        parent_rels = [r for r in corr["relationships"] if r["relationship_type"] == "process_parent_child"]
        check("parent-child relationship links child 200 to parent 100 via GUID", any(recs["R2"] in r["corroboration"]["supporting_record_ids"] and recs["R3"] in r["corroboration"]["supporting_record_ids"] for r in parent_rels), [(r["corroboration"]["supporting_record_ids"], r.get("pid_resolution")) for r in parent_rels])
        check("PID reuse records not falsely merged/linked", not any(recs["R4"] in r["corroboration"]["supporting_record_ids"] for r in parent_rels) and any(o["host"] == "host-a" and o["pid"] == 200 and len(o["record_ids"]) >= 2 for o in corr["pid_reuse_observations"]), corr["pid_reuse_observations"])
        lat = [r for r in corr["relationships"] if r["relationship_type"] == "lateral_movement_candidate"]
        check("cross-host authentication yields lateral movement candidate (inference, non-causal)", any(r.get("source_host") == "host-b" and r.get("destination_host") == "host-a" for r in lat) and any(r.get("source_host") == "host-a" and r.get("destination_host") == "host-b" for r in lat) and all(r["causation_claimed"] is False and r["status"] == "inference" for r in lat), lat)
        check("execution-file and persistence links derived from shared path/hash", types.get("execution_file_link", 0) >= 1 and types.get("persistence_execution_correlation", 0) >= 1 and any(recs["R7"] in r["corroboration"]["supporting_record_ids"] and recs["R8"] in r["corroboration"]["supporting_record_ids"] for r in corr["relationships"]), types)
        net_rels = [r for r in corr["relationships"] if r["relationship_type"] in ("host_network_activity", "process_network_activity")]
        check("network activity linked to host/domain/ip", net_rels and any(recs["R10"] in r["corroboration"]["supporting_record_ids"] for r in net_rels), types)
        temp = [r for r in corr["relationships"] if r["relationship_type"] == "temporal_association"]
        check("temporal association requires exact times/distinct evidence and never claims causation", temp and all(r["causation_claimed"] is False and r["confidence"] == "low" and r["status"] == "inference" for r in temp), temp[:2])
        check("timestamp conflict and event-id conflict surfaced as contradictions", any(x["contradiction_type"] == "timestamp_conflict" and set(x["record_ids"]) == set([recs["R12"], recs["R13"]]) for x in corr["contradictions"]) and any(x["contradiction_type"] == "event_id_conflict" and set(x["record_ids"]) == set([recs["R14"], recs["R15"]]) for x in corr["contradictions"]), corr["contradictions"])
        piv = corr["host_pivots"]
        check("cross-host pivot for shared user across hosts", any(p["entity_type"] == "user" and p["value_normalized"] == "alice" and set(p["hosts"]) == {"host-a", "host-b"} for p in piv), piv)
        check("identity cluster user<->SID with human_attribution false", corr["identity_clusters"] and corr["identity_clusters"][0]["human_attribution"] is False and any(m["entity_type"] == "user" and m["value_normalized"] == "alice" for m in corr["identity_clusters"][0]["members"]), corr["identity_clusters"][:1])
        check("missing evidence recorded as gaps not negative proof", any(g["family"] == "memory_dump" or g["scope"] == "capability" for g in corr["evidence_gaps"]), corr["evidence_gaps"])
        # check relationship provenance includes source refs/hashes and no fabricated records
        check("relationships preserve supporting records and provenance", all(r["supporting_records"] and all(s.get("record_id") and s.get("source_sha256") for s in r["supporting_records"]) for r in corr["relationships"]), "missing provenance")

        # findings: duplicate tools same evidence not independent
        rc, fdup = cli(root, ["finding-add", "--case-id", CASE_ID, "--title", "Duplicate-tool EVTX observation", "--description", "EVTX-derived records associate alice with HOST-A; two tools parse the same underlying EVTX evidence.", "--status", "observation", "--claim-scope", "observation", "--severity", "medium", "--record-id", recs["R1"], "--record-id", recs["R18"]])
        check("finding add computes evidence independence from underlying evidence", rc == 0 and fdup.get("ok") and fdup["result"]["independent_source_type_count"] == 1 and fdup["result"]["duplicate_source_tools_not_independent"] is True, fdup.get("result", {}).get("independent_source_types"))
        fdid = fdup["result"]["finding_id"]
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fdid, "--status", "supported_finding", "--reviewer", "selftest-reviewer", "--review-note", "Reviewed synthetic evidence"])
        check("promotion to supported_finding requires analyst review fields", rc == 0 and pr.get("ok") and pr["result"]["status"] == "supported_finding", pr)
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fdid, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Try confirm duplicate source"])
        check("duplicate tools on same evidence cannot satisfy confirmed corroboration", rc != 0 and pr.get("error", {}).get("code") == "CORROBORATION_REQUIRED", pr)
        # independent evidence finding + full promotion
        rc, find = cli(root, ["finding-add", "--case-id", CASE_ID, "--title", "evil.exe observed in Prefetch and MFT", "--description", "Prefetch and MFT records both reference C:\\Temp\\evil.exe with SHA256 on HOST-A.", "--status", "observation", "--claim-scope", "narrow_technical_fact", "--severity", "high", "--record-id", recs["R7"], "--record-id", recs["R8"], "--alternative", "Benign/admin tool named evil.exe", "--alternative", "Path reuse by different file", "--gap", "No memory image analysis", "--limitation", "Execution intent not established", "--action", "Preserve and verify file hash provenance", "--mitre", json.dumps({"technique_id": "T1204", "technique_name": "User Execution", "justification": "Prefetch/MFT path observation only; intent unverified"}), "--entity", "path:c:\\temp\\evil.exe"])
        check("independent-source finding has two independent source types/groups", rc == 0 and find.get("ok") and find["result"]["independent_source_type_count"] == 2 and find["result"]["independent_evidence_groups"] == 2, find.get("result", {}).get("independent_source_types"))
        fid = find["result"]["finding_id"]
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fid, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Skip stage"])
        check("confirmed_finding cannot skip supported_finding stage", rc != 0 and pr.get("error", {}).get("code") == "PROMOTION_STAGE_REQUIRED", pr)
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fid, "--status", "supported_finding", "--reviewer", "", "--review-note", ""])
        check("promotion rejects missing analyst review", rc != 0 and pr.get("error", {}).get("code") in ("ANALYST_REVIEW_REQUIRED", "INVALID_PROMOTION"), pr)
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fid, "--status", "supported_finding", "--reviewer", "selftest-reviewer", "--review-note", "Reviewed synthetic records"])
        rc2, pr2 = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fid, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Two independent source types directly support narrow fact", "--rationale", "Prefetch + MFT independently reference same path/hash"])
        check("two independent source types + review promotes to confirmed_finding", rc == 0 and rc2 == 0 and pr2.get("ok") and pr2["result"]["status"] == "confirmed_finding" and pr2["result"]["confirmation_basis"]["independent_source_types"], pr2)
        # deterministic narrow fact path + contradiction failure
        rc, fdet = cli(root, ["finding-add", "--case-id", CASE_ID, "--title", "Detection result records event 4720", "--description", "Hayabusa detection_result reports a local user account creation event for HOST-A; detection is a triage lead.", "--status", "observation", "--claim-scope", "observation", "--severity", "low", "--record-id", recs["R5"]])
        fdet_id = fdet["result"]["finding_id"]
        cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fdet_id, "--status", "supported_finding", "--reviewer", "selftest-reviewer", "--review-note", "Reviewed detection record"])
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fdet_id, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Try deterministic narrow fact"])
        check("single detection without deterministic basis not confirmed", rc != 0 and pr.get("error", {}).get("code") == "CORROBORATION_REQUIRED", pr)
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fdet_id, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Narrow deterministic record fact", "--deterministic-fact", "--deterministic-basis", "fixture-validated hayabusa parser record"])
        check("validated deterministic narrow fact with reviewer can confirm", rc == 0 and pr.get("ok") and pr["result"]["status"] == "confirmed_finding" and pr["result"]["confidence"] == "low", pr)
        rc, fcon = cli(root, ["finding-add", "--case-id", CASE_ID, "--title", "Conflicting timestamp observation", "--description", "Event 4732 appears with conflicting exact timestamps across records.", "--status", "observation", "--claim-scope", "narrow_technical_fact", "--record-id", recs["R12"], "--contradicting-record", recs["R13"]])
        fcon_id = fcon["result"]["finding_id"]
        cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fcon_id, "--status", "supported_finding", "--reviewer", "selftest-reviewer", "--review-note", "Supported with known contradiction"])
        rc, pr = cli(root, ["finding-promote", "--case-id", CASE_ID, "--finding-id", fcon_id, "--status", "confirmed_finding", "--reviewer", "selftest-reviewer", "--review-note", "Try confirm despite contradiction"])
        check("unresolved contradiction blocks confirmed_finding promotion", rc != 0 and pr.get("error", {}).get("code") == "UNRESOLVED_CONTRADICTION", pr)
        # workflow sync
        rc, sy = cli(root, ["finding-sync-workflow", "--case-id", CASE_ID])
        rc2, sl = cli(root, ["finding-list", "--case-id", CASE_ID])
        check("workflow hypotheses integrate into findings as hypothesis", rc == 0 and sy.get("ok") and sy["result"]["imported"] == 1 and any(f["status"] == "hypothesis" and f.get("investigation_id") == "INV-20260101-000000-aaaaaa" for f in sl["result"]["findings"]), sy)

        # report generation and verification
        rc, rep = cli(root, ["report", "--case-id", CASE_ID, "--timeline-limit", "50", "--timeline-csv-limit", "50"])
        check("report md/json/csv generation succeeds", rc == 0 and rep.get("ok") and Path(rep["result"]["directory"]).is_dir() and "report.md" in rep["result"]["files"] and "report.json" in rep["result"]["files"] and "timeline.csv" in rep["result"]["files"], rep)
        rid = rep["result"]["report_id"]
        rc, ver = cli(root, ["report-verify", "--case-id", CASE_ID, rid])
        check("report verification against records passes", rc == 0 and ver.get("ok") and ver["result"]["passed"], ver)
        report_dir = Path(rep["result"]["directory"])
        rj = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
        md = (report_dir / "report.md").read_text(encoding="utf-8")
        check("report distinguishes observed/interpretation/hypothesis/supported/confirmed layers", "Claim discipline" in md and "observed_record" in json.dumps(rj["sections"]["incident_timeline"]) and any(f["status"] == "confirmed_finding" for f in rj["sections"]["technical_findings"]["findings"]) and any(f["status"] == "hypothesis" for f in rj["sections"]["technical_findings"]["findings"]) and any(r["causation_claimed"] is False for r in rj["sections"]["attack_reconstruction"]["relationships"]), rj["sections"]["technical_findings"]["summary"])
        check("report includes manual requirements, gaps, MITRE, impact, provenance", rj["sections"]["manual_investigation_requirements"]["pending_count"] >= 1 and len(rj["sections"]["evidence_gaps_and_limitations"]["evidence_gaps"]) >= 1 and any(m["technique_id"] == "T1204" for m in rj["sections"]["mitre_attack"]["mappings"]) and any(a["hostname"].lower() == "host-a" for a in rj["sections"]["impact_and_affected_assets"]["affected_assets"]) and rj["sections"]["tool_execution_and_provenance"]["tool_execution_count"] == len(list((case_dir / "execution" / "runs").glob("R-*/job.json"))), rj["sections"]["manual_investigation_requirements"]["pending_count"])
        # Add finding after report -> verify must detect mismatch (tamper/staleness check)
        cli(root, ["finding-add", "--case-id", CASE_ID, "--title", "Post-report finding", "--description", "Added after report generation for stale-report validation.", "--status", "hypothesis", "--record-id", recs["R1"]])
        rc, ver2 = cli(root, ["report-verify", "--case-id", CASE_ID, rid])
        check("report verification detects findings changed after report", rc == 0 and ver2.get("ok") and not ver2["result"]["passed"] and any(c["check"] == "report findings match findings store" and not c["passed"] for c in ver2["result"]["checks"]), ver2.get("result", {}).get("summary"))
        # case isolation / invalid path
        rc, bad = cli(root, ["timeline-query", "--case-id", "99999999-nope", "--limit", "5"])
        check("case isolation rejects unknown case", rc != 0 and bad.get("error", {}).get("code") == "CASE_NOT_FOUND", bad)
        rc, bad = cli(root, ["report", "--case-id", CASE_ID, "--out-dir", str(case_dir / "outside")])
        check("report output path confined to case reports", rc != 0 and bad.get("error", {}).get("code") == "OUTPUT_PATH_ESCAPE", bad)

    passed = sum(1 for r in RESULTS if r["passed"])
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    out = {"passed": passed == len(RESULTS), "passed_checks": passed, "total_checks": len(RESULTS), "checks": RESULTS}
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
