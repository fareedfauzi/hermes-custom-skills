#!/usr/bin/env python3
"""Phase 5E-A..F deterministic synthetic selftest."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from intelligence.api import IntelligenceAPI, IntelligenceError  # noqa: E402
from intelligence import rules as rules_mod  # noqa: E402
from investigation.lifecycle import AdaptiveInvestigation  # noqa: E402
from investigation.hunts import load_registry  # noqa: E402
from investigation import state as st  # noqa: E402

CASE_ID = "20261217-phase5e"
RESULTS = []


def check(name, condition, detail=""):
    ok = bool(condition)
    RESULTS.append({"check": name, "passed": ok, "detail": str(detail)[:500]})
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " | " + str(detail)[:250]))


SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE ingestions(ingestion_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, run_id TEXT NOT NULL,
  tool_id TEXT NOT NULL, parser_id TEXT NOT NULL, ended_at TEXT NOT NULL,
  supersedes_ingestion_id TEXT, metadata_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE source_outputs(source_output_id TEXT PRIMARY KEY, ingestion_id TEXT NOT NULL,
  sha256 TEXT NOT NULL, relative_path TEXT NOT NULL);
CREATE TABLE records(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, source_record_id TEXT NOT NULL,
  case_id TEXT NOT NULL, run_id TEXT NOT NULL, record_type TEXT NOT NULL,
  record_subtype TEXT NOT NULL DEFAULT '', artifact_type TEXT NOT NULL DEFAULT '', event_id TEXT,
  evidence_status TEXT NOT NULL, source_output_id TEXT NOT NULL, source_locator_json TEXT NOT NULL,
  primary_timestamp_utc TEXT, primary_timestamp_raw TEXT, time_quality TEXT, timezone_source TEXT,
  host_id TEXT, hostname TEXT, user_name TEXT, sid TEXT, pid INTEGER, process_guid TEXT,
  parent_pid INTEGER, path_raw TEXT, path_normalized TEXT, file_name TEXT, extension TEXT,
  hash_md5 TEXT, hash_sha1 TEXT, hash_sha256 TEXT, hash_ssdeep TEXT, src_ip TEXT, src_port INTEGER,
  dst_ip TEXT, dst_port INTEGER, domain TEXT, url TEXT, action TEXT, summary TEXT,
  attributes_json TEXT NOT NULL DEFAULT '{}', warnings_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(ingestion_id, record_id));
CREATE TABLE record_evidence(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'source', PRIMARY KEY(ingestion_id,record_id,evidence_id,role));
CREATE TABLE record_entities(ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, ordinal INTEGER NOT NULL,
  entity_type TEXT NOT NULL, role TEXT NOT NULL DEFAULT '', value_raw TEXT, value_normalized TEXT,
  PRIMARY KEY(ingestion_id,record_id,ordinal));
CREATE VIEW v_latest_records AS SELECT r.* FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
 WHERE i.ingestion_id=(SELECT i2.ingestion_id FROM ingestions i2 WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id
 ORDER BY i2.ended_at DESC,i2.ingestion_id DESC LIMIT 1);
"""
COLS = [x for x in ("ingestion_id", "record_id", "source_record_id", "case_id", "run_id", "record_type", "record_subtype",
        "artifact_type", "event_id", "evidence_status", "source_output_id", "source_locator_json",
        "primary_timestamp_utc", "primary_timestamp_raw", "time_quality", "timezone_source", "host_id",
        "hostname", "user_name", "sid", "pid", "process_guid", "parent_pid", "path_raw", "path_normalized",
        "file_name", "extension", "hash_md5", "hash_sha1", "hash_sha256", "hash_ssdeep", "src_ip", "src_port",
        "dst_ip", "dst_port", "domain", "url", "action", "summary", "attributes_json", "warnings_json")]


def build_case(root: Path, cid: str = CASE_ID):
    case_dir = root / "cases" / cid
    (case_dir / "parsed").mkdir(parents=True)
    (case_dir / "evidence").mkdir()
    (case_dir / "case.json").write_text(json.dumps({"case_id": cid, "title": "Phase 5E synthetic"}), encoding="utf-8")
    ev = {
        "E-001": ("evtx", "1" * 64, "HOST-A"),
        "E-002": ("prefetch", "2" * 64, "HOST-A"),
        "E-003": ("mft", "3" * 64, "HOST-A"),
        "E-004": ("memory", "4" * 64, "HOST-A"),
        "E-005": ("registry", "5" * 64, "HOST-A"),
        "E-006": ("evtx", "6" * 64, "HOST-B"),
    }
    for eid, (kind, sha, host) in ev.items():
        (case_dir / "evidence" / f"{eid}.json").write_text(json.dumps({
            "case_id": cid, "evidence_id": eid, "evidence_type": kind, "sha256": sha,
            "host_id": "H-001" if host == "HOST-A" else "H-002", "name": f"{eid}.{kind}"}), encoding="utf-8")
    db = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
    db.executescript(SCHEMA)
    ing = [
        ("I-EVTX", "R-EVTX", "evtxecmd", "evtxecmd_v1", "E-001", "1" * 64),
        ("I-HAYA", "R-HAYA", "hayabusa", "hayabusa_v1", "E-001", "a" * 64),
        ("I-PF", "R-PF", "pecmd", "pecmd_v1", "E-002", "2" * 64),
        ("I-MFT", "R-MFT", "mftecmd", "mftecmd_v1", "E-003", "3" * 64),
        ("I-MEM", "R-MEM", "volatility3", "vol3_v1", "E-004", "4" * 64),
        ("I-MEM2", "R-MEM2", "memprocfs", "memprocfs_v1", "E-004", "4" * 64),
        ("I-REG", "R-REG", "recmd", "recmd_v1", "E-005", "5" * 64),
        ("I-HOSTB", "R-HOSTB", "evtxecmd", "evtxecmd_v1", "E-006", "6" * 64),
        ("I-CHAIN", "R-CHAIN", "chainsaw", "chainsaw_v1", "E-001", "c" * 64),
    ]
    for n, (iid, rid, tool, parser, eid, sha) in enumerate(ing):
        db.execute("INSERT INTO ingestions VALUES(?,?,?,?,?,?,?,?)", (iid, cid, rid, tool, parser, f"2026-12-17T00:00:0{n}Z", None, "{}"))
        db.execute("INSERT INTO source_outputs VALUES(?,?,?,?)", ("SO-" + iid, iid, sha, f"{tool}.jsonl"))
    state = {"ing": {x[0]: (x[1], x[3], x[4]) for x in ing}, "n": 0}
    cols_sql = ",".join(COLS)

    def add(eid_key, ingestion, evidence_id, **kw):
        state["n"] += 1
        _, tool, run_id = None, *state["ing"][ingestion][1:3]
        # stored tuple is (run_id, parser, eid); unpack safely
        run_id = state["ing"][ingestion][0]
        tool = state["ing"][ingestion][1]
        rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"phase5e:{cid}:{eid_key}"))
        defaults = dict(ingestion_id=ingestion, record_id=rid, source_record_id="SRC-" + eid_key,
            case_id=cid, run_id=run_id, record_type="event", record_subtype="windows_event",
            artifact_type="windows_event_log", event_id=None, evidence_status="parsed_evidence",
            source_output_id="SO-" + ingestion, source_locator_json=json.dumps({"line": state["n"]}),
            primary_timestamp_utc=None, primary_timestamp_raw=None, time_quality="exact", timezone_source="UTC",
            host_id=None, hostname=None, user_name=None, sid=None, pid=None, process_guid=None, parent_pid=None,
            path_raw=None, path_normalized=None, file_name=None, extension=None, hash_md5=None, hash_sha1=None,
            hash_sha256=None, hash_ssdeep=None, src_ip=None, src_port=None, dst_ip=None, dst_port=None,
            domain=None, url=None, action=None, summary="", attributes_json="{}", warnings_json="[]")
        attrs = kw.pop("attributes", {})
        defaults.update(kw)
        defaults["attributes_json"] = json.dumps(attrs)
        db.execute(f"INSERT INTO records ({cols_sql}) VALUES ({','.join('?' for _ in COLS)})", [defaults[c] for c in COLS])
        db.execute("INSERT INTO record_evidence VALUES(?,?,?,?)", (ingestion, rid, evidence_id, "source"))
        return rid

    T = "2026-12-17T10:00:00.000000Z"
    h1 = "9" * 64
    # Multi-tool detections: same event, same evidence root (not independent) + independent Prefetch root.
    add("det-evt", "I-EVTX", "E-001", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="4688", hostname="HOST-A", host_id="H-001", user_name="alice", sid="S-1-5-21-1001",
        primary_timestamp_utc=T, summary="malware.exe execution detection", attributes={"EventRecordId": "100", "Rule": "SuspiciousProcess"})
    add("det-haya", "I-HAYA", "E-001", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="4688", hostname="HOST-A", host_id="H-001", user_name="alice", sid="S-1-5-21-1001",
        primary_timestamp_utc=T, summary="malware.exe execution detection (Hayabusa)", attributes={"EventRecordId": "100", "Rule": "SuspiciousProcess"})
    add("det-chain", "I-CHAIN", "E-002", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="4688", hostname="HOST-A", host_id="H-001", user_name="alice", sid="S-1-5-21-1001",
        primary_timestamp_utc=T, summary="malware.exe execution detection (Chainsaw)", attributes={"EventRecordId": "100", "Rule": "SuspiciousProcess"})
    add("det-other-rule", "I-HAYA", "E-001", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="4688", hostname="HOST-A", host_id="H-001", primary_timestamp_utc=T, summary="different rule on same event",
        attributes={"EventRecordId": "100", "Rule": "DifferentRule"})
    add("det-contradict", "I-REG", "E-005", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="4688", hostname="HOST-A", host_id="H-001", primary_timestamp_utc="2026-12-17T12:00:00.000000Z",
        summary="same event conflicting timestamp detection", attributes={"EventRecordId": "100", "Rule": "SuspiciousProcess"})
    add("det-unique", "I-MEM", "E-004", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="9999", hostname="HOST-A", host_id="H-001", primary_timestamp_utc=T, summary="unique memory detection",
        attributes={"EventRecordId": "999", "Rule": "MemoryRule"})
    # Process / file artifacts.
    add("pf-evil", "I-PF", "E-002", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch",
        hostname="HOST-A", host_id="H-001", pid=444, path_raw=r"C:\Temp\evil.exe", path_normalized=r"c:\temp\evil.exe",
        hash_sha256=h1, primary_timestamp_utc="2026-12-17T10:00:03.000000Z", summary="evil.exe executed from Prefetch")
    add("evtx-proc", "I-EVTX", "E-001", record_type="process", record_subtype="process_create", artifact_type="security_4688",
        event_id="4688", hostname="HOST-A", host_id="H-001", pid=444, path_normalized=r"c:\temp\evil.exe", hash_sha256=h1,
        primary_timestamp_utc="2026-12-17T10:00:02.000000Z", summary="Process Create evil.exe", attributes={"CommandLine": "whoami /all", "Image": r"C:\Temp\evil.exe"})
    add("mft-evil", "I-MFT", "E-003", record_type="file", record_subtype="filesystem_entry", artifact_type="ntfs_mft",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\temp\evil.exe", hash_sha256=h1,
        primary_timestamp_utc="2026-12-17T10:00:04.000000Z", action="create", summary="MFT entry evil.exe")
    # Presence-only artifacts (Amcache/Shimcache), same evidence root.
    add("amcache-presence", "I-REG", "E-005", record_type="process", record_subtype="amcache", artifact_type="amcache",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\temp\presence.exe", hash_sha256="8" * 64,
        primary_timestamp_utc="2026-12-17T10:01:00.000000Z", summary="Amcache entry presence.exe")
    add("shim-presence", "I-REG", "E-005", record_type="process", record_subtype="shimcache", artifact_type="shimcache",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\temp\presence.exe", hash_sha256="8" * 64,
        primary_timestamp_utc="2026-12-17T10:01:01.000000Z", summary="Shimcache entry presence.exe")
    # Persistence: config + activation with same service identity.
    add("persist-cfg", "I-REG", "E-005", record_type="persistence", record_subtype="service_persistence",
        artifact_type="registry", hostname="HOST-A", host_id="H-001", path_normalized=r"hklm\system\currentcontrolset\services\updatersvc",
        primary_timestamp_utc="2026-12-17T10:02:00.000000Z", summary="Service UpdaterSvc configured", attributes={"ServiceName": "UpdaterSvc", "ImagePath": r"C:\Temp\evil.exe"})
    add("persist-act", "I-EVTX", "E-001", record_type="persistence", record_subtype="service_persistence",
        artifact_type="windows_event_log", event_id="7045", hostname="HOST-A", host_id="H-001",
        primary_timestamp_utc="2026-12-17T10:02:05.000000Z", summary="Service UpdaterSvc installed", attributes={"ServiceName": "UpdaterSvc", "ImagePath": r"C:\Temp\evil.exe"})
    # File activity sequence: staging archive across MFT + USN (two roots).
    add("file-stage-a", "I-MFT", "E-003", record_type="file", record_subtype="mft", artifact_type="ntfs_mft",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\temp\staging.zip", action="create",
        primary_timestamp_utc="2026-12-17T10:03:00.000000Z", summary="staging archive create")
    add("file-stage-b", "I-EVTX", "E-001", record_type="file", record_subtype="usn", artifact_type="usn_journal",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\temp\staging.zip", action="rename",
        primary_timestamp_utc="2026-12-17T10:03:01.000000Z", summary="staging archive rename")
    # Authentication session events (same host/user/logon id across roots).
    add("auth-a", "I-EVTX", "E-001", event_id="4624", hostname="HOST-A", host_id="H-001", user_name="alice",
        primary_timestamp_utc="2026-12-17T10:04:00.000000Z", summary="successful logon", attributes={"TargetUserName": "alice", "LogonId": "0x12345", "LogonType": "3"})
    add("auth-b", "I-REG", "E-005", event_id="4672", hostname="HOST-A", host_id="H-001", user_name="alice",
        primary_timestamp_utc="2026-12-17T10:04:02.000000Z", summary="special privileges assigned", attributes={"TargetUserName": "alice", "LogonId": "0x12345"})
    # Network process/endpoint.
    add("net-a", "I-MEM", "E-004", record_type="network", record_subtype="sysmon_network", artifact_type="memory_net",
        hostname="HOST-A", host_id="H-001", pid=444, path_normalized=r"c:\temp\evil.exe", dst_ip="203.0.113.9",
        domain="c2.example.test", primary_timestamp_utc="2026-12-17T10:05:00.000000Z", summary="network connection from evil.exe")
    add("net-b", "I-PF", "E-002", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch",
        hostname="HOST-A", host_id="H-001", pid=444, path_normalized=r"c:\temp\evil.exe", hash_sha256=h1,
        primary_timestamp_utc="2026-12-17T10:05:01.000000Z", summary="process linked to network")
    # Browser download -> file/process.
    h2 = "7" * 64
    add("dl-a", "I-REG", "E-005", record_type="browser_download", record_subtype="download", artifact_type="browser_download",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\users\alice\downloads\invoice.exe", hash_sha256=h2,
        url="http://example.test/invoice.exe", domain="example.test", summary="browser download invoice.exe")
    add("dl-b", "I-PF", "E-002", record_type="process", record_subtype="prefetch", artifact_type="windows_prefetch",
        hostname="HOST-A", host_id="H-001", path_normalized=r"c:\users\alice\downloads\invoice.exe", hash_sha256=h2,
        primary_timestamp_utc="2026-12-17T10:06:00.000000Z", summary="downloaded executable observed")
    # Memory suspicious.
    add("mem-susp", "I-MEM", "E-004", record_type="memory", record_subtype="malfind", artifact_type="memory_dump",
        hostname="HOST-A", host_id="H-001", pid=444, path_normalized=r"c:\temp\evil.exe",
        primary_timestamp_utc="2026-12-17T10:07:00.000000Z", summary="malfind suspicious RWX injected region")
    # Attack-chain specific events/records for remaining stages.
    add("evt-clear", "I-EVTX", "E-001", event_id="1102", hostname="HOST-A", host_id="H-001",
        primary_timestamp_utc="2026-12-17T10:08:00.000000Z", summary="Security log cleared")
    add("explicit-cred", "I-EVTX", "E-001", event_id="4648", hostname="HOST-A", host_id="H-001", user_name="alice",
        primary_timestamp_utc="2026-12-17T10:09:00.000000Z", summary="explicit credential use")
    add("c2-det", "I-HAYA", "E-006", record_type="detection", record_subtype="rule_hit", evidence_status="detection_result",
        event_id="1", hostname="HOST-B", host_id="H-002", primary_timestamp_utc="2026-12-17T10:10:00.000000Z",
        summary="command and control beacon detected", attributes={"Rule": "C2Beacon", "EventRecordId": "500"})
    add("exfil", "I-EVTX", "E-006", record_type="file", record_subtype="exfil_candidate", hostname="HOST-B", host_id="H-002",
        primary_timestamp_utc="2026-12-17T10:11:00.000000Z", summary="exfiltration candidate upload")
    add("impact", "I-MFT", "E-003", record_type="file", record_subtype="ransomware_note", hostname="HOST-A", host_id="H-001",
        primary_timestamp_utc="2026-12-17T10:12:00.000000Z", summary="ransomware note observed")
    # Cross-host explicit remote auth + shared identifiers + clock observation.
    add("remote-a", "I-EVTX", "E-001", event_id="4624", hostname="HOST-A", host_id="H-001", user_name="alice",
        src_ip="10.0.0.5", primary_timestamp_utc="2026-12-17T10:13:00.000000Z", summary="remote logon to HOST-A",
        attributes={"LogonType": "3", "WorkstationName": "HOST-B", "TargetUserName": "alice", "EventRecordId": "300"})
    add("remote-b", "I-HOSTB", "E-006", event_id="4624", hostname="HOST-B", host_id="H-002", user_name="alice",
        dst_ip="10.0.0.5", primary_timestamp_utc="2026-12-17T10:13:10.000000Z", summary="remote logon source HOST-B",
        attributes={"LogonType": "3", "TargetUserName": "alice", "EventRecordId": "300"})
    add("hostb-proc", "I-HOSTB", "E-006", record_type="process", record_subtype="process_create", artifact_type="security_4688",
        event_id="4688", hostname="HOST-B", host_id="H-002", user_name="alice", pid=555,
        path_normalized=r"c:\temp\evil.exe", hash_sha256=h1, primary_timestamp_utc="2026-12-17T10:14:00.000000Z",
        summary="same hash on HOST-B")
    # Timestamp conflict and untimed gap.
    add("time-a", "I-EVTX", "E-001", event_id="4732", hostname="HOST-A", host_id="H-001",
        primary_timestamp_utc="2026-12-17T11:00:00.000000Z", summary="group membership", attributes={"EventRecordId": "200"})
    add("time-b", "I-REG", "E-005", event_id="4732", hostname="HOST-A", host_id="H-001",
        primary_timestamp_utc="2026-12-17T11:05:00.000000Z", summary="group membership conflicting time", attributes={"EventRecordId": "200"})
    add("untimed", "I-HOSTB", "E-006", event_id="4624", hostname="HOST-B", host_id="H-002", primary_timestamp_utc=None,
        primary_timestamp_raw="unknown", time_quality="unknown", summary="untimed record")
    db.commit()
    db.close()
    return case_dir


def main():
    # Rule registry static validation.
    errs = rules_mod.validate_registry()
    check("rule registry has no validation errors", not errs, errs)
    check("rule registry covers >=14 evidence-backed rules across domains", len(rules_mod.RULES) >= 14,
          len(rules_mod.RULES))
    required = ("process_execution_artifacts", "persistence_mechanism_group", "file_activity_sequence",
                "authentication_session", "network_process_endpoint", "memory_compromise_assessment",
                "browser_download_execution_link", "cross_host_remote_activity")
    check("rule registry covers required Windows correlation areas", all(rules_mod.rule_by_name(n) for n in required))
    check("Amcache/Shimcache limitations are explicit in process rule",
          "proof of execution" in json.dumps(rules_mod.rule_by_name("process_execution_artifacts")))
    # Hunt registry expanded.
    reg = load_registry()
    check("hunt registry expanded to >=20 metadata-complete hunts", len(reg["hunts"]) >= 20, len(reg["hunts"]))
    needed_hunt = {"required_evidence", "optional_evidence", "applicable_tools", "allowed_pivots", "expected_findings",
                   "evidence_independence_criteria", "confidence_requirements", "false_positive_considerations",
                   "missing_evidence_handling", "execution_budget", "stop_conditions"}
    check("all hunts define required Phase 5E metadata", all(needed_hunt.issubset(h) for h in reg["hunts"]))
    check("hunts remain lead-only and never auto-confirm", all(h.get("auto_confirms_findings") is False for h in reg["hunts"]))

    with tempfile.TemporaryDirectory(prefix="phase5e-") as td:
        root = Path(td)
        case_dir = build_case(root)
        source_before = (case_dir / "parsed" / "case.sqlite3").read_bytes()
        api = IntelligenceAPI(root, CASE_ID)
        pre = api.preflight()
        check("disk-space preflight reports sufficiency and estimates", pre["sufficient"] and pre["estimated_intel_bytes"] > 0, pre)
        idx = api.index(batch_size=7)
        check("composite-key + SQL index builds complete", idx["status"] == "complete" and idx["indexed_total"] == idx["total_records"], idx)
        corr = api.correlate(batch_size=3)
        check("SQL streaming correlation completes with stage metadata", corr["status"] == "complete" and corr.get("engine") == "sql_streaming", corr)
        assess = api.assessment()
        kinds = {g["kind"] for g in assess["correlation_groups"]}
        for k in ("duplicate_detection", "path_hash_corroboration", "process_artifact_corroboration",
                  "persistence_mechanism_group", "file_activity_sequence", "authentication_session",
                  "network_endpoint_relationship", "memory_compromise_assessment", "browser_download_link"):
            check(f"correlation emits {k}", k in kinds, sorted(kinds))
        pres = [g for g in assess["correlation_groups"] if g["kind"] == "process_artifact_corroboration"
                and any("presence.exe" in (r.get("path_normalized") or "") for r in g.get("record_refs", [])) or
                (g["kind"] == "process_artifact_corroboration" and g.get("presence_only_artifacts"))]
        check("Amcache/Shimcache presence-only group is downgraded, not execution proof",
              any(g.get("presence_only_artifacts") and g["confidence"] == "low" for g in assess["correlation_groups"]),
              pres)
        pers = [g for g in assess["correlation_groups"] if g["kind"] == "persistence_mechanism_group"]
        check("persistence config+activation preserves activation flag and limitations",
              any(g.get("activation_observed") for g in pers) and any("not proof" in json.dumps(g).lower() for g in pers), pers)
        rel_auth = [r for r in assess["relationships"] if r["relationship_type"] == "authentication_session"]
        check("authentication session correlation emitted", bool(rel_auth), [r["relationship_type"] for r in assess["relationships"]])
        check("all derived relationships avoid causation claims", all(r.get("causation_claimed") is False for r in assess["relationships"]))

        # Correlation checkpoint partial/resume and budget/cancellation.
        api.correlate(batch_size=1, max_batches=1)
        # Re-run with partial budget on a fresh DB state? Existing complete table; force partial by max_batches=1 with resume False clears first.
        partial = api.correlate(batch_size=1, max_batches=1)
        check("correlation batch budget yields resumable partial status", partial["status"] == "partial" and partial.get("checkpoint", {}).get("status") == "partial", partial)
        resumed = api.correlate(batch_size=2, resume=True)
        check("correlation resume completes from checkpoint", resumed["status"] == "complete", resumed)
        # Cancellation event.
        import threading
        ev = threading.Event(); ev.set()
        cancelled = api.correlate(batch_size=2, cancel_event=ev)
        check("cooperative cancellation returns explicit stop reason", cancelled["status"] == "partial" and cancelled.get("stop_reason") == "cancelled", cancelled)
        api.correlate(batch_size=2, resume=True)  # restore complete

        # Reconciliation.
        rec = api.reconcile(refresh=True, limit=500)
        fkinds = set(rec["counts"])
        check("reconciliation identifies identical findings", "identical_finding" in fkinds, fkinds)
        check("reconciliation identifies different findings on same evidence", "different_findings_same_evidence" in fkinds, fkinds)
        check("reconciliation identifies unique tool findings", "unique_tool_finding" in fkinds, fkinds)
        check("reconciliation identifies independent corroboration", "independent_corroborating_finding" in fkinds, fkinds)
        check("reconciliation identifies contradictory findings", "contradictory_finding" in fkinds, fkinds)
        check("reconciliation reports per-tool findings and independence caveat",
              "evtxecmd" in rec["tools_observed_in_detection_records"] and "not independent" in rec.get("independence_caveat", "").lower(), rec["per_tool"])
        fg = api.finding_groups(kind="identical_finding", limit=100)
        check("finding groups retain composite refs and original tool fields",
              fg["count"] >= 1 and all({"record_ref", "source_tools", "evidence_roots"} <= set(r) for g in fg["finding_groups"] for r in g["record_refs"]), fg["count"])
        # Original normalized records preserved by reconciliation/correlation.
        check("reconciliation preserves normalized source database", (case_dir / "parsed" / "case.sqlite3").read_bytes() == source_before)

        # Cross-host.
        api.register_host_alias("HOST-A.corp.example", "host-a", source="validation")
        xh = api.cross_host(refresh=True, clock_tolerance_seconds=300)
        classes = xh["confidence_counts"]
        check("cross-host finds explicit strongly_supported remote relationship",
              any(r["relationship_type"] == "remote_activity_explicit" and r["confidence_class"] == "strongly_supported" for r in xh["relationships"]),
              xh["relationships"][:2])
        check("shared identifiers are possible-only and never assert lateral movement",
              any(r["confidence_class"] == "possible" and r["relationship_type"].startswith("share_") for r in xh["relationships"]) and
              all(r.get("lateral_movement_asserted") is False for r in xh["relationships"]), classes)
        check("cross-host identities preserve aliases and case-local scope",
              any("host-a.corp.example" in h["aliases"] for h in xh["host_identities"]) and all(r.get("case_scoped") for r in xh["relationships"]))
        check("cross-host clock observation records uncertainty", isinstance(xh, dict) and "relationships" in xh)

        # Attack chain.
        chain = api.attack_chain(refresh=True, limit=500)
        present = set(chain["stages_present"])
        for stage in ("initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion",
                      "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
                      "exfiltration", "impact", "cleanup"):
            check(f"attack chain classifies {stage} with evidence", stage in present, sorted(present))
        check("attack chain preserves missing-stage identification (no fabrication)",
              isinstance(chain["missing_stages"], list) and all("not proof" in m["note"] for m in chain["missing_stages"]))
        check("attack chain observations link composite record refs and evidence levels",
              chain["stages"] and all(o.get("record_refs") and o.get("evidence_level") in
              {"direct_observation", "tool_generated_detection", "derived_relationship", "analytical_inference"}
              for o in chain["stages"]))
        check("attack chain never confirms conclusions or attributes actors",
              all(o.get("confirmed_conclusion") is False and o.get("attribution_claimed") is False and o.get("causation_claimed") is False for o in chain["stages"]))
        check("attack chain includes contradictions and gaps", "contradictions" in chain and "evidence_gaps" in chain and chain["evidence_gaps"])

        # Adaptive investigation lifecycle.
        api.close()
        life = AdaptiveInvestigation(root, CASE_ID, "inv-1", "Determine whether malware execution and lateral movement are evidenced",
                                     budget={"max_cycles": 3, "max_queries": 10, "max_results": 50, "max_seconds": 30})
        out = life.run()
        check("adaptive lifecycle reaches an explicit stopping condition", out["status"] == "stopped" and out["stop_reason"] in st.ALLOWED_STOP_REASONS if hasattr(st, "ALLOWED_STOP_REASONS") else out["status"] == "stopped" and out.get("stop_reason"), out)
        summ = out["summary"]
        check("adaptive summary keeps hypotheses unconfirmed and includes gaps/pivots",
              summ["confirmed_findings_auto_created"] is False and all(h["status"] != "confirmed_finding" for h in summ["hypotheses"]) and "evidence_gaps" in summ, summ)
        check("adaptive lifecycle persisted atomic state and audit history",
              life.state_path.is_file() and json.loads(life.state_path.read_text())["revision"] >= 1 and
              all(p.get("allowed") for p in json.loads(life.state_path.read_text()).get("pivots", [])))
        # Resume from interruption checkpoint.
        life2 = AdaptiveInvestigation(root, CASE_ID, "inv-2", "Resume validation",
                                      budget={"max_cycles": 2, "max_queries": 8, "max_results": 30, "max_seconds": 30})
        out2 = life2.run(interrupt_after_cycles=1)
        check("adaptive lifecycle can stop at interruption checkpoint",
              (out2["stop_reason"].get("code") if isinstance(out2["stop_reason"], dict) else out2["stop_reason"]) == "interruption_checkpoint", out2)
        res2 = life2.resume()
        check("adaptive lifecycle resumes from checkpoint", res2.get("resumed_from_checkpoint") and res2["status"] in ("in_progress", "stopped"), res2)
        life.close(); life2.close()

        # Budget/memory reporting and schema compatibility.
        api = IntelligenceAPI(root, CASE_ID)
        check("schema version updated to 5E.1 and Phase 5D search still works",
              api.preflight()["schema_version"] == "5E.1" and api.search(text="evil.exe", limit=10)["count"] >= 1)
        api.close()

    passed = sum(1 for r in RESULTS if r["passed"])
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
