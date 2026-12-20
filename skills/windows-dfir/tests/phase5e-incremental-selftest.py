#!/usr/bin/env python3
"""Phase 5E-A incremental indexing/correlation and modified/superseded/removed source handling."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path

import importlib.util
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from intelligence.api import IntelligenceAPI  # noqa: E402
spec = importlib.util.spec_from_file_location("phase5e_selftest", ROOT / "tests" / "phase5e-selftest.py")
_mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(_mod)
build_case, CASE_ID = _mod.build_case, _mod.CASE_ID

RESULTS = []


def check(name, cond, detail=""):
    ok = bool(cond)
    RESULTS.append({"check": name, "passed": ok, "detail": str(detail)[:500]})
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " | " + str(detail)[:300]))


def add_record(case_dir, key, **kw):
    db = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
    iid = "I-ZINC"
    db.execute("INSERT OR IGNORE INTO ingestions VALUES(?,?,?,?,?,?,?,?)", (iid, CASE_ID, "R-ZINC", "evtxecmd", "evtxecmd_v1", "2026-12-17T23:59:00Z", None, "{}"))
    db.execute("INSERT OR IGNORE INTO source_outputs VALUES(?,?,?,?)", ("SO-I-ZINC", iid, "f" * 64, "inc.jsonl"))
    cols = [r[1] for r in db.execute("PRAGMA table_info(records)")]
    base = dict(zip(cols, db.execute("SELECT * FROM records LIMIT 1").fetchone()))
    base.update(ingestion_id=iid, record_id=str(uuid.uuid5(uuid.NAMESPACE_URL, "inc:" + key)), run_id="R-ZINC",
                source_output_id="SO-I-ZINC", source_record_id="SRC-" + key, summary=kw.get("summary", "incremental-new"),
                hostname="HOST-A", host_id="H-001", record_type="process", record_subtype="process_create",
                artifact_type="security_4688", event_id="4688", path_normalized=r"c:\temp\evil.exe",
                hash_sha256="9" * 64, primary_timestamp_utc="2026-12-17T23:59:00.000000Z",
                attributes_json=json.dumps({"New": True}), warnings_json="[]")
    for k, v in kw.items():
        if k in base:
            base[k] = v
    db.execute(f"INSERT INTO records ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [base[c] for c in cols])
    db.execute("INSERT OR IGNORE INTO record_evidence VALUES(?,?,?,?)", (iid, base["record_id"], "E-001", "source"))
    db.commit(); db.close()
    return base["record_id"]


def main():
    with tempfile.TemporaryDirectory(prefix="phase5e-inc-") as td:
        root = Path(td)
        case_dir = build_case(root)
        api = IntelligenceAPI(root, CASE_ID)
        idx = api.index(batch_size=7)
        corr = api.correlate(batch_size=5)
        check("initial index/correlation complete", idx["status"] == "complete" and corr["status"] == "complete", (idx.get("status"), corr.get("status")))
        intel = api._conn()
        hostb_before = int(intel.execute("SELECT COUNT(*) FROM correlation_refs WHERE hostname='host-b'").fetchone()[0])
        check("initial correlation has host-b provenance refs", hostb_before > 0, hostb_before)
        rid = add_record(case_dir, "inc1", summary="incremental-corr-marker")
        inc = api.index(batch_size=7)
        check("appended source record indexes incrementally", inc.get("incremental") is True and inc["indexed_records"] == 1, inc)
        pending = api._meta("pending_correlation_hosts")
        check("index records pending correlation host set", "host-a" in (pending or ""), pending)
        ic = api.correlate(batch_size=5, incremental=True)
        check("incremental correlation completes with affected hosts only",
              ic["status"] == "complete" and ic.get("incremental") is True and ic.get("affected_hosts") == ["host-a"], ic)
        hostb_after = int(intel.execute("SELECT COUNT(*) FROM correlation_refs WHERE hostname='host-b'").fetchone()[0])
        check("incremental correlation preserves unaffected host-derived items", hostb_after == hostb_before and hostb_after > 0, (hostb_before, hostb_after))
        check("incremental correlation clears pending host marker", api._meta("pending_correlation_hosts") is None)
        check("incremental record searchable", api.search(text="incremental-corr-marker", limit=5)["count"] == 1)
        # In-place modification with unchanged composite key must trigger safe rebuild.
        sdb = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
        sdb.execute("UPDATE records SET summary=? WHERE record_id=?", ("modified-source-marker", rid))
        sdb.commit(); sdb.close()
        mod = api.index(batch_size=7)
        check("in-place source modification triggers safe rebuild", mod["status"] == "complete" and mod["indexed_total"] == mod["total_records"], mod)
        check("modified content visible after rebuild and old content gone",
              api.search(text="modified-source-marker", limit=5)["count"] == 1 and api.search(text="incremental-corr-marker", limit=5)["count"] == 0)
        # Removal must trigger safe rebuild and reduce total.
        sdb = sqlite3.connect(case_dir / "parsed" / "case.sqlite3")
        sdb.execute("DELETE FROM record_evidence WHERE record_id=?", (rid,))
        sdb.execute("DELETE FROM records WHERE record_id=?", (rid,))
        sdb.commit(); sdb.close()
        rem = api.index(batch_size=7)
        check("removed source record triggers safe rebuild and total reflects source",
              rem["status"] == "complete" and rem["indexed_total"] == rem["total_records"] and api.search(text="modified-source-marker", limit=5)["count"] == 0, rem)
        # Resource budget memory/time check yields partial with stop_reason and can resume.
        part = api.correlate(batch_size=1, max_batches=1)
        check("correlation bounded batch yields resumable partial", part["status"] == "partial", part)
        done = api.correlate(batch_size=5, resume=True)
        check("correlation resumes after incremental/rebuild operations", done["status"] == "complete", done)
        api.close()
    passed = sum(1 for r in RESULTS if r["passed"])
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
