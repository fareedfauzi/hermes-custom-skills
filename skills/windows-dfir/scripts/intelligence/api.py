from __future__ import annotations

import json
from pathlib import Path

from .common import IntelligenceError, case_paths
from .correlate import build as _correlate, load_assessment
from .query import (entity_index_rows, next_index_batch, search_records, source_fingerprint,
                    source_total, timeline_rows, upsert_record, verify_source_case)
from .hardening import bulk_index_batch, classify_source_change
from .store import checkpoint, connect_intel, connect_source_ro, reset_index, utc_now


class IntelligenceAPI:
    """Case-local, read-only-projection intelligence API over normalized case.sqlite3."""

    def __init__(self, root, case_id):
        self.root, self.case_dir, self.source_db, self.intel_dir = case_paths(root, case_id)
        self.case_id = case_id
        self.intel_db = self.intel_dir / "intelligence.sqlite3"
        self._intel = None

    def _conn(self):
        if self._intel is None:
            self._intel = connect_intel(self.intel_db)
        return self._intel

    def close(self):
        if self._intel is not None:
            self._intel.close()
            self._intel = None

    def _meta(self, key, default=None):
        row = self._conn().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def _set_meta(self, key, value):
        self._conn().execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    def _evidence_root_map(self):
        mapping = {}
        ev_dir = self.case_dir / "evidence"
        if ev_dir.is_dir():
            for p in sorted(ev_dir.glob("*.json"))[:5000]:
                try:
                    obj = json.loads(p.read_text(encoding="utf-8"))
                    eid = obj.get("evidence_id")
                    sha = obj.get("sha256")
                    if eid and sha:
                        mapping[eid] = str(sha).lower()
                except Exception:
                    continue
        return mapping

    def index(self, batch_size=50, max_batches=None, resume=True, rebuild=False, bulk=False):
        if bulk and batch_size < 50:
            batch_size = 500
        intel = self._conn()
        source = connect_source_ro(self.source_db)
        evidence_root_map = self._evidence_root_map()
        incremental = False
        updated_hosts = set()
        change_summary = None
        try:
            verify_source_case(source, self.case_id)
            fp = source_fingerprint(self.source_db)
            stored_fp = self._meta("source_fingerprint")
            cp = intel.execute("SELECT * FROM checkpoints WHERE operation='index'").fetchone()
            if rebuild or cp is None:
                reset_index(intel)
                self._set_meta("source_fingerprint", fp)
                self._set_meta("source_file", "parsed/case.sqlite3")
                cp = None
            elif stored_fp != fp:
                if cp["status"] == "complete":
                    # Source changed: distinguish append-only from modification/removal
                    # using stored lightweight row digests. Modified/removed rows force
                    # a conservative rebuild; pure appends remain incremental.
                    change_summary = classify_source_change(source, intel, self.case_id)
                    if change_summary["classification"] == "modified_or_removed":
                        reset_index(intel)
                        self._set_meta("source_fingerprint", fp)
                        self._set_meta("source_file", "parsed/case.sqlite3")
                        cp = None
                        incremental = False
                    else:
                        incremental = True
                        self._set_meta("source_fingerprint", fp)
                else:
                    reset_index(intel)
                    self._set_meta("source_fingerprint", fp)
                    self._set_meta("source_file", "parsed/case.sqlite3")
                    cp = None
            if cp is not None and cp["status"] == "complete" and not rebuild and not incremental:
                total = int(cp["total"])
                return {"status": "complete", "indexed_records": 0, "total_records": total,
                        "resumed": bool(resume), "idempotent": True,
                        "checkpoint": {"operation": "index", "status": "complete", "total": total},
                        "search_backend": self._meta("search_backend", "like"), "incremental": False}
            after = None
            if incremental:
                last = intel.execute(
                    "SELECT ingestion_id, record_id FROM indexed_records ORDER BY ingestion_id DESC, record_id DESC LIMIT 1"
                ).fetchone()
                after = (last[0], last[1]) if last else None
            elif cp is not None and cp["status"] == "partial" and resume:
                if cp["last_ingestion_id"] is not None and cp["last_record_id"] is not None:
                    after = (cp["last_ingestion_id"], cp["last_record_id"])
            elif cp is not None and cp["status"] == "partial" and not resume:
                # Continue from existing checkpoint only when explicitly resuming; otherwise caller starts fresh.
                after = (cp["last_ingestion_id"], cp["last_record_id"]) if cp["last_ingestion_id"] else None
            total = source_total(source, self.case_id)
            processed = int(cp["processed"]) if (cp and cp["status"] == "partial" and resume) else 0
            indexed_now = 0
            batches_run = 0
            last_iid = cp["last_ingestion_id"] if (cp and cp["status"] == "partial" and resume) else None
            last_rid = cp["last_record_id"] if (cp and cp["status"] == "partial" and resume) else None
            while True:
                if max_batches is not None and batches_run >= max_batches:
                    break
                batch = next_index_batch(source, self.case_id, after, batch_size, evidence_root_map)
                if not batch:
                    break
                if bulk:
                    inserted = bulk_index_batch(intel, batch, backend=self._meta("search_backend", "like"))
                    indexed_now += inserted
                    if inserted:
                        for row in batch:
                            if row.get("hostname"):
                                updated_hosts.add(str(row["hostname"]).lower())
                    last_iid, last_rid = batch[-1]["ingestion_id"], batch[-1]["record_id"]
                    processed += len(batch)
                    after = (last_iid, last_rid)
                else:
                    for row in batch:
                        inserted, _ = upsert_record(intel, row)
                        if inserted:
                            indexed_now += 1
                            if row.get("hostname"):
                                updated_hosts.add(str(row["hostname"]).lower())
                        last_iid, last_rid = row["ingestion_id"], row["record_id"]
                        processed += 1
                        after = (row["ingestion_id"], row["record_id"])
                intel.commit()
                batches_run += 1
            total_indexed = int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0])
            status = "complete" if total_indexed >= total else "partial"
            # Check whether any unindexed latest source rows actually remain (bounded probe).
            if status == "partial":
                probe = next_index_batch(source, self.case_id, after, 1, evidence_root_map)
                if not probe:
                    status = "complete"
            if incremental and status == "complete" and (total_indexed != total or indexed_now == 0):
                # Source changed without an append (removal, supersession or in-place
                # modification). Rebuild the derived index safely rather than serving stale rows.
                reset_index(intel)
                self._set_meta("source_fingerprint", fp)
                intel.commit()
                return self.index(batch_size=batch_size, max_batches=max_batches, resume=resume, rebuild=True)
            if incremental and updated_hosts:
                try:
                    raw = intel.execute("SELECT value FROM meta WHERE key='pending_correlation_hosts'").fetchone()
                    pending = set(json.loads(raw[0])) if raw else set()
                except Exception:
                    pending = set()
                pending.update(updated_hosts)
                self._set_meta("pending_correlation_hosts", json.dumps(sorted(pending)))
            checkpoint(intel, "index", status, last_iid, last_rid, min(processed, total), total,
                       {"batch_size": batch_size, "source_fingerprint": fp,
                        "incremental": incremental, "source_file_mutated": False,
                        "updated_hosts": sorted(updated_hosts)})
            intel.commit()
            return {"status": status, "indexed_records": indexed_now, "total_records": total,
                    "indexed_total": total_indexed, "resumed": bool(resume and cp is not None),
                    "idempotent": indexed_now == 0 and status == "complete", "incremental": incremental,
                    "checkpoint": {"operation": "index", "status": status, "last_ingestion_id": last_iid,
                                   "last_record_id": last_rid, "processed": min(processed, total), "total": total},
                    "search_backend": self._meta("search_backend", "like"), "bulk": bool(bulk),
                    "change_summary": change_summary}
        finally:
            source.close()

    def status(self):
        cp_i = self._conn().execute("SELECT * FROM checkpoints WHERE operation='index'").fetchone()
        cp_c = self._conn().execute("SELECT * FROM checkpoints WHERE operation='correlate'").fetchone()
        def cp_obj(row):
            if not row:
                return None
            return {"operation": row["operation"], "status": row["status"],
                    "last_ingestion_id": row["last_ingestion_id"], "last_record_id": row["last_record_id"],
                    "processed": row["processed"], "total": row["total"], "updated_at": row["updated_at"],
                    "details": json.loads(row["details_json"] or "{}")}
        return {"case_id": self.case_id, "index_status": cp_i["status"] if cp_i else "not_run",
                "correlation_status": cp_c["status"] if cp_c else "not_run",
                "search_backend": self._meta("search_backend", "like"),
                "source_file": "parsed/case.sqlite3",
                "intelligence_db": "intelligence/intelligence.sqlite3",
                "checkpoints": {"index": cp_obj(cp_i), "correlate": cp_obj(cp_c)},
                "source_mutated": False}

    def search(self, text=None, host=None, record_type=None, entity_type=None, entity_value=None,
               start=None, end=None, limit=100, cursor=None, include_untimed=False, query=None):
        return search_records(self._conn(), query=query, text=text, host=host, record_type=record_type,
                              entity_type=entity_type, entity_value=entity_value, start=start, end=end,
                              limit=limit, cursor=cursor, include_untimed=include_untimed)

    def timeline(self, host=None, start=None, end=None, include_untimed=False, limit=100, cursor=None):
        return timeline_rows(self._conn(), host=host, start=start, end=end, include_untimed=include_untimed,
                             limit=limit, cursor=cursor)

    def entities(self, entity_type=None, value=None, limit=100, cursor=None):
        return entity_index_rows(self._conn(), entity_type=entity_type, value=value, limit=limit, cursor=cursor)

    def correlate(self, batch_size=50, max_batches=None, resume=False, *, incremental=False,
                  affected_hosts=None, memory_budget_mb=None, max_seconds=None, cancel_event=None,
                  max_group_records=None):
        return _correlate(self._conn(), batch_size=batch_size, max_batches=max_batches, resume=resume,
                          incremental=incremental, affected_hosts=affected_hosts,
                          memory_budget_mb=memory_budget_mb, max_seconds=max_seconds,
                          cancel_event=cancel_event, max_group_records=max_group_records)

    def get_assessment(self, limit=1000):
        return self.assessment(limit=limit)

    def assessment(self, limit=1000):
        return load_assessment(self._conn(), limit=limit)

    def reconcile(self, refresh=True, limit=1000):
        from .reconcile import build_reconciliation, reconciliation_summary
        if refresh:
            build_reconciliation(self._conn(), limit=limit)
        return reconciliation_summary(self._conn(), limit=limit)

    def finding_groups(self, kind=None, limit=500):
        from .reconcile import query_finding_groups
        return query_finding_groups(self._conn(), kind=kind, limit=limit)

    def cross_host(self, refresh=False, clock_tolerance_seconds=300, limit=500):
        from .crosshost import build_cross_host, query_cross_host
        if refresh:
            build_cross_host(self._conn(), clock_tolerance_seconds=clock_tolerance_seconds)
        return query_cross_host(self._conn(), limit=limit)

    def register_host_alias(self, alias, canonical, **extra):
        from .crosshost import register_alias
        return register_alias(self._conn(), alias, canonical, **extra)

    def attack_chain(self, refresh=False, limit=1000):
        from .attackchain import build_attack_chain, query_attack_chain
        if refresh:
            build_attack_chain(self._conn())
        return query_attack_chain(self._conn(), limit=limit)

    def evidence_summary(self):
        intel = self._conn()
        rows = intel.execute("SELECT record_type, artifact_type, COUNT(*) AS c FROM indexed_records GROUP BY record_type, artifact_type").fetchall()
        by_type, by_artifact = {}, {}
        for r in rows:
            by_type[r["record_type"]] = by_type.get(r["record_type"], 0) + int(r["c"])
            if r["artifact_type"]:
                by_artifact[r["artifact_type"]] = by_artifact.get(r["artifact_type"], 0) + int(r["c"])
        det = intel.execute("SELECT COUNT(*) FROM indexed_records WHERE record_type='detection' OR evidence_status='detection_result'").fetchone()[0]
        return {"total_records": int(intel.execute("SELECT COUNT(*) FROM indexed_records").fetchone()[0]),
                "record_types": dict(sorted(by_type.items())), "artifact_types": dict(sorted(by_artifact.items())),
                "detection_records": int(det),
                "hosts": [r[0] for r in intel.execute("SELECT DISTINCT hostname FROM indexed_records WHERE hostname IS NOT NULL ORDER BY hostname LIMIT 1000")]}

    def preflight(self, minimum_free_mb=128):
        import shutil
        path = self.intel_dir if self.intel_dir.exists() else self.case_dir
        usage = shutil.disk_usage(path)
        free_mb = round(usage.free / 1048576, 1)
        return {"case_id": self.case_id, "free_disk_mb": free_mb,
                "minimum_free_mb": minimum_free_mb,
                "sufficient": free_mb >= minimum_free_mb,
                "source_db_bytes": self.source_db.stat().st_size,
                "estimated_intel_bytes": max(1024 * 1024, self.source_db.stat().st_size * 4),
                "schema_version": self._meta("schema_version"), "generated_at": utc_now()}

