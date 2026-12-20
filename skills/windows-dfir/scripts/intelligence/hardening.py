from __future__ import annotations

"""Phase 5F-D production hardening helpers for the case-local intelligence sidecar."""

import json
import sqlite3

from .query import DIGEST_FIELDS, row_digest, build_search_text, bulk_upsert_record, upsert_record


SOURCE_SELECT = "SELECT r.ingestion_id, r.record_id, " + ", ".join(f"r.{f}" for f in DIGEST_FIELDS) + """
  FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
  WHERE i.case_id=?
    AND i.ingestion_id=(SELECT i2.ingestion_id FROM ingestions i2
      WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id
      ORDER BY i2.ended_at DESC, i2.ingestion_id DESC LIMIT 1)
    AND (r.ingestion_id>? OR (r.ingestion_id=? AND r.record_id>?))
  ORDER BY r.ingestion_id, r.record_id LIMIT ?
"""


def iter_source_digest_rows(source_conn, case_id: str, batch_size: int = 5000):
    """Bounded, read-only source scan for lightweight row-level change detection."""
    after = ("", "")
    last = None
    while True:
        rows = source_conn.execute(SOURCE_SELECT, (case_id, after[0], after[0], after[1], batch_size)).fetchall()
        if not rows:
            break
        for row in rows:
            d = {k: row[k] for k in row.keys()}
            last = (d["ingestion_id"], d["record_id"])
            yield d
        if last is None or len(rows) < batch_size:
            break
        after = last


def classify_source_change(source_conn, intel, case_id: str, batch_size: int = 5000, *, max_changes: int = 25) -> dict:
    """Compare source rows against stored digests.

    Append-only changes remain incremental; modified or removed rows return a
    conservative rebuild classification so dependent correlation/intelligence
    cannot silently serve stale data.
    """
    seen_existing = 0
    new = modified = removed = 0
    samples = []
    for row in iter_source_digest_rows(source_conn, case_id, batch_size):
        digest = row_digest(row)
        stored = intel.execute("SELECT row_hash FROM source_record_hashes WHERE ingestion_id=? AND record_id=?",
                               (row["ingestion_id"], row["record_id"])).fetchone()
        if stored is None:
            new += 1
        else:
            seen_existing += 1
            if stored[0] != digest:
                modified += 1
                if len(samples) < max_changes:
                    samples.append({"ingestion_id": row["ingestion_id"], "record_id": row["record_id"]})
    hashed_total = int(intel.execute("SELECT COUNT(*) FROM source_record_hashes").fetchone()[0])
    removed = max(0, hashed_total - seen_existing)
    classification = "modified_or_removed" if (modified or removed) else ("append_only" if new else "unchanged")
    return {"classification": classification, "new_rows": new, "modified_rows": modified,
            "removed_rows": removed, "stored_digest_rows": hashed_total,
            "sample_changes": samples}


def bulk_index_batch(intel, batch, *, backend=None):
    """Insert a batch of source rows using cached FTS backend and executemany entities."""
    if backend is None:
        r = intel.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()
        backend = r[0] if r else "like"
    inserted = 0
    for row in batch:
        added, _ = bulk_upsert_record(intel, row, backend=backend)
        if added:
            inserted += 1
    return inserted
