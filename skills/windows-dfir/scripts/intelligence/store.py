from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoints(
  operation TEXT PRIMARY KEY, status TEXT NOT NULL, last_ingestion_id TEXT,
  last_record_id TEXT, processed INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS indexed_records(
  row_id INTEGER PRIMARY KEY AUTOINCREMENT, ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL,
  source_record_id TEXT NOT NULL, record_type TEXT NOT NULL, record_subtype TEXT NOT NULL,
  artifact_type TEXT NOT NULL, event_id TEXT, evidence_status TEXT NOT NULL,
  timestamp_utc TEXT, timestamp_raw TEXT, time_quality TEXT, timezone_source TEXT,
  host_id TEXT, hostname TEXT, user_name TEXT, sid TEXT, pid INTEGER, process_guid TEXT,
  parent_pid INTEGER, path_raw TEXT, path_normalized TEXT, hash_sha256 TEXT,
  src_ip TEXT, dst_ip TEXT, domain TEXT, url TEXT, action TEXT, summary TEXT NOT NULL,
  attributes_json TEXT NOT NULL, evidence_ids_json TEXT NOT NULL, evidence_roots_json TEXT NOT NULL,
  source_tools_json TEXT NOT NULL, search_text TEXT NOT NULL,
  UNIQUE(ingestion_id,record_id));
CREATE INDEX IF NOT EXISTS ir_time_key ON indexed_records(timestamp_utc,ingestion_id,record_id);
CREATE INDEX IF NOT EXISTS ir_host_time ON indexed_records(hostname,timestamp_utc,ingestion_id,record_id);
CREATE INDEX IF NOT EXISTS ir_path_hash ON indexed_records(path_normalized,hash_sha256);
CREATE INDEX IF NOT EXISTS ir_pid_host ON indexed_records(hostname,pid,timestamp_utc);
CREATE INDEX IF NOT EXISTS ir_event ON indexed_records(hostname,event_id,timestamp_utc);
CREATE INDEX IF NOT EXISTS ir_type_host_time ON indexed_records(record_type,hostname,timestamp_utc);
CREATE INDEX IF NOT EXISTS ir_host_path ON indexed_records(hostname,path_normalized);
CREATE INDEX IF NOT EXISTS ir_host_domain ON indexed_records(hostname,domain);
CREATE INDEX IF NOT EXISTS ir_host_dst ON indexed_records(hostname,dst_ip);
CREATE INDEX IF NOT EXISTS ir_user_time ON indexed_records(user_name,timestamp_utc);
CREATE INDEX IF NOT EXISTS ir_status_type ON indexed_records(evidence_status,record_type);
CREATE TABLE IF NOT EXISTS entities(
  entity_type TEXT NOT NULL, value_normalized TEXT NOT NULL, value_raw TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT '', ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL,
  PRIMARY KEY(entity_type,value_normalized,role,ingestion_id,record_id));
CREATE INDEX IF NOT EXISTS entities_lookup ON entities(entity_type,value_normalized,ingestion_id,record_id);
CREATE TABLE IF NOT EXISTS correlation_groups(group_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS relationships(relationship_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS contradictions(contradiction_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence_gaps(gap_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS finding_groups(finding_group_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attack_stages(stage_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cross_host_relationships(relationship_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host_identities(host_key TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS correlation_refs(item_table TEXT NOT NULL,item_id TEXT NOT NULL,
  ingestion_id TEXT NOT NULL,record_id TEXT NOT NULL,hostname TEXT NOT NULL,
  PRIMARY KEY(item_table,item_id,ingestion_id,record_id));
CREATE INDEX IF NOT EXISTS corr_refs_host ON correlation_refs(hostname,item_table,item_id);
CREATE TABLE IF NOT EXISTS source_record_hashes(
  ingestion_id TEXT NOT NULL, record_id TEXT NOT NULL, row_hash TEXT NOT NULL,
  PRIMARY KEY(ingestion_id,record_id));
CREATE TABLE IF NOT EXISTS phase5e_rules_cache(rule_id TEXT PRIMARY KEY,payload_json TEXT NOT NULL);
"""


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def connect_intel(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA temp_store=FILE")
    conn.executescript(SCHEMA)
    row = conn.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()
    if row is not None and row[0] == "like":
        pass  # Persistent LIKE fallback; do not recreate/fill an unavailable FTS5 index.
    else:
        try:
            conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(search_text,content='indexed_records',content_rowid='row_id')")
            conn.execute("INSERT INTO meta(key,value) VALUES('search_backend','fts5') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        except sqlite3.OperationalError:
            conn.execute("INSERT INTO meta(key,value) VALUES('search_backend','like') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    conn.execute("INSERT INTO meta(key,value) VALUES('schema_version','5E.1') ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    conn.commit()
    return conn


def connect_source_ro(path: Path):
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def reset_index(conn):
    backend = conn.execute("SELECT value FROM meta WHERE key='search_backend'").fetchone()[0]
    if backend == "fts5":
        conn.execute("DELETE FROM records_fts")
    for table in ("correlation_refs", "source_record_hashes", "finding_groups", "attack_stages", "cross_host_relationships",
                  "host_identities", "entities", "indexed_records", "correlation_groups", "relationships",
                  "contradictions", "evidence_gaps", "checkpoints"):
        conn.execute(f"DELETE FROM {table}")
    conn.execute("DELETE FROM meta WHERE key IN ('pending_correlation_hosts','correlation_refs_built')")
    conn.commit()


def checkpoint(conn, operation, status, last_iid=None, last_rid=None, processed=0, total=0, details=None):
    conn.execute("""INSERT INTO checkpoints(operation,status,last_ingestion_id,last_record_id,processed,total,updated_at,details_json)
      VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(operation) DO UPDATE SET status=excluded.status,last_ingestion_id=excluded.last_ingestion_id,
      last_record_id=excluded.last_record_id,processed=excluded.processed,total=excluded.total,updated_at=excluded.updated_at,
      details_json=excluded.details_json""",
      (operation,status,last_iid,last_rid,processed,total,utc_now(),json.dumps(details or {},sort_keys=True)))


def stable_id(prefix: str, payload):
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return prefix + hashlib.sha256(raw).hexdigest()[:20]
