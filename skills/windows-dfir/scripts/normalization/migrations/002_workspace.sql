PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

-- Phase 5B additive workspace foundation. Existing normalized tables/triggers are unchanged.
CREATE TABLE IF NOT EXISTS workspace_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspace_evidence (
  evidence_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  host_id TEXT,
  hostname TEXT,
  evidence_kind TEXT NOT NULL,
  evidence_type TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'primary',
  parent_evidence_id TEXT,
  evidence_set_id TEXT,
  source_path TEXT,
  storage_path TEXT,
  size_bytes INTEGER,
  sha256 TEXT,
  classification_json TEXT NOT NULL DEFAULT '{}',
  collection_json TEXT NOT NULL DEFAULT '{}',
  read_only INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'registered',
  registered_at TEXT,
  updated_at TEXT
);
CREATE INDEX IF NOT EXISTS workspace_evidence_case_kind_idx ON workspace_evidence(case_id, evidence_kind, status);
CREATE INDEX IF NOT EXISTS workspace_evidence_host_idx ON workspace_evidence(case_id, host_id, hostname);
CREATE INDEX IF NOT EXISTS workspace_evidence_parent_idx ON workspace_evidence(case_id, parent_evidence_id);

CREATE TABLE IF NOT EXISTS workspace_evidence_members (
  member_id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  relative_path TEXT NOT NULL,
  size_bytes INTEGER,
  sha256 TEXT,
  role TEXT NOT NULL DEFAULT 'member',
  UNIQUE(case_id, evidence_id, relative_path)
);
CREATE INDEX IF NOT EXISTS workspace_members_evidence_idx ON workspace_evidence_members(case_id, evidence_id);

CREATE TABLE IF NOT EXISTS workspace_artifacts (
  artifact_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  evidence_id TEXT,
  parent_evidence_id TEXT,
  extraction_run_id TEXT,
  relative_path TEXT NOT NULL,
  size_bytes INTEGER,
  sha256 TEXT,
  kind TEXT NOT NULL DEFAULT 'artifact',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'available',
  created_at TEXT NOT NULL,
  UNIQUE(case_id, relative_path)
);
CREATE INDEX IF NOT EXISTS workspace_artifacts_evidence_idx ON workspace_artifacts(case_id, evidence_id);
CREATE INDEX IF NOT EXISTS workspace_artifacts_run_idx ON workspace_artifacts(case_id, extraction_run_id);

CREATE TABLE IF NOT EXISTS workspace_tool_runs (
  run_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  job_id TEXT,
  tool_id TEXT NOT NULL,
  tool_name TEXT,
  tool_version TEXT,
  executable_sha256 TEXT,
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  profile TEXT NOT NULL DEFAULT 'targeted',
  status TEXT NOT NULL,
  result_class TEXT,
  failure_class TEXT,
  exit_code INTEGER,
  started_at TEXT,
  ended_at TEXT,
  duration_seconds REAL,
  options_json TEXT NOT NULL DEFAULT '{}',
  rules_json TEXT NOT NULL DEFAULT '{}',
  raw_outputs_json TEXT NOT NULL DEFAULT '[]',
  normalized_ingestion_id TEXT,
  error_code TEXT,
  error_message TEXT,
  reused INTEGER NOT NULL DEFAULT 0,
  parser_version TEXT,
  manifest_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS workspace_tool_runs_case_tool_idx ON workspace_tool_runs(case_id, tool_id, status);
CREATE INDEX IF NOT EXISTS workspace_tool_runs_evidence_idx ON workspace_tool_runs(case_id, status);

CREATE TABLE IF NOT EXISTS workspace_detections (
  detection_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  tool_version TEXT,
  rule_id TEXT,
  rule_version TEXT,
  record_id TEXT,
  evidence_id TEXT,
  artifact_type TEXT,
  event_id TEXT,
  hostname TEXT,
  timestamp_utc TEXT,
  comparison_key TEXT NOT NULL,
  raw_output_ref TEXT,
  summary TEXT,
  claim TEXT NOT NULL DEFAULT 'detection_result',
  parser_mapping TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS workspace_detections_key_idx ON workspace_detections(case_id, comparison_key);
CREATE INDEX IF NOT EXISTS workspace_detections_tool_idx ON workspace_detections(case_id, tool_id, run_id);
CREATE INDEX IF NOT EXISTS workspace_detections_record_idx ON workspace_detections(case_id, record_id);

CREATE TABLE IF NOT EXISTS workspace_tool_comparison (
  comparison_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  group_key TEXT NOT NULL,
  overlap_status TEXT NOT NULL,
  detection_ids_json TEXT NOT NULL DEFAULT '[]',
  distinct_tools_json TEXT NOT NULL DEFAULT '[]',
  rule_ids_json TEXT NOT NULL DEFAULT '[]',
  same_source_evidence INTEGER NOT NULL DEFAULT 1,
  independent_source_groups_json TEXT NOT NULL DEFAULT '[]',
  limitations TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(case_id, group_key)
);

CREATE TABLE IF NOT EXISTS workspace_coverage (
  coverage_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  evidence_class TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  applicable_tools_json TEXT NOT NULL DEFAULT '[]',
  executed_json TEXT NOT NULL DEFAULT '{}',
  failed_json TEXT NOT NULL DEFAULT '[]',
  skipped_json TEXT NOT NULL DEFAULT '[]',
  manual_required_json TEXT NOT NULL DEFAULT '[]',
  missing_evidence_json TEXT NOT NULL DEFAULT '[]',
  normalized_record_count INTEGER NOT NULL DEFAULT 0,
  parser_coverage_json TEXT NOT NULL DEFAULT '[]',
  limitations TEXT,
  generated_at TEXT NOT NULL,
  UNIQUE(case_id, evidence_class)
);

CREATE TABLE IF NOT EXISTS workspace_jobs (
  job_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  profile TEXT NOT NULL,
  status TEXT NOT NULL,
  total_jobs INTEGER NOT NULL DEFAULT 0,
  completed INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  pending INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  manifest_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS workspace_queries (
  query_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  query_json TEXT NOT NULL,
  result_summary_json TEXT NOT NULL DEFAULT '{}'
);

UPDATE schema_info SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now'), application_version = '5B' WHERE schema_version = 1;
INSERT OR IGNORE INTO schema_info(schema_version, created_at, updated_at, application_version)
VALUES(2, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'), '5B');
PRAGMA user_version = 2;
COMMIT;
