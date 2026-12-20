PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE schema_info (
  schema_version INTEGER PRIMARY KEY,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  application_version TEXT NOT NULL
);

CREATE TABLE ingestions (
  ingestion_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  case_job_id TEXT,
  tool_id TEXT NOT NULL,
  tool_version TEXT NOT NULL DEFAULT '',
  parser_id TEXT NOT NULL,
  parser_version TEXT NOT NULL,
  normalized_schema_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('succeeded','partial')),
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  record_count INTEGER NOT NULL CHECK(record_count >= 0),
  rejected_count INTEGER NOT NULL CHECK(rejected_count >= 0),
  warning_count INTEGER NOT NULL CHECK(warning_count >= 0),
  duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK(duplicate_count >= 0),
  source_file_count INTEGER NOT NULL CHECK(source_file_count >= 0),
  report_path TEXT NOT NULL,
  records_jsonl_path TEXT NOT NULL,
  rejected_jsonl_path TEXT NOT NULL,
  source_manifest_path TEXT NOT NULL,
  supersedes_ingestion_id TEXT REFERENCES ingestions(ingestion_id),
  metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX ingestions_run_idx ON ingestions(run_id, parser_id, ended_at);

CREATE TABLE source_outputs (
  source_output_id TEXT PRIMARY KEY,
  ingestion_id TEXT NOT NULL REFERENCES ingestions(ingestion_id),
  run_id TEXT NOT NULL,
  relative_path TEXT NOT NULL,
  absolute_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
  output_kind TEXT NOT NULL,
  format TEXT NOT NULL,
  parser_role TEXT NOT NULL,
  pre_parse_sha256 TEXT NOT NULL,
  post_parse_sha256 TEXT NOT NULL,
  status TEXT NOT NULL,
  UNIQUE(ingestion_id, relative_path)
);

CREATE TABLE records (
  ingestion_id TEXT NOT NULL REFERENCES ingestions(ingestion_id),
  record_id TEXT NOT NULL,
  source_record_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  case_job_id TEXT,
  record_type TEXT NOT NULL,
  record_subtype TEXT NOT NULL DEFAULT '',
  artifact_type TEXT NOT NULL DEFAULT '',
  event_id TEXT,
  evidence_status TEXT NOT NULL,
  source_output_id TEXT NOT NULL REFERENCES source_outputs(source_output_id),
  source_index INTEGER,
  source_locator_json TEXT NOT NULL,
  primary_timestamp_utc TEXT,
  primary_timestamp_raw TEXT,
  time_quality TEXT,
  timezone_source TEXT,
  host_id TEXT,
  hostname TEXT,
  user_name TEXT,
  sid TEXT,
  pid INTEGER,
  process_guid TEXT,
  parent_pid INTEGER,
  path_raw TEXT,
  path_normalized TEXT,
  file_name TEXT,
  extension TEXT,
  hash_md5 TEXT,
  hash_sha1 TEXT,
  hash_sha256 TEXT,
  hash_ssdeep TEXT,
  src_ip TEXT,
  src_port INTEGER,
  dst_ip TEXT,
  dst_port INTEGER,
  domain TEXT,
  url TEXT,
  action TEXT,
  summary TEXT,
  attributes_json TEXT NOT NULL DEFAULT '{}',
  warnings_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (ingestion_id, record_id)
);

CREATE TABLE record_evidence (
  ingestion_id TEXT NOT NULL,
  record_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'source',
  PRIMARY KEY (ingestion_id, record_id, evidence_id, role),
  FOREIGN KEY (ingestion_id, record_id) REFERENCES records(ingestion_id, record_id)
);

CREATE TABLE record_times (
  ingestion_id TEXT NOT NULL,
  record_id TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  semantic TEXT NOT NULL,
  source_field TEXT,
  raw_value TEXT,
  utc_value TEXT,
  offset_minutes INTEGER,
  timezone_name TEXT,
  epoch_name TEXT,
  precision TEXT,
  quality TEXT,
  conversion_status TEXT NOT NULL,
  assumption TEXT,
  PRIMARY KEY (ingestion_id, record_id, ordinal),
  FOREIGN KEY (ingestion_id, record_id) REFERENCES records(ingestion_id, record_id)
);

CREATE TABLE record_entities (
  ingestion_id TEXT NOT NULL,
  record_id TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  entity_type TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT '',
  value_raw TEXT,
  value_normalized TEXT,
  PRIMARY KEY (ingestion_id, record_id, ordinal),
  FOREIGN KEY (ingestion_id, record_id) REFERENCES records(ingestion_id, record_id)
);

CREATE TABLE record_fields (
  ingestion_id TEXT NOT NULL,
  record_id TEXT NOT NULL,
  field_name TEXT NOT NULL,
  field_name_raw TEXT NOT NULL,
  value_type TEXT NOT NULL,
  value_text TEXT,
  value_integer INTEGER,
  value_real REAL,
  value_boolean INTEGER,
  value_raw TEXT,
  ordinal INTEGER NOT NULL,
  PRIMARY KEY (ingestion_id, record_id, field_name, ordinal),
  FOREIGN KEY (ingestion_id, record_id) REFERENCES records(ingestion_id, record_id)
);

CREATE TABLE rejections (
  rejection_id INTEGER PRIMARY KEY AUTOINCREMENT,
  ingestion_id TEXT NOT NULL REFERENCES ingestions(ingestion_id),
  source_output_id TEXT REFERENCES source_outputs(source_output_id),
  source_locator_json TEXT NOT NULL DEFAULT '{}',
  raw_sha256 TEXT,
  raw_excerpt TEXT,
  error_code TEXT NOT NULL,
  error_message TEXT NOT NULL,
  field_name TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX records_time_idx ON records(primary_timestamp_utc);
CREATE INDEX records_type_time_idx ON records(record_type, record_subtype, primary_timestamp_utc);
CREATE INDEX records_host_time_idx ON records(hostname, primary_timestamp_utc);
CREATE INDEX records_user_time_idx ON records(sid, user_name, primary_timestamp_utc);
CREATE INDEX records_path_idx ON records(path_normalized);
CREATE INDEX records_sha256_idx ON records(hash_sha256);
CREATE INDEX records_network_idx ON records(src_ip, dst_ip, domain);
CREATE INDEX entities_value_idx ON record_entities(entity_type, value_normalized);
CREATE INDEX fields_name_text_idx ON record_fields(field_name, value_text);

CREATE VIEW v_latest_records AS
SELECT r.* FROM records r JOIN ingestions i ON i.ingestion_id=r.ingestion_id
WHERE i.ingestion_id=(
  SELECT i2.ingestion_id FROM ingestions i2
  WHERE i2.run_id=i.run_id AND i2.parser_id=i.parser_id
  ORDER BY i2.ended_at DESC, i2.ingestion_id DESC LIMIT 1
);
CREATE VIEW v_timeline AS SELECT * FROM v_latest_records WHERE primary_timestamp_utc IS NOT NULL;
CREATE VIEW v_windows_events AS SELECT * FROM v_latest_records WHERE record_type='event' OR record_subtype='windows_event';
CREATE VIEW v_detections AS SELECT * FROM v_latest_records WHERE evidence_status='detection_result' OR record_type='detection';
CREATE VIEW v_filesystem AS SELECT * FROM v_latest_records WHERE record_type='file' OR artifact_type LIKE 'filesystem%';
CREATE VIEW v_registry AS SELECT * FROM v_latest_records WHERE record_type='registry' OR artifact_type LIKE 'registry%';
CREATE VIEW v_execution_artifacts AS SELECT * FROM v_latest_records WHERE record_type IN ('process','execution');
CREATE VIEW v_browser AS SELECT * FROM v_latest_records WHERE record_type='browser';
CREATE VIEW v_network AS SELECT * FROM v_latest_records WHERE record_type='network';
CREATE VIEW v_iocs AS SELECT * FROM v_latest_records WHERE record_type='ioc' OR hash_sha256 IS NOT NULL OR src_ip IS NOT NULL OR dst_ip IS NOT NULL OR domain IS NOT NULL OR url IS NOT NULL;

CREATE TRIGGER ingestions_no_update BEFORE UPDATE ON ingestions BEGIN SELECT RAISE(ABORT, 'immutable ingestion'); END;
CREATE TRIGGER ingestions_no_delete BEFORE DELETE ON ingestions BEGIN SELECT RAISE(ABORT, 'immutable ingestion'); END;
CREATE TRIGGER source_outputs_no_update BEFORE UPDATE ON source_outputs BEGIN SELECT RAISE(ABORT, 'immutable source output'); END;
CREATE TRIGGER source_outputs_no_delete BEFORE DELETE ON source_outputs BEGIN SELECT RAISE(ABORT, 'immutable source output'); END;
CREATE TRIGGER records_no_update BEFORE UPDATE ON records BEGIN SELECT RAISE(ABORT, 'immutable record'); END;
CREATE TRIGGER records_no_delete BEFORE DELETE ON records BEGIN SELECT RAISE(ABORT, 'immutable record'); END;
CREATE TRIGGER record_evidence_no_update BEFORE UPDATE ON record_evidence BEGIN SELECT RAISE(ABORT, 'immutable record evidence'); END;
CREATE TRIGGER record_evidence_no_delete BEFORE DELETE ON record_evidence BEGIN SELECT RAISE(ABORT, 'immutable record evidence'); END;
CREATE TRIGGER record_times_no_update BEFORE UPDATE ON record_times BEGIN SELECT RAISE(ABORT, 'immutable record time'); END;
CREATE TRIGGER record_times_no_delete BEFORE DELETE ON record_times BEGIN SELECT RAISE(ABORT, 'immutable record time'); END;
CREATE TRIGGER record_entities_no_update BEFORE UPDATE ON record_entities BEGIN SELECT RAISE(ABORT, 'immutable record entity'); END;
CREATE TRIGGER record_entities_no_delete BEFORE DELETE ON record_entities BEGIN SELECT RAISE(ABORT, 'immutable record entity'); END;
CREATE TRIGGER record_fields_no_update BEFORE UPDATE ON record_fields BEGIN SELECT RAISE(ABORT, 'immutable record field'); END;
CREATE TRIGGER record_fields_no_delete BEFORE DELETE ON record_fields BEGIN SELECT RAISE(ABORT, 'immutable record field'); END;
CREATE TRIGGER rejections_no_update BEFORE UPDATE ON rejections BEGIN SELECT RAISE(ABORT, 'immutable rejection'); END;
CREATE TRIGGER rejections_no_delete BEFORE DELETE ON rejections BEGIN SELECT RAISE(ABORT, 'immutable rejection'); END;

INSERT INTO schema_info(schema_version,created_at,updated_at,application_version)
VALUES(1, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'), '4G.1');
PRAGMA user_version = 1;
COMMIT;
