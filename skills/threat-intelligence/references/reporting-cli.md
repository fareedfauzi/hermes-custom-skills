# Phase 8A — Report, Detection & Export CLI Reference

Run from `/root/.agents/skills/threat-intelligence/scripts` with `/usr/bin/python3 ti.py report <command>` or `ti.py detect <command>`. Workspaces remain the Phase 4 JSON schema with Phase 8A containers. All commands are local/offline unless `--online`/`--online-attack` is explicitly passed; no external publication/deployment.

## Report commands

### `report templates`
```bash
python3 ti.py report templates --json
```
Lists modular section definitions, audiences, profiles, styles, detection formats and validation state labels.

### `report build`
```bash
python3 ti.py report build --workspace case.json \
  --objective "Combined MARE DFIR CTI threat assessment" \
  --audience technical --intelligence-level technical \
  --report-type technical-report --title "..." --subtitle "..." --author "Hermes TI" --date 2026-12-20 \
  --classification TLP:AMBER --content-file content.json \
  --sections executive_summary,scope_methodology,key_judgments,indicators,detection_hunting,evidence_references \
  --report-id rpt_custom --revision-reason "New corroborating evidence reviewed" \
  --no-detections --online-attack --json --output build.json --output-md report.md
```
- `--objective` drives inferred report profile/section applicability; `--audience` strategic|operational|tactical|technical; `--report-type` report|technical-report|executive-briefing; `--sections` optional comma list of section IDs (unknown → exit 2); `--content-file` strict JSON narrative/synthesis; `--report-id` reuse for explicit revisions; revision requires `--revision-reason`; identical content digest is idempotent duplicate no-op; previous versions superseded and rejections preserved.
- `--no-detections` snapshots report without workspace detections; otherwise includes validated detections and their mappings/rules in section 15. `--classification` cannot downgrade strictest workspace TLP; secrets redacted; `--markdown`/`--format markdown` prints Markdown; `--output-md` writes it.
- Exit 0 accepted; 1 semantic rejection (stored in `report_rejections`, previous version preserved); 2 schema/input/workspace error.

**Content JSON (`hermes-ti.report-content/1.0`)** top-level allowed fields:
`schema_version, title, subtitle, objective, audience, report_type, classification, author, date, notice, executive_summary, key_judgments, section_narratives, analyst_findings, indicator_classifications, attack_mappings, risk_implications, operational_implications, recommendations, collection_recommendations, methodology_notes, limitations, assumptions, notes`.
- `key_judgments`: `{judgment_id?, statement, statement_type, confidence, likelihood, evidence_refs, rationale, limitations?}`
- `analyst_findings`: `{finding_id?, section, statement, classification, evidence_refs, confidence, limitations?}`
- `indicator_classifications`: `{type, value, export_class, rationale, evidence_refs, confidence?, source_reported?, valid_from?, valid_until?, first_seen?, last_seen?, tlp?}`
- `attack_mappings`: `{schema_version?, mapping_id?, technique_id, domain?, tactic?, procedure, mapping_rationale, evidence_refs, activity_basis, confidence?, detection_opportunities?, telemetry_requirements?, limitations?}`
- `recommendations`: string list or `{action, priority, rationale, evidence_refs?, linked_gap_ids?}`
Citations in free text: bracket evidence IDs (`[claim_...]`, `[af_...]`) are validated and rewritten to numbered `[n]`; numeric `[n]` must exist in source ledger; fabricated IDs/URLs rejected; material paragraphs need citations; observed key judgments/findings require direct evidence; no numeric probability percentages/unsupported actor/state assertions.

### `report validate`
```bash
python3 ti.py report validate --workspace case.json --id rpt_... --json
```
Re-validates stored report: required fields, citation numbering/source ledger, dangling evidence refs, TLP/handling strictness, secret scan, confidence caps, observed-statement directness, semantic overstatement safeguards, audience/style/detection states. Appends validation history; exit 1 if invalid.

### `report inspect`
```bash
python3 ti.py report inspect --workspace case.json --what summary --json
python3 ti.py report inspect --workspace case.json --what report --id rpt_... [--markdown] --json --output-md report.md
python3 ti.py report inspect --workspace case.json --what revisions|rejections|validation|exports|renders|attack|sources|detections [--id rpt_...] --json
```
`workspace --inspect reports|report|report_exports|report_renders|report_validation|detections|detection|detection_validation|report_attack [--id ...]` aliases also available.

### `report attack`
```bash
python3 ti.py report attack --workspace case.json --mappings-file mappings.json --json
python3 ti.py report attack --workspace case.json --lookup T1059.001,T1086 --json
python3 ti.py report attack --workspace case.json --lookup T1059.001 --online --json
```
`--mappings-file` accepts a mapping object, list, or `{"mappings":[...]}`; validates syntax/procedure/rationale/evidence/activity_basis/deprecated-revoked/actor-only; accepted mappings stored (max 200) in workspace `attack_mappings`; errors exit 1. `--lookup` checks workspace ATT&CK knowledge observations first; `--online` uses existing knowledge provider via `KnowledgeAdapter` for on-demand MITRE page retrieval (bounded, no full STIX feed); deprecated/revoked IDs reported as errors; offline unverified IDs carry warning.

### `report render`
```bash
python3 ti.py report render --workspace case.json --report-id rpt_... --pdf report.pdf --html report.html --validate-pdf --json
```
Writes sidecar Markdown, invokes existing `research-report-design/scripts/render-report.py` (`--type` mapped from report style, `--no-toc` for executive-briefing, classification/author passed), optional HTML, optional `validate-report.py` visual/font/text-integrity gate. Uses an interpreter with WeasyPrint (discovered automatically; unavailable state explicit if missing). Exit 1 if render fails or PDF validation invalid. No separate PDF framework.

### `report export`
```bash
python3 ti.py report export --workspace case.json --report-id rpt_... --out-dir ./export \
  --formats markdown,json,csv,ioc,stix,misp,attack_navigator,detections --json --output manifest.json
```
Formats default `all`; aliases: `iocs`→ioc, `stix2`/`stix21`→stix, `navigator`→attack_navigator, `yara`/`sigma`/`hunting`/`detection`→detections. Writes:
- `report.md`, `report.json` (report record without raw markdown; structured sections/evidence/detections/indicators), `indicators.csv` (fixed columns indicator_id,type,value,defanged_value,export_class,confidence,source_reported,first_seen,last_seen,valid_from,valid_until,tlp,source_refs,evidence_refs,rationale);
- `iocs_confirmed.txt`, `iocs_suspicious.txt`, `iocs_contextual.txt`, `iocs_raw_observations.txt` (raw machine-readable, deduped, class-separated) and `iocs_defanged.md` (human grouped defanged);
- `stix2_bundle.json` (STIX 2.1 indicators/markings/relationships, custom class/TLP/evidence fields; only confirmed uses malicious-activity);
- `misp_event.json` (MISP-compatible event, distribution 0, published false, to_ids true only confirmed, tags);
- `attack_navigator_<domain>.json` layers when mappings exist;
- `detections/<slug>.<ext>` for report detection records; `export_manifest.json` (per-file sha256/bytes/format/schema/count/validation, handling, warnings, external_publish_performed:false, status).
Exit 1 if manifest or post-validation invalid. Tamper detection via `validate_exports`/manifest hashes. No automatic publication.

## Detection commands

### `detect generate`
```bash
python3 ti.py detect generate --workspace case.json --objective "Malware detection and hunting" --formats yara,sigma --json
python3 ti.py detect generate --workspace case.json --detections-file detections.json --json --output detections_result.json
python3 ti.py detect generate --workspace case.json --formats auto --no-external-validation --json
python3 ti.py detect generate --workspace case.json --detections-file detections.json --disabled-validators yara --json
```
Without `--detections-file`, deterministic auto-generates only evidence-supported relevant formats (`auto`: YARA hash/string if file evidence; Sigma if distinctive DFIR process path; hunting hypothesis otherwise; explicit unsupported formats produce `detection_generation_skipped` gaps rather than broad rules). With `--detections-file` (object with `detections` list, list, max 60), validates each strict spec and stores accepted detections; rejected proposals stored in `detection_rejections` with errors/gaps. `--no-external-validation` yields `generated_unvalidated`; `--disabled-validators yara,yr,sigma,chainsaw` simulates unavailable validators (explicit `validation_unavailable_or_blocked`); `--online-attack` allows online ATT&CK lookup for deprecated status. Exit 0 normally; 1 if generated=0 and rejected>0; 2 schema/input error.

**Detection spec fields:** `format, name, description, detection_objective (or objective), targeted_behavior, evidence_refs[], context, telemetry[], attack_mappings[] (ATT&CK IDs), logic, field_assumptions[], platform?, schema_version_requirements?, expected_positive, potential_false_positives[] (or false_positives), benign_explanations[], limitations[], blind_spots[], tuning_recommendations[], severity, tags[], confidence, fixtures?, validation_method?, source_reported?, provenance?, notes?, schema_version?`. All listed required except optional marked; missing telemetry/false positives/limitations/blind spots/tuning rejected. `fixtures` allowed fields: `positive_text, negative_text, positive_events[], negative_events[], product, category, service, positive_hash, negative_hash`.

Examples:
- YARA/YARA-X: rule text with distinctive strings or `import "hash"` sha256 condition; fixtures positive/negative text. Validators: `yara -w rule probe` + fixture scans; `yr check` + `yr scan`.
- Sigma: valid YAML with title/id/status/description/author/date/logsource/detection/condition/falsepositives/level/tags; distinctive selection; fixtures positive/negative event objects + product/category. Validators: `chainsaw lint --kind sigma`, `sigma match` controlled JSONL (positive ≥1 match, negative 0).
- Platform formats: sentinel_kql/defender_xdr_kql (table | where/filter...), splunk_spl (search/pipe), elastic_esql (FROM/ROW ... WHERE/LIMIT), elastic_eql, elastic_kql/elastic_lucene (field:value), osquery SELECT..FROM..WHERE, velociraptor SELECT..FROM..WHERE, suricata/snort header+sid+distinctive content/pcre, zeek module/event, hunting_hypothesis JSON `{hypothesis,data_sources,queries}`, hash_artifact_match JSON `{sha256:[...],artifact_ids...}`, string_signature JSON `{strings:[...]}` or text.

### `detect validate`
```bash
python3 ti.py detect validate --workspace case.json --json
python3 ti.py detect validate --workspace case.json --detection-id det_... --json
python3 ti.py detect validate --workspace case.json --detection-id det_... --recheck [--no-external-validation] [--disabled-validators yara] --json
```
Without ID lists validation details for all stored detections; with ID shows record; `--recheck` revalidates stored detection against validators/fixtures, rejecting/recording failures without overwriting accepted record, exit 1 if recheck fails or invalid.

### `detect inspect`
```bash
python3 ti.py detect inspect --workspace case.json --what summary|detections|detection|validation|rejections|gaps [--id det_...] --json [--output ...]
```
Summary includes counts by format/state, validators/status, production_ready_claimed false, latest runs.

## Workspace additions

Containers: `reports` (`hermes-ti.report/1.0`, IDs `rpt_<14hex>`), `report_history`, `report_rejections` (`rrej_`), `report_runs`, `report_exports`, `report_render_runs` (`rrnd_`), `detections` (`hermes-ti.detection/1.0`, `det_<14hex>`), `detection_history`, `detection_rejections`, `detection_runs`, `attack_mappings` (`hermes-ti.attack-mapping/1.0`, `amap_`), `attack_lookups`. Schemas: `ti.py schema report|report_validation|detection|detection_validation|attack_mapping|attack_lookup|export_manifest`. Report history retains last 10 superseded versions; rejections bounded 40; detections histories per ID; exports/render runs bounded to recent.

## Exit codes / API errors

0 success; 1 semantic validation rejected/invalid; 2 schema/input/workspace/missing file. `ReportInputError`, `DetectionInputError`, `ExportError` are reported without tracebacks or secrets. No command executes external network except explicit `--online-attack`/`--online` lookup; no command deploys detections or publishes.
