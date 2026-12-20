# Detection engineering validation pitfalls

Use when generating or reviewing Sigma, YARA, YARA-X, platform hunting queries, fixtures, or validation states in a report.

## Sigma

- `chainsaw lint --kind sigma` validates standard Sigma metadata before rule matching. Include `title`, `id`, `status`, `description`, `author`, `date`, `logsource` (`category`/`product`), `detection` with `selection`/`condition`, `falsepositives`, and `level`. A minimal YAML containing only logsource/detection fails as `sigma_yaml_invalid` before quality checks.
- Quote Windows paths consistently. In YAML use a single-quoted scalar with single backslashes (`'\\ProgramData\\VendorX\\stage.exe'`); in Python fixture events use raw strings or matching escapes (`r"C:\\ProgramData\\VendorX\\stage.exe"`). Double-escaping one side without the other breaks `endswith` matching and produces `detection_positive_fixture_not_matched`.
- Controlled fixtures need both `positive_events` that match and `negative_events` that do not, plus explicit `product`/`category`. A positive miss or negative match rejects the proposal; never mark a rule fixture-tested from syntax alone.
- Match only distinctive fields/paths. Broad selections (`Image|endswith: '.exe'`, wildcard-only, `powershell.exe` alone) are rejected as generic or overly broad rather than accepted as production rules.

## YARA / YARA-X

- Emit multiline rules with explicit `strings:` and `condition:` blocks. A compact one-line rule can be rejected as `yara_condition_missing` by the quality gate even when the YARA compiler accepts it.
- Prefer distinctive technical strings from validated evidence or exact hash evidence (`import "hash"` + sha256 condition) over generic executable names/tool strings.
- Validate syntax with the matching engine (`yara` for YARA 4.x, `yr` for YARA-X), then require controlled positive text to match and negative text not to match for `fixture_tested`. Syntax-validated and fixture-tested never imply production effectiveness.
- Standalone hash/string artifact matchers should use the same positive/negative fixture discipline.

## Platform queries and hunting formats

- Sentinel/Defender KQL, Splunk SPL, Elastic ES|QL/EQL/KQL/Lucene, osquery SQL, Velociraptor VQL, Suricata, Snort, Zeek and hunting hypotheses have no universal authoritative local validator in this environment. Run static structure checks, keep telemetry/field assumptions/false positives/benign explanations/limitations/blind spots/tuning in the record, and label them `manual_review_required` — not fixture-tested or production-ready.
- Require filters/conditions and reject match-all queries. Match platform field syntax exactly and state required telemetry and schema/version assumptions explicitly.
- Generate only formats supported by the evidence, telemetry and objective; do not produce every format for every case.

## ATT&CK mapping and evidence linkage

- Every detection and mapping must cite existing validated evidence; unknown evidence refs are rejected.
- ATT&CK mappings require technique ID, procedure-level description, rationale, evidence, qualitative confidence and activity basis. Reject deprecated/revoked IDs and actor/family-label-only inference; do not assert attribution from a detection name or rule context unless a supported source-reported/Hermes scope exists.
- Preserve validation status and errors/rejections. Never deploy detections, modify SIEM/EDR, or claim environment/production validation without authorized target-environment testing.
