# AWS CloudTrail

**Knowledge ID:** ART-ORIG-104  
**Category:** Cloud and Identity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Authorized offline exports of Microsoft 365, Entra ID, Azure, AWS, mailbox, authentication, and IAM audit records`
- `CloudTrail JSON records from S3, CloudTrail Lake, or authorized export`

- Required input: CloudTrail JSON/log files
- Acquisition prerequisite: Requires authorized read-only export; never live credential use during validation
- Analysis mode: Offline-capable after export (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Provider-generated JSON, CSV, API, or normalized audit records subject to licensing, service, and retention policy.

## Important fields

- tenant or account
- event or operation
- actor identity
- target resource
- source IP
- user agent
- result
- correlation or request ID
- eventTime
- eventSource
- eventName
- userIdentity
- sourceIPAddress
- userAgent
- requestParameters
- responseElements
- requestID

## Timestamp semantics

- Provider event creation time, ingestion time, and activity start/end times where present
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Cloud authentication, administration, mailbox, resource, and identity-change hypotheses.
- AWS API, console, identity, and control-plane activity within enabled trails and event selectors.

## What it cannot prove

- Physical user identity solely from an account identifier.
- Absence of activity outside retention, enabled services, or exported scope.
- Data events or regions/accounts not configured for logging.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, service principals, delegated access, federation, proxies, NAT, delayed ingestion, duplicate records, and schema changes affect attribution.
- Live collection requires explicit authorization and least-privilege credentials; offline exports are preferred.

## Correlation and validation

Correlate with: endpoint EVTX, browser records, EDR, VPN, email headers, on-premises identity logs, network telemetry. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: Hawk, Microsoft-Extractor-Suite, Suzaku, Senrigan, Untitled Goose Tool
- Phase 4A primary: Senrigan / Suzaku
- Alternative/complementary: Untitled Goose Tool
- Documented outputs: CSV/JSON/HTML/DuckDB
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: COV-4A, SKILL-ARTIFACT-INDEX, SKILL-TOOL-INDEX, SKILL-TOOL-SELECTION, SANS-DFIR-START, SANS-WINDOWS-FORENSICS, MS-EVENT-4624, MITRE-VERSION-HISTORY. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
