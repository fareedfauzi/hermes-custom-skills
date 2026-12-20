# Email headers

**Knowledge ID:** ART-ORIG-092  
**Category:** Email and Documents  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Original EML, MSG, mailbox export, attachment, OLE, OOXML, PDF, or OneNote file`
- `Raw RFC message headers in EML or preserved transport export`
- `MAPI properties in MSG`

- Required input: Raw .eml/.msg headers
- Acquisition prerequisite: Collect original file offline; do not open in live environment
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Message containers and document formats containing headers, metadata, streams, relationships, scripts, macros, and embedded objects.

## Important fields

- message IDs
- routing headers
- sender and recipients
- filenames
- document properties
- stream names
- relationships
- embedded object types
- Received chain
- Message-ID
- From/Reply-To/Return-Path
- Date
- Authentication-Results
- DKIM
- SPF
- DMARC
- X-origin fields

## Timestamp semantics

- Message header dates, container timestamps, document properties, filesystem timestamps
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Message routing, attachment provenance, document structure, embedded content, metadata, and suspicious-code hypotheses.
- Message routing, authentication results, timing, and identifier analysis.

## What it cannot prove

- Sender identity solely from display fields.
- That embedded code executed.
- Sender identity from From/display fields alone.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Metadata is editable; forwarding, gateways, conversion, cloud editing, templates, and legitimate macros alter or create fields.
- Never render or execute untrusted documents during triage.
- Headers can be forged before the first trusted hop; evaluate trust boundaries and provider-added fields.

## Correlation and validation

Correlate with: mailbox audit logs, browser downloads, Zone.Identifier, Prefetch, PowerShell EVTX, network logs, file hashes, DNS, proxy/network logs, attachments. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: oletools, oledump, PDFiD, pdf-parser, ExifTool, OneNoteAnalyzer, email-security methodology, manual RFC/MAPI parser
- Phase 4A primary: email-security skill (method) + manual
- Alternative/complementary: UNKNOWN tool parsing
- Documented outputs: text/CSV/JSON/HTML/recovered
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-BOOKLET, SKILL-ARTIFACT-INDEX, SANS-DFIR-START, SANS-WINDOWS-FORENSICS. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
