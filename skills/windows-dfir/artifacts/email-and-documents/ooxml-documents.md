# OOXML documents

**Knowledge ID:** ART-ORIG-094  
**Category:** Email and Documents  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Original EML, MSG, mailbox export, attachment, OLE, OOXML, PDF, or OneNote file`
- `*.docx/*.docm`
- `*.xlsx/*.xlsm`
- `*.pptx/*.pptm`

- Required input: DOCX/XLSX/PPTX
- Acquisition prerequisite: Collect original file offline; do not open in live environment
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

ZIP package containing XML parts, relationships, media, and optional VBA/OLE embeddings.

## Important fields

- message IDs
- routing headers
- sender and recipients
- filenames
- document properties
- stream names
- relationships
- embedded object types
- [Content_Types]
- external targets
- vbaProject.bin
- embedded objects

## Timestamp semantics

- Message header dates, container timestamps, document properties, filesystem timestamps
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Message routing, attachment provenance, document structure, embedded content, metadata, and suspicious-code hypotheses.
- Document structure, external-link, macro, embedding, and metadata hypotheses.

## What it cannot prove

- Sender identity solely from display fields.
- That embedded code executed.
- Execution or successful external-resource retrieval.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Metadata is editable; forwarding, gateways, conversion, cloud editing, templates, and legitimate macros alter or create fields.
- Never render or execute untrusted documents during triage.

## Correlation and validation

Correlate with: mailbox audit logs, browser downloads, Zone.Identifier, Prefetch, PowerShell EVTX, network logs, file hashes. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: oletools, oledump, PDFiD, pdf-parser, ExifTool, OneNoteAnalyzer, 7-Zip
- Phase 4A primary: oletools (olevba etc.)
- Alternative/complementary: manual unzip/XML
- Documented outputs: text/CSV/JSON/HTML/recovered
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-BOOKLET, SANS-DFIR-START, SANS-WINDOWS-FORENSICS. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
