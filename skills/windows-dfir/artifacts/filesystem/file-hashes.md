# File hashes

**Knowledge ID:** ART-ORIG-010  
**Category:** Filesystem  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `NTFS volume metadata or files recovered from a disk image/read-only volume`
- `Derived from exact evidence bytes`

- Required input: Files or directory
- Acquisition prerequisite: Read-only access
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Cryptographic or similarity digest computed by an analysis tool.

## Important fields

- volume
- path
- file reference
- parent reference
- size
- allocation state
- attributes
- algorithm
- digest
- tool/version

## Timestamp semantics

- NTFS $STANDARD_INFORMATION and $FILE_NAME MACB timestamps where available
- Hash computation time is provenance, not source activity time
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- File existence, naming, movement, deletion, allocation, and chronology hypotheses.
- Integrity verification, exact matching, deduplication, and similarity triage.

## What it cannot prove

- That a user opened or executed a file solely because it exists.
- Maliciousness, origin, or execution.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Timestamp updates vary by Windows version, filesystem settings, copy/move operation, application, tunneling, and anti-forensics.
- Carved files may lack original path and reliable filesystem timestamps.
- Fuzzy hashes are similarity leads and depend on file type/size; they are not cryptographic identity.

## Correlation and validation

Correlate with: $UsnJrnl, $LogFile, LNK files, Jump Lists, Prefetch, EVTX, file hashes, known-file sets, malware intelligence, memory dumps, network-extracted files. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: MFTECmd, The Sleuth Kit, Autopsy, RBCmd, PhotoRec, ExifTool, hashdeep, Plaso, Get-FileHash, ssdeep, TLSH
- Phase 4A primary: hashdeep / Get-FileHash
- Alternative/complementary: ssdeep / TLSH (py-tlsh)
- Documented outputs: txt/CSV; fuzzy hashes
- Readiness: `READY_FOR_AUTOMATION`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-DFIR-START, SKILL-TOOL-INDEX. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
