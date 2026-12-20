# $LogFile

**Knowledge ID:** ART-ORIG-003  
**Category:** Filesystem  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `NTFS volume metadata or files recovered from a disk image/read-only volume`
- `<NTFS-volume>\$LogFile`

- Required input: NTFS $LogFile
- Acquisition prerequisite: Image or raw volume access
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

NTFS transactional redo/undo log.

## Important fields

- volume
- path
- file reference
- parent reference
- size
- allocation state
- attributes
- LSN
- transaction
- redo/undo operation
- file references

## Timestamp semantics

- NTFS $STANDARD_INFORMATION and $FILE_NAME MACB timestamps where available
- No universal per-operation wall-clock timestamp; correlate transaction order with timestamped artifacts
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- File existence, naming, movement, deletion, allocation, and chronology hypotheses.
- Recent low-level filesystem-operation reconstruction.

## What it cannot prove

- That a user opened or executed a file solely because it exists.
- Complete long-term history or actor identity.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Timestamp updates vary by Windows version, filesystem settings, copy/move operation, application, tunneling, and anti-forensics.
- Carved files may lack original path and reliable filesystem timestamps.

## Correlation and validation

Correlate with: $UsnJrnl, $LogFile, LNK files, Jump Lists, Prefetch, EVTX, file hashes, $MFT. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: MFTECmd, The Sleuth Kit, Autopsy, RBCmd, PhotoRec, ExifTool, hashdeep, Plaso
- Phase 4A primary: Autopsy / The Sleuth Kit
- Alternative/complementary: MFTECmd (version dependent)
- Documented outputs: case database / text
- Readiness: `NEEDS_MANUAL_GUI / UNKNOWN`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
