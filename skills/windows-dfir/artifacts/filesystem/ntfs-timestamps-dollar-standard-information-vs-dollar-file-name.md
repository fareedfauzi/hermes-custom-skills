# NTFS timestamps / $STANDARD_INFORMATION vs $FILE_NAME

**Knowledge ID:** ART-ORIG-004  
**Category:** Filesystem  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `NTFS volume metadata or files recovered from a disk image/read-only volume`
- `$MFT FILE records`

- Required input: $MFT (and $Boot)
- Acquisition prerequisite: Acquire image/$MFT
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Two NTFS attribute families whose MACB timestamps update differently across operations.

## Important fields

- volume
- path
- file reference
- parent reference
- size
- allocation state
- attributes
- SI/FN created
- modified
- record-changed
- accessed
- record/sequence

## Timestamp semantics

- NTFS $STANDARD_INFORMATION and $FILE_NAME MACB timestamps where available
- Compare $STANDARD_INFORMATION and $FILE_NAME timestamp sets
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- File existence, naming, movement, deletion, allocation, and chronology hypotheses.
- Copy/move/rename hypotheses and timestomping leads.

## What it cannot prove

- That a user opened or executed a file solely because it exists.
- Timestomping solely from a timestamp mismatch.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Timestamp updates vary by Windows version, filesystem settings, copy/move operation, application, tunneling, and anti-forensics.
- Carved files may lack original path and reliable filesystem timestamps.
- Timestamp rules are version-, application-, filesystem-, and operation-specific; validate experimentally for the target build.

## Correlation and validation

Correlate with: $UsnJrnl, $LogFile, LNK files, Jump Lists, Prefetch, EVTX, file hashes, volume serial. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: MFTECmd, The Sleuth Kit, Autopsy, RBCmd, PhotoRec, ExifTool, hashdeep, Plaso, Timeline Explorer
- Phase 4A primary: MFTECmd
- Alternative/complementary: Plaso / Timeline Explorer
- Documented outputs: CSV/JSON/timeline
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
