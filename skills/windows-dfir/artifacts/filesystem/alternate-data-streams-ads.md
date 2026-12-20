# Alternate Data Streams (ADS)

**Knowledge ID:** ART-ORIG-005  
**Category:** Filesystem  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `NTFS volume metadata or files recovered from a disk image/read-only volume`
- `<path>:<stream-name>`
- `Zone.Identifier streams`

- Required input: Disk image or mounted volume
- Acquisition prerequisite: Image or mounted read-only volume
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Named NTFS $DATA streams attached to a file or directory.

## Important fields

- volume
- path
- file reference
- parent reference
- size
- allocation state
- attributes
- base path
- stream name
- content
- ZoneId
- HostUrl
- ReferrerUrl

## Timestamp semantics

- NTFS $STANDARD_INFORMATION and $FILE_NAME MACB timestamps where available
- Base FILE record timestamps; stream-specific changes may affect parent metadata
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- File existence, naming, movement, deletion, allocation, and chronology hypotheses.
- Hidden payload, metadata, and Mark-of-the-Web/download-origin hypotheses.

## What it cannot prove

- That a user opened or executed a file solely because it exists.
- Maliciousness merely because an ADS exists.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Timestamp updates vary by Windows version, filesystem settings, copy/move operation, application, tunneling, and anti-forensics.
- Carved files may lack original path and reliable filesystem timestamps.
- Legitimate applications and Windows routinely use ADS.

## Correlation and validation

Correlate with: $UsnJrnl, $LogFile, LNK files, Jump Lists, Prefetch, EVTX, file hashes, browser downloads, email attachments, $MFT. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: MFTECmd, The Sleuth Kit, Autopsy, RBCmd, PhotoRec, ExifTool, hashdeep, Plaso
- Phase 4A primary: The Sleuth Kit (fls/icat)
- Alternative/complementary: Autopsy / Arsenal Image Mounter + manual
- Documented outputs: text/recovered stream files
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
