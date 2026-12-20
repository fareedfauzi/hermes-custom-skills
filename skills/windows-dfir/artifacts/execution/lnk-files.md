# LNK files

**Knowledge ID:** ART-ORIG-018  
**Category:** Execution  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-artifact Windows registry, filesystem, ESE, and shell-integration locations`
- `%APPDATA%\Microsoft\Windows\Recent\*.lnk`
- `Desktop, Start Menu, taskbar, and application-created shortcut locations`

- Required input: *.lnk files
- Acquisition prerequisite: Copy from image/live read-only
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Shell Link binary records created by Windows, applications, or users.

## Important fields

- executable path
- program identifier
- user or SID
- run/access count
- referenced files
- volume and file identifiers
- target path
- arguments
- working directory
- volume serial/label
- machine identifiers
- target file size
- network share

## Timestamp semantics

- Artifact-specific execution, access, registry last-write, or database timestamps
- Embedded target MAC times
- LNK filesystem times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Program presence, compatibility processing, shell interaction, or execution hypotheses depending on artifact semantics.
- Target existence and user/application interaction, including removable or network locations.

## What it cannot prove

- All artifacts in this group independently prove execution.
- The interactive user or malicious intent without corroboration.
- Target execution solely from shortcut existence.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Installation, inventory, compatibility scanning, background tasks, and automated maintenance can create records.
- Retention and feature enablement vary by edition, build, storage, and policy.

## Correlation and validation

Correlate with: Prefetch, Amcache, Shimcache / AppCompatCache, UserAssist, BAM / DAM, SRUM, LNK files, Jump Lists, EVTX, $MFT, RecentDocs, USB device history, Mounted volumes / drive mappings. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: PECmd, AmcacheParser, AppCompatCacheParser, RECmd, RegRipper, SrumECmd, JLECmd, LECmd
- Phase 4A primary: LECmd
- Alternative/complementary: Autopsy
- Documented outputs: CSV/JSON
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-EZ-CHEATSHEET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
