# PCA (Program Compatibility Assistant) artifacts

**Knowledge ID:** ART-ORIG-021  
**Category:** Execution  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-artifact Windows registry, filesystem, ESE, and shell-integration locations`
- `C:\Windows\appcompat\pca\PcaAppLaunchDic.txt`
- `C:\Windows\appcompat\pca\PcaGeneralDb*.txt`
- `Version-dependent PCA/appraiser registry and database locations`

- Required input: NTUSER.DAT/SYSTEM/... (appraiser)
- Acquisition prerequisite: Locate appraiser artifacts (live/offline UNKNOWN)
- Analysis mode: UNKNOWN (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Program Compatibility Assistant and appraiser records created while monitoring application launches and compatibility issues.

## Important fields

- executable path
- program identifier
- user or SID
- run/access count
- referenced files
- volume and file identifiers
- path
- run/observation time
- compatibility action
- user context

## Timestamp semantics

- Artifact-specific execution, access, registry last-write, or database timestamps
- Embedded PCA timestamps and file/key times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Program presence, compatibility processing, shell interaction, or execution hypotheses depending on artifact semantics.
- Application launch or compatibility-observation hypotheses on supported builds.

## What it cannot prove

- All artifacts in this group independently prove execution.
- The interactive user or malicious intent without corroboration.
- Uniform semantics across Windows versions.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Installation, inventory, compatibility scanning, background tasks, and automated maintenance can create records.
- Retention and feature enablement vary by edition, build, storage, and policy.
- Locations and formats changed significantly in recent Windows releases; parser support must be build-validated.

## Correlation and validation

Correlate with: Prefetch, Amcache, Shimcache / AppCompatCache, UserAssist, BAM / DAM, SRUM, LNK files, Jump Lists, EVTX, $MFT. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: PECmd, AmcacheParser, AppCompatCacheParser, RECmd, RegRipper, SrumECmd, JLECmd, LECmd, manual text review
- Phase 4A primary: RECmd / RegRipper
- Alternative/complementary: Registry Explorer
- Documented outputs: UNKNOWN
- Readiness: `UNKNOWN`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-EZ-CHEATSHEET, SANS-HUNT-EVIL, COV-4A, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
