# Prefetch

**Knowledge ID:** ART-ORIG-011  
**Category:** Execution  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-artifact Windows registry, filesystem, ESE, and shell-integration locations`
- `C:\Windows\Prefetch\*.pf`

- Required input: C:\Windows\Prefetch\*.pf
- Acquisition prerequisite: Collect Prefetch folder from image or live copy
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Windows application-launch optimization files when Prefetch is enabled.

## Important fields

- executable path
- program identifier
- user or SID
- run/access count
- referenced files
- volume and file identifiers
- executable name
- path hash
- run count
- last-run times
- referenced files/directories
- volumes

## Timestamp semantics

- Artifact-specific execution, access, registry last-write, or database timestamps
- Up to the format-supported recent execution times
- PF filesystem timestamps
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Program presence, compatibility processing, shell interaction, or execution hypotheses depending on artifact semantics.
- Strong evidence that the named executable was launched on that system under normal generation conditions.

## What it cannot prove

- All artifacts in this group independently prove execution.
- The interactive user or malicious intent without corroboration.
- User intent or the full command line.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Installation, inventory, compatibility scanning, background tasks, and automated maintenance can create records.
- Retention and feature enablement vary by edition, build, storage, and policy.
- Server/SSD/build behavior, feature settings, retention, deletion, and parser support vary; fixed file-count claims are version-specific.

## Correlation and validation

Correlate with: Prefetch, Amcache, Shimcache / AppCompatCache, UserAssist, BAM / DAM, SRUM, LNK files, Jump Lists, EVTX, $MFT. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: PECmd, AmcacheParser, AppCompatCacheParser, RECmd, RegRipper, SrumECmd, JLECmd, LECmd
- Phase 4A primary: PECmd
- Alternative/complementary: Autopsy / IRFlow Timeline (import)
- Documented outputs: CSV/JSON/body
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-EZ-CHEATSHEET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
