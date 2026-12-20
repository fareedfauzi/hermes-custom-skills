# SRUM

**Knowledge ID:** ART-ORIG-016  
**Category:** Execution  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-artifact Windows registry, filesystem, ESE, and shell-integration locations`
- `C:\Windows\System32\sru\SRUDB.dat`
- `C:\Windows\System32\config\SOFTWARE`

- Required input: SRUDB.dat + SOFTWARE hive
- Acquisition prerequisite: Copy both files
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

ESE database recording resource usage by applications, users, interfaces, and networks.

## Important fields

- executable path
- program identifier
- user or SID
- run/access count
- referenced files
- volume and file identifiers
- AppId
- SID
- interface/profile
- bytes sent/received
- foreground/background cycles
- energy/resource values

## Timestamp semantics

- Artifact-specific execution, access, registry last-write, or database timestamps
- Table-specific sample timestamps, commonly UTC-derived
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Program presence, compatibility processing, shell interaction, or execution hypotheses depending on artifact semantics.
- Application resource use, network use, user/SID, and interface/profile chronology.

## What it cannot prove

- All artifacts in this group independently prove execution.
- The interactive user or malicious intent without corroboration.
- Packet content or a unique user action.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Installation, inventory, compatibility scanning, background tasks, and automated maintenance can create records.
- Retention and feature enablement vary by edition, build, storage, and policy.
- Background services and applications legitimately generate activity; collect SOFTWARE for identifier resolution.

## Correlation and validation

Correlate with: Prefetch, Amcache, Shimcache / AppCompatCache, UserAssist, BAM / DAM, SRUM, LNK files, Jump Lists, EVTX, $MFT, network logs, WLAN profiles. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: PECmd, AmcacheParser, AppCompatCacheParser, RECmd, RegRipper, SrumECmd, JLECmd, LECmd, srum-dump
- Phase 4A primary: SrumECmd / srum-dump
- Alternative/complementary: Autopsy
- Documented outputs: CSV/XLSX/HTML
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.
- **Phase 5C.2 automation route (processing-validated):** `srumecmd` offline via `srum-comprehensive`; benign `SRUDB.dat` fixture produced 7 CSV tables / **6,811 normalized records** (`srumecmd_csv_v1`); SOFTWARE hive optional for SID/name resolution. Source fixture did not include SOFTWARE, so user-name resolution coverage is not claimed beyond that fixture.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-EZ-CHEATSHEET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
