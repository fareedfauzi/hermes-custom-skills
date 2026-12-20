# Services

**Knowledge ID:** ART-ORIG-025  
**Category:** Registry  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `C:\Windows\System32\config`
- `C:\Users\<user>\NTUSER.DAT`
- `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`
- `SYSTEM\CurrentControlSet\Services\<service>`

- Required input: SYSTEM hive
- Acquisition prerequisite: Copy SYSTEM hive
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Service and driver configuration maintained by the Service Control Manager.

## Important fields

- hive
- key path
- value name
- value type
- value data
- key last-write time
- service name
- ImagePath
- Start
- Type
- ObjectName
- Description
- FailureActions

## Timestamp semantics

- Registry key last-write time; transaction-log and embedded application timestamps where available
- Service key last-write time
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Configuration, account, device, execution-supporting, and persistence hypotheses.
- Installed service/driver configuration and persistence or remote-execution hypotheses.

## What it cannot prove

- That configured persistence executed.
- Who created a key solely from its last-write time.
- Service execution solely from registry presence.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Legitimate software, administrators, Group Policy, installers, and security products commonly create persistence-like entries.
- A key last-write time applies to the key, not necessarily one specific value.
- Legitimate installers, drivers, updates, and management tools create services.

## Correlation and validation

Correlate with: EVTX, Prefetch, Amcache, Shimcache / AppCompatCache, scheduled-task files, service binaries, $MFT, System EVTX 7034-7045, Security EVTX 4697, service binary, memory. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: RECmd, RegRipper, Registry Explorer, RLA, Autorunsc, PersistenceSniper
- Phase 4A primary: RECmd / RegRipper
- Alternative/complementary: Registry Explorer
- Documented outputs: CSV/JSON/GUI
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
