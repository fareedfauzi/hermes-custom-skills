# Other persistence locations

**Knowledge ID:** ART-ORIG-029  
**Category:** Registry  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `C:\Windows\System32\config`
- `C:\Users\<user>\NTUSER.DAT`
- `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`
- `Startup folders, Winlogon, IFEO, AppInit_DLLs, KnownDLLs, shell extensions, print monitors, LSA providers, Office add-ins, and other autostart extensibility points`

- Required input: Live system or offline hives (tool dependent)
- Acquisition prerequisite: PersistenceSniper/Autorunsc favor live system; offline hive use needs validation
- Analysis mode: Partial offline/live (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Multiple filesystem and registry autostart mechanisms.

## Important fields

- hive
- key path
- value name
- value type
- value data
- key last-write time
- mechanism
- scope
- command/path
- publisher/signature
- last-write

## Timestamp semantics

- Registry key last-write time; transaction-log and embedded application timestamps where available
- Mechanism-specific key and file times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Configuration, account, device, execution-supporting, and persistence hypotheses.
- Configured autostart or persistence hypotheses.

## What it cannot prove

- That configured persistence executed.
- Who created a key solely from its last-write time.
- Execution or maliciousness from registration alone.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Legitimate software, administrators, Group Policy, installers, and security products commonly create persistence-like entries.
- A key last-write time applies to the key, not necessarily one specific value.
- Large legitimate baseline; compare with known-good host/software configuration.

## Correlation and validation

Correlate with: EVTX, Prefetch, Amcache, Shimcache / AppCompatCache, scheduled-task files, service binaries, $MFT, memory, target file metadata. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: RECmd, RegRipper, Registry Explorer, RLA, Autorunsc, PersistenceSniper
- Phase 4A primary: PersistenceSniper / Autorunsc
- Alternative/complementary: Registry Hunter / Registry Explorer
- Documented outputs: text/JSON/CSV
- Readiness: `NEEDS_COMMAND_DOCUMENTATION`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-HUNT-EVIL, COV-4A, SKILL-TOOL-SELECTION, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
