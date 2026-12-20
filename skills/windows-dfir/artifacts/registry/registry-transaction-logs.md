# Registry transaction logs

**Knowledge ID:** ART-ORIG-023  
**Category:** Registry  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `C:\Windows\System32\config`
- `C:\Users\<user>\NTUSER.DAT`
- `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`
- `<hive>.LOG1`
- `<hive>.LOG2`
- `transactional registry support files adjacent to hives`

- Required input: *.LOG1/*.LOG2 with hives
- Acquisition prerequisite: Copy hives+logs together
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Registry write-ahead transaction data used for recovery.

## Important fields

- hive
- key path
- value name
- value type
- value data
- key last-write time
- sequence
- dirty pages
- recoverable key/value changes

## Timestamp semantics

- Registry key last-write time; transaction-log and embedded application timestamps where available
- Recovered key last-write times; transaction ordering
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Configuration, account, device, execution-supporting, and persistence hypotheses.
- Recovery of newer or recently deleted hive state.

## What it cannot prove

- That configured persistence executed.
- Who created a key solely from its last-write time.
- A complete historical change log.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Legitimate software, administrators, Group Policy, installers, and security products commonly create persistence-like entries.
- A key last-write time applies to the key, not necessarily one specific value.
- Logs must be paired with the matching hive and may be overwritten or already replayed.

## Correlation and validation

Correlate with: EVTX, Prefetch, Amcache, Shimcache / AppCompatCache, scheduled-task files, service binaries, $MFT, base hive, Volume Shadow Copies. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: RECmd, RegRipper, Registry Explorer, RLA, Autorunsc, PersistenceSniper
- Phase 4A primary: Registry Explorer
- Alternative/complementary: RECmd / RegRipper
- Documented outputs: GUI/CSV
- Readiness: `NEEDS_MANUAL_GUI`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
