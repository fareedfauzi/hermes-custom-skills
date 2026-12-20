# WMI persistence

**Knowledge ID:** ART-ORIG-027  
**Category:** Registry  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `C:\Windows\System32\config`
- `C:\Users\<user>\NTUSER.DAT`
- `C:\Users\<user>\AppData\Local\Microsoft\Windows\UsrClass.dat`
- `C:\Windows\System32\wbem\Repository`
- `root\subscription instances such as __EventFilter, CommandLineEventConsumer, ActiveScriptEventConsumer, and __FilterToConsumerBinding`

- Required input: WMI repository/namespace (live or offline file)
- Acquisition prerequisite: Live query or collect OBJECTS.DATA (offline parsing complex)
- Analysis mode: Live-capable, offline partial (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

WMI repository and namespace objects created by Windows, management products, administrators, or malware.

## Important fields

- hive
- key path
- value name
- value type
- value data
- key last-write time
- namespace
- filter query
- consumer command/script
- binding
- creator SID

## Timestamp semantics

- Registry key last-write time; transaction-log and embedded application timestamps where available
- Repository/file timestamps and related WMI/EVTX times; many objects lack simple creation timestamps
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Configuration, account, device, execution-supporting, and persistence hypotheses.
- Configured WMI event-subscription persistence or WMI execution infrastructure.

## What it cannot prove

- That configured persistence executed.
- Who created a key solely from its last-write time.
- That a consumer fired or executed successfully.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Legitimate software, administrators, Group Policy, installers, and security products commonly create persistence-like entries.
- A key last-write time applies to the key, not necessarily one specific value.
- Management, monitoring, and security software legitimately use permanent subscriptions.
- Offline repository parsing is complex and version-dependent.

## Correlation and validation

Correlate with: EVTX, Prefetch, Amcache, Shimcache / AppCompatCache, scheduled-task files, service binaries, $MFT, WMI Activity EVTX, PowerShell EVTX, process memory, target scripts. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: RECmd, RegRipper, Registry Explorer, RLA, Autorunsc, PersistenceSniper, WMI Explorer, manual repository analysis
- Phase 4A primary: WMI Explorer (live)
- Alternative/complementary: PersistenceSniper / registry analysis
- Documented outputs: GUI/text
- Readiness: `NEEDS_MANUAL_GUI`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-BOOKLET, SANS-HUNT-EVIL, SANS-DFIR-START, JPCERT-TOOL-SHEET-2026. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
