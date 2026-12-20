# USB device history

**Knowledge ID:** ART-ORIG-064  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `SYSTEM\CurrentControlSet\Enum\USBSTOR`
- `SYSTEM\MountedDevices`
- `C:\Windows\INF\setupapi.dev.log`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`

- Required input: Live registry or SYSTEM hive (USBSTOR/setupapi)
- Acquisition prerequisite: Collect registry hives or run live read-only
- Analysis mode: Partial offline/live (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Shell, Explorer, device-installation, search-index, and user-profile records.

## Important fields

- user or SID
- path
- device identifier
- volume identifier
- MRU order
- network target
- shell item
- vendor/product
- serial
- device class
- friendly name
- volume GUID
- drive letter
- user SID

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- Registry key last-write
- device property times
- setupapi log times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Device installation, connection, volume mapping, and user-context hypotheses.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- File copying solely from device presence.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.
- Non-unique serials, hubs, virtual devices, docking stations, and reinstallation complicate identity.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, Mounted volumes / drive mappings. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd
- Phase 4A primary: USBDeview / RECmd
- Alternative/complementary: PersistenceSniper? / registry manual
- Documented outputs: GUI/CSV
- Readiness: `NEEDS_COMMAND_DOCUMENTATION`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
