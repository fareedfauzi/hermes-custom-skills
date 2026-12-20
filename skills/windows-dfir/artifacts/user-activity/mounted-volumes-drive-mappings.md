# Mounted volumes / drive mappings

**Knowledge ID:** ART-ORIG-066  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `SYSTEM\MountedDevices`
- `NTUSER.DAT\Network`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`
- `Map Network Drive MRU keys`

- Required input: SYSTEM hive (MountedDevices) + NTUSER.DAT Map Network Drive MRU
- Acquisition prerequisite: Copy hives
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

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
- drive letter
- volume GUID
- device signature
- UNC path
- provider
- user SID

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- Relevant key last-write times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Local/removable volume and network-drive mapping.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- File access merely because a volume/share was mapped.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, USB device history, SMB EVTX channel. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd
- Phase 4A primary: Registry Explorer / RECmd
- Alternative/complementary: Autopsy/TSK
- Documented outputs: GUI/CSV
- Readiness: `NEEDS_COMMAND_DOCUMENTATION`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-HUNT-EVIL, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
