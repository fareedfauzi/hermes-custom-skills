# ShellBags

**Knowledge ID:** ART-ORIG-063  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `NTUSER.DAT and UsrClass.dat BagMRU/Bags keys`

- Required input: NTUSER.DAT + UsrClass.dat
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
- shell item path
- BagMRU hierarchy
- node slot
- folder view settings

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- BagMRU key last-write and embedded shell-item times where present
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Folder traversal or shell enumeration, including deleted, removable, and network paths.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- That a file within the folder was opened.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, USB device history, Mounted volumes / drive mappings. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd, ShellBags Explorer
- Phase 4A primary: SBECmd
- Alternative/complementary: ShellBags Explorer / Registry Explorer
- Documented outputs: CSV/JSON/GUI
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
