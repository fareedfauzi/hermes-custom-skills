# Network connections (system-wide)

**Knowledge ID:** ART-ORIG-065  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `SRUDB.dat`
- `EVTX`
- `memory image`
- `PCAP`
- `authorized live socket listing`

- Required input: Live capture or SRUM/EVTX artifacts
- Acquisition prerequisite: Offline evidence preferred; live capture requires authorization
- Analysis mode: Offline-capable via SRUM/EVTX; live via netstat (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Composite rather than a single artifact; generated from resource usage, logs, sockets, or captures.

## Important fields

- user or SID
- path
- device identifier
- volume identifier
- MRU order
- network target
- shell item
- process/application
- user
- local/remote endpoint
- interface
- bytes
- state

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- Source-specific event/sample/acquisition times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Host network-activity reconstruction within source retention.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- A complete historical connection list from any one source.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, SRUM, memory Network connections, Sysmon EVTX channel, PCAP. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd, SrumECmd, MemProcFS, Volatility 3, TShark
- Phase 4A primary: TShark? / PowerShell netstat live
- Alternative/complementary: SRUM/SrumECmd, Event logs (RDP/SMB)
- Documented outputs: PCAP/CSV/text
- Readiness: `NEEDS_COMMAND_DOCUMENTATION`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-FOR572, SANS-MEMORY-CHEATSHEET, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
