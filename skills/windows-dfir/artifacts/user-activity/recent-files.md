# Recent files

**Knowledge ID:** ART-ORIG-067  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `Recent LNK files`
- `Jump Lists`
- `RecentDocs registry`

- Required input: LNK/JumpList/RecentDocs artifacts
- Acquisition prerequisite: Collect user profile artifacts
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Composite shell and application MRU view.

## Important fields

- user or SID
- path
- device identifier
- volume identifier
- MRU order
- network target
- shell item
- application/AppID
- user
- access count/order
- volume

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- LNK, Jump List, and registry-specific times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Recent user/application file interaction.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- Exact action or content viewed without source-specific interpretation.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd
- Phase 4A primary: LECmd / JLECmd
- Alternative/complementary: RECmd / Registry Explorer
- Documented outputs: CSV/JSON
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
