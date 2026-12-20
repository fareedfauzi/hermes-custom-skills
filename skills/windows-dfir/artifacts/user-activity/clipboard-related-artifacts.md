# Clipboard-related artifacts

**Knowledge ID:** ART-ORIG-069  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `Live volatile clipboard`
- `Cloud Clipboard/activity database or memory remnants when enabled and recoverable`

- Required input: UNKNOWN
- Acquisition prerequisite: UNKNOWN
- Analysis mode: UNKNOWN (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Primarily volatile data, with version- and feature-dependent synchronized history.

## Important fields

- user or SID
- path
- device identifier
- volume identifier
- MRU order
- network target
- shell item
- format
- content
- source application
- sequence/history metadata

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- Acquisition time or feature-specific history time
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Clipboard content present at acquisition or retained by an enabled history feature.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- Who copied/pasted content or complete historical clipboard activity.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.
- No validated installed offline parser is documented; clipboard collection from a live host is state-changing and highly volatile.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, memory, ActivitiesCache.db if applicable, application logs. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd, MemProcFS, Volatility 3, manual feature-specific analysis
- Phase 4A primary: UNKNOWN
- Alternative/complementary: UNKNOWN
- Documented outputs: UNKNOWN
- Readiness: `UNKNOWN`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-DFIR-START, COV-4A. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
