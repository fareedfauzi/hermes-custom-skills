# Windows Search database

**Knowledge ID:** ART-ORIG-068  
**Category:** User Activity  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user registry hives, profile directories, search databases, device logs, and related system hives`
- `C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb`
- `newer Windows Search database locations/formats depending on build`

- Required input: Windows.edb
- Acquisition prerequisite: Copy Windows.edb (service lock: use image/shadow copy)
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Windows Search index generated from configured indexed locations and properties.

## Important fields

- user or SID
- path
- device identifier
- volume identifier
- MRU order
- network target
- shell item
- URL
- filename
- properties
- owner
- size
- indexed content

## Timestamp semantics

- Artifact-specific key last-write, file, database, installation, or access timestamps
- Indexed property times and database/file timestamps
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- User-context file, folder, device, volume, network-share, and shell interaction hypotheses.
- Prior indexed file existence, metadata, and searchable content.

## What it cannot prove

- Exclusive physical possession of the account or keyboard.
- Exact action when an artifact records only presence or shell enumeration.
- Current file existence, user opening, or complete disk coverage.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Automation, shared accounts, synchronization, shell enumeration, and application file dialogs can generate activity.
- Index scope, exclusions, rebuilds, schema changes, stale records, and service state affect coverage.

## Correlation and validation

Correlate with: LNK files, Jump Lists, RecentDocs, ShellBags, USB registry, setupapi.dev.log, $MFT, EVTX, document metadata. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: SBECmd, LECmd, JLECmd, RECmd, Registry Explorer, USBDeview, WxTCmd, ESEDatabaseView
- Phase 4A primary: WxTCmd
- Alternative/complementary: SQLECmd?
- Documented outputs: CSV/JSON
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.
- **Phase 5C.2 artifact-routing correction:** `WxTCmd` is processing-validated for Windows Timeline `ActivitiesCache.db` (SQLite), **not** the ESE `Windows.edb` Windows Search index. Benign `ActivitiesCache.db` fixture produced **62 Activity + 169 Activity_PackageIDs** records (`wxtcmd_csv_bundle_v1`, `wxt-comprehensive`). For `Windows.edb`, use `ESEDatabaseView` (manual GUI) or a future dedicated ESE parser; do not route Windows.edb to WxTCmd.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, COV-4A, SANS-DFIR-START. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
