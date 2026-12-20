# Chrome sessions

**Knowledge ID:** ART-ORIG-048  
**Category:** Browser  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Per-user browser profile directories under AppData\Local or AppData\Roaming`
- `%LOCALAPPDATA%\Google\Chrome\User Data\<profile>\Sessions\*`

- Required input: Browser profile directory
- Acquisition prerequisite: Collect profile from image/live read-only (profile copy; avoid live DB locks)
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Chromium SNSS session/tab restoration files.

## Important fields

- profile
- URL
- title
- visit or download identifiers
- referrer
- target path
- host
- storage key
- window/tab
- navigation URL
- session command sequence

## Timestamp semantics

- Browser-specific visit, download, cookie, cache, and session timestamps
- Embedded navigation/session times when present
- filesystem times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Web visits, downloads, session restoration, stored state, extensions, and cached-content hypotheses.
- Open or recently closed tabs/windows and session restoration state.

## What it cannot prove

- That visible page content was read by a user.
- That a downloaded file was opened or executed.
- That every restored tab was actively viewed.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Background requests, redirects, synchronization, prefetching, extensions, service workers, and embedded content generate records.
- Collect whole profiles with WAL, SHM, journals, LevelDB, and session files; isolated databases can omit recent records.

## Correlation and validation

Correlate with: DNS, proxy logs, PCAP, Zone.Identifier, $MFT, LNK files, Prefetch, email. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: Hindsight, SQLECmd, BrowsingHistoryView, bmc-tools, DB Browser for SQLite
- Phase 4A primary: Hindsight
- Alternative/complementary: UNKNOWN
- Documented outputs: XLSX/JSON/CSV/HTML or extracted files
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-WINDOWS-APPS, SANS-DFIR-START, FORENSICARTIFACTS-REPO. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
