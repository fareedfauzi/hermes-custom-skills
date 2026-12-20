# Offline WMI repository

**Knowledge ID:** ART-NEW-006  
**Category:** WMI  
**Status:** Newly discovered in Phase 4E; deduplicated against the 107-entry Phase 4A inventory.  
**Duplicate assessment:** Medium; existing WMI-persistence entry mentions a repository generically but lacks this explicit path and remote-execution use.

## Location and format

- SANS-observed location: `C:\Windows\System32\wbem\Repository`
- Format and schema are application/Windows-version dependent. Acquire the complete parent directory or related hive/log set, including SQLite WAL/SHM/journal or LevelDB sidecars where applicable.

## Generation and forensic significance

Can contain provider, consumer, filter, binding, and other WMI records supporting remote execution or persistence analysis.

## Important fields and timestamps

Preserve account/profile identifiers, record IDs, object/path/peer identifiers, activity/result fields and all raw timestamps. Determine the field-specific epoch/timezone from the exact schema before normalization; retain raw values.

## Interpretation limits

- Presence establishes only that the object/path/state was recorded; it does not automatically establish execution, user intent, maliciousness or compromise.
- Application sync, restore, background activity, retention and version migration can create or remove records.
- Validate path, magic/schema and version against the acquired application/build.

## Correlation and tools

Correlate with filesystem, process/EVTX, authentication, network and application-side evidence. Relevant installed tools depend on format: SQLECmd/Hindsight for supported SQLite/browser data, RECmd/RegRipper for registry, EvtxECmd/Hayabusa for EVTX, TShark/Wireshark for network, and file/hash utilities for validation. Tool capability must be checked in the Phase 4D card.

## Source

- Local reference: `SANS_DFPS_FOR508_v4.11_0624.pdf`, page 2 (SANS poster; condensed and version-scoped).
- Cross-validate with Microsoft/vendor documentation, ForensicArtifacts definitions and the actual acquired schema. See `../../../references/source-registry.md`.
