# Microsoft Defender quarantine and support logs

**Knowledge ID:** ART-NEW-011  
**Category:** Security product telemetry  
**Status:** Newly discovered in Phase 4E; deduplicated against the 107-entry Phase 4A inventory.  
**Duplicate assessment:** Low; not represented beyond the generic Defender EVTX channel.

## Location and format

- SANS-observed location: `C:\ProgramData\Microsoft\Windows Defender\Quarantine\*; C:\ProgramData\Microsoft\Windows Defender\Support\*; C:\Windows\Temp\MpCmdRun.log`
- Format and schema are application/Windows-version dependent. Acquire the complete parent directory or related hive/log set, including SQLite WAL/SHM/journal or LevelDB sidecars where applicable.

## Generation and forensic significance

Can retain quarantined objects, scan/remediation context, and command-line scanner activity.

## Important fields and timestamps

Preserve account/profile identifiers, record IDs, object/path/peer identifiers, activity/result fields and all raw timestamps. Determine the field-specific epoch/timezone from the exact schema before normalization; retain raw values.

## Interpretation limits

- Presence establishes only that the object/path/state was recorded; it does not automatically establish execution, user intent, maliciousness or compromise.
- Application sync, restore, background activity, retention and version migration can create or remove records.
- Validate path, magic/schema and version against the acquired application/build.

## Correlation and tools

Correlate with filesystem, process/EVTX, authentication, network and application-side evidence. Relevant installed tools depend on format: SQLECmd/Hindsight for supported SQLite/browser data, RECmd/RegRipper for registry, EvtxECmd/Hayabusa for EVTX, TShark/Wireshark for network, and file/hash utilities for validation. Tool capability must be checked in the Phase 4D card.

## Source

- Local reference: `SANS_DFPS_Windows-Apps-v1.5_0624.pdf`, page 2 (SANS poster; condensed and version-scoped).
- Cross-validate with Microsoft/vendor documentation, ForensicArtifacts definitions and the actual acquired schema. See `../../../references/source-registry.md`.
