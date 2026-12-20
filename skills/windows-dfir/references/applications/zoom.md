# Zoom Forensics

**Category:** Meetings and communications

## Locations

- %AppData%\Zoom\logs\
- %AppData%\Zoom\data\
- %UserProfile%\Documents\Zoom\

## Artifacts and formats

- **Client:** Text/binary logs, configuration, cached application data and meeting state
- **User Content:** Local recordings, audio, transcripts, chat text and transferred files when enabled
- **External:** Zoom account and administrator reports may provide authoritative meeting metadata

## Collection scope

- Collect the complete Zoom profile and Documents\Zoom tree.
- Inventory recordings by file signature rather than filename alone.
- Record client version, account identity, meeting timezone and recording settings.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Logs may contain UTC, local time or both; recording filesystem times reflect local filesystem behavior.
- Meeting identifiers and filenames are not reliable timestamp substitutes.

## Version applicability and limitations

- Log verbosity, encryption and filenames vary by client release and support settings.
- Recordings may be local, cloud-only, moved, renamed or deleted.

## What it cannot prove

- A meeting identifier or cached invitation does not prove attendance.
- A local recording directory does not prove that recording completed or was viewed.
- Client logs alone may not prove the participant's identity.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, SQLite tools, media metadata tools, Zoom administrative reports. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
