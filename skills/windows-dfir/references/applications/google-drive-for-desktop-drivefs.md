# Google Drive for desktop / DriveFS Forensics

**Category:** Cloud storage and synchronization

## Locations

- %LocalAppData%\Google\Drive\
- %LocalAppData%\Google\DriveFS\
- %UserProfile%\Google Drive*\

## Artifacts and formats

- **Client:** Account configuration, logs, metadata databases, cache and local/cloud mappings
- **Filesystem:** DriveFS-mounted or mirrored content, placeholders and cached blocks
- **External:** Google Workspace Drive audit logs and account activity

## Collection scope

- Collect Drive and DriveFS roots, logs, databases, caches and configured sync/mirror roots.
- Record streaming versus mirroring mode, drive-letter or mount-point assignment, account identifier and client version.
- Acquire Google Workspace audit data when authorized.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Client database fields are version-specific and may use Unix seconds, milliseconds or microseconds.
- Local NTFS timestamps do not necessarily equal Drive server timestamps.

## Version applicability and limitations

- Legacy Backup and Sync paths differ from current Drive for desktop/DriveFS.
- Streaming mode can retain metadata or blocks without a conventional local file.

## What it cannot prove

- Cached blocks or metadata do not prove that a complete file was opened.
- A local path does not alone establish upload or download direction.
- Endpoint state is not an authoritative record of cloud sharing.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, SQLite tools, Velociraptor, Google Workspace audit tooling. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
