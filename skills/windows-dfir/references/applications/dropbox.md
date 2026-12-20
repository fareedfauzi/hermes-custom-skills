# Dropbox Forensics

**Category:** Cloud storage and synchronization

## Locations

- %LocalAppData%\Dropbox\config.dbx
- %LocalAppData%\Dropbox\filecache.dbx
- %LocalAppData%\Dropbox\host.db
- %LocalAppData%\Dropbox\info.json
- %LocalAppData%\Dropbox\instance*\aggregation.dbx
- %LocalAppData%\Dropbox\instance*\avatarcache.db
- %LocalAppData%\Dropbox\instance*\home.db
- %LocalAppData%\Dropbox\instance*\icon.db
- %LocalAppData%\Dropbox\instance*\sync_history.db
- %LocalAppData%\Dropbox\instance*\nucleus.sqlite3

## Artifacts and formats

- **Client:** SQLite-like or proprietary .dbx stores, SQLite databases and JSON
- **Filesystem:** Sync roots, placeholders, cached content and filesystem metadata

## Collection scope

- Collect the entire Dropbox root, every instance directory and all sync roots.
- Preserve SQLite sidecars and do not assume every .dbx file is ordinary SQLite.
- Record client version, account identity, team/personal status and Smart Sync settings.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Database fields can use Unix-based or application-specific timestamps.
- Local filesystem times and cloud event times represent different events.

## Version applicability and limitations

- Dropbox has changed database names, encryption and sync architecture across releases.
- Smart Sync can leave metadata without local file content.

## What it cannot prove

- A database record does not prove successful upload, download or user access.
- A placeholder does not prove content hydration.
- Local deletion may not mean cloud deletion completed.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: SQLite tools, ArtiFast Suite, Velociraptor, raw string and schema inspection. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
