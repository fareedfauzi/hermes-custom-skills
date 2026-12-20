# Slack Desktop Forensics

**Category:** Communications and collaboration

## Locations

- %AppData%\Slack\Cache\
- %AppData%\Slack\IndexedDB\
- %AppData%\Slack\Local Storage\leveldb\
- %AppData%\Slack\logs\
- %AppData%\Slack\storage\root-state.json

## Artifacts and formats

- **Local:** Electron Chromium cache, IndexedDB, LevelDB, JSON state and text logs
- **External:** Workspace audit and export data, where legally authorized and plan-supported

## Collection scope

- Collect the complete Slack profile, not selected .ldb files.
- Record workspace identifiers, client version, update channel and whether the browser client was also used.
- Use API or workspace exports for server-side validation when available.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Message and application records commonly use Unix seconds or milliseconds; cache entries may use Chromium time.
- Workspace exports and endpoint records can have different timestamp representations.

## Version applicability and limitations

- Slack is Electron-based and storage keys and schemas change frequently.
- Local storage is a partial cache governed by workspace policy and client retention.

## What it cannot prove

- Cached message fragments do not prove authorship or that the content remained on the server.
- Workspace state does not prove successful access during the incident window.
- Deleted or expired local data cannot establish that communication did not occur.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: LevelDB and IndexedDB parsers, SQLite tools, ArtiFast Suite, Velociraptor. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
