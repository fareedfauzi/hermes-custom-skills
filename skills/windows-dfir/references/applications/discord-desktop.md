# Discord Desktop Forensics

**Category:** Communications

## Locations

- %AppData%\discord\Cache\
- %AppData%\discord\Code Cache\
- %AppData%\discord\Local Storage\leveldb\
- %AppData%\discord\Session Storage\
- %AppData%\discord\IndexedDB\
- %AppData%\discord\logs\

## Artifacts and formats

- **Local:** Electron Chromium cache, LevelDB, IndexedDB, session state and logs
- **Content:** Potential URLs, account/server identifiers, cached media, application state and message fragments

## Collection scope

- Collect stable, PTB and Canary roots if present.
- Acquire complete LevelDB and cache directories.
- Treat authentication tokens as sensitive credentials and limit handling and reporting.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Discord snowflake identifiers encode milliseconds since the Discord epoch of 2015-01-01 UTC.
- Other client records may use Unix milliseconds or Chromium timestamps.

## Version applicability and limitations

- Client storage changes with Electron and Discord releases.
- Local data is not a complete server-side account history.

## What it cannot prove

- A token or account identifier does not prove who controlled the session.
- Cached content does not prove intentional viewing or message authorship.
- Snowflake time identifies object creation, not necessarily local access time.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: LevelDB and IndexedDB parsers, Chromium cache tools, ArtiFast Suite. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
