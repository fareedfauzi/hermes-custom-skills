# Opera Forensics

**Category:** Chromium browser

## Locations

- %AppData%\Opera Software\Opera Stable\
- %LocalAppData%\Opera Software\Opera Stable\
- %AppData%\Opera Software\Opera GX Stable\
- %LocalAppData%\Opera Software\Opera GX Stable\

## Artifacts and formats

- **Core:** Chromium-derived History, Cookies, Login Data, Web Data, sessions, JSON preferences, cache, IndexedDB and LevelDB
- **Opera Specific:** Opera/GX preferences, sidebar and extension state

## Collection scope

- Collect roaming and local Opera roots because configuration and cache can be separated.
- Discover Stable, GX, beta, developer and portable profiles rather than assuming one fixed directory.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Primarily Chromium/WebKit time with application-specific Unix-based fields.

## Version applicability and limitations

- Opera profile placement differs from Chrome and can vary by product channel.
- Portable installations can place evidence outside the user profile.

## What it cannot prove

- Sidebar or extension state does not prove active use.
- Cached content does not prove intentional navigation.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: Chromium artifact parsers, SQLite and LevelDB tools, ForensicArtifacts. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
