# Microsoft Edge Forensics

**Category:** Chromium browser

## Locations

- %LocalAppData%\Microsoft\Edge\User Data\Local State
- %LocalAppData%\Microsoft\Edge\User Data\Default\
- %LocalAppData%\Microsoft\Edge\User Data\Profile *\

## Artifacts and formats

- **Core:** Chromium History, Cookies, Login Data, Web Data, Favicons, Preferences, Secure Preferences and session stores
- **Web Storage:** IndexedDB, Local Storage LevelDB, Session Storage, WebStorage and Service Worker
- **Enterprise Context:** Edge policies, work profiles, account/sync state and Microsoft identity integration may provide context

## Collection scope

- Collect Local State and all profile directories with SQLite sidecars and complete LevelDB stores.
- Distinguish Chromium Edge from legacy EdgeHTML evidence.
- Record Edge channel, executable version, profile type and enterprise-management state.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Predominantly Chromium/WebKit microseconds since 1601 UTC, with table-specific Unix-based exceptions.
- Validate epoch and units against the exact table and Edge build.

## Version applicability and limitations

- Legacy EdgeHTML paths and databases from older SANS references do not describe current Chromium Edge.
- Work profiles, Application Guard, Windows account integration and enterprise policy can change paths and retention.

## What it cannot prove

- Artifact presence alone does not identify the human operator.
- Sync records do not necessarily show which device generated an event.
- History, cache and download metadata separately establish different propositions and require correlation.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor, ForensicArtifacts, SQLite and LevelDB parsers. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
