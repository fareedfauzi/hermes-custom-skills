# Mozilla Firefox Forensics

**Category:** Firefox browser

## Locations

- %AppData%\Mozilla\Firefox\profiles.ini
- %AppData%\Mozilla\Firefox\Profiles\<profile>\
- %LocalAppData%\Mozilla\Firefox\Profiles\<profile>\

## Artifacts and formats

- **History Bookmarks Downloads:** places.sqlite with WAL/SHM or journal
- **Cookies:** cookies.sqlite
- **Forms:** formhistory.sqlite
- **Credentials:** protected credential metadata may exist; do not expose secrets or claim decryption without validated lawful access
- **Sessions:** sessionstore.jsonlz4 and sessionstore-backups JSONLZ4 files
- **Permissions And Content:** permissions.sqlite, content-prefs.sqlite, favicons.sqlite
- **Web Storage:** storage\default and related IndexedDB/local-storage SQLite or directory structures
- **Cache:** Local profile cache2 directory

## Collection scope

- Collect profiles.ini, installs.ini and all roaming/local profile directories.
- Preserve SQLite sidecars, JSONLZ4 session backups, storage directories, extensions and cache metadata.
- Record Firefox edition, executable version, profile mapping and primary-password status.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- places.sqlite commonly uses PRTime microseconds since 1970-01-01 UTC.
- Other databases and JSON fields may use Unix seconds, milliseconds or microseconds.
- Session records can contain mixed timestamp units; retain raw values.

## Version applicability and limitations

- Firefox schemas and storage implementations change across releases.
- ESR, Store-packaged, portable and enterprise-managed installations may have different roots or policies.
- Older references to signons.sqlite or key3.db are historical and should not be assumed current.

## What it cannot prove

- A place or visit entry does not establish that a particular person viewed the page.
- A stored login does not prove successful authentication or use.
- Session restoration data can represent stale tabs rather than active viewing.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor, ForensicArtifacts, SQLite tools, JSONLZ4-aware parsers. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
