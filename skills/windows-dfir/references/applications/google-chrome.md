# Google Chrome Forensics

**Category:** Chromium browser

## Locations

- %LocalAppData%\Google\Chrome\User Data\Local State
- %LocalAppData%\Google\Chrome\User Data\Default\
- %LocalAppData%\Google\Chrome\User Data\Profile *\

## Artifacts and formats

- **Navigation And Downloads:** History SQLite database plus -wal/-shm or rollback journal
- **Cookies:** Network\Cookies SQLite database; values may be OS-protected
- **Credentials:** protected credential metadata may exist; do not expose secrets or claim decryption without validated lawful access
- **Autofill:** Web Data SQLite database
- **Sessions:** Sessions directory and Chromium SNSS session/tab files
- **State:** Local State, Preferences, Secure Preferences JSON
- **Web App Storage:** IndexedDB, Local Storage\leveldb, Session Storage, WebStorage, Service Worker
- **Other:** Favicons, Cache/Code Cache, extensions, Sync Data, Network Action Predictor, Reporting and NEL stores

## Collection scope

- Collect Local State and every profile directory, not only Default.
- Preserve SQLite databases with WAL, SHM and journal sidecars.
- Preserve LevelDB directories as complete sets, including CURRENT, MANIFEST, LOG and .ldb/.log files.
- Record Chrome channel, executable version, profile names, signed-in account state and collection time.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Many Chromium database times are microseconds since 1601-01-01 UTC; some newer fields use Unix seconds, milliseconds or microseconds.
- Cache, LevelDB and extension records may use application-specific encodings.
- Retain raw values and validate the epoch per table and installed version.

## Version applicability and limitations

- Schema, profile layout, cookie location and session format change frequently.
- Enterprise policy, portable installations, profile redirection and browser sync alter availability.
- Incognito activity is intentionally less persistent but may leave cache, memory, DNS, network or OS-level traces.

## What it cannot prove

- A history record does not by itself prove that the user read or intentionally visited the content.
- A downloaded-file row does not prove that the file completed, was opened or was executed.
- A cookie, credential entry or cached object does not establish who used it.
- Absence does not disprove activity because of retention, private browsing, sync behavior, deletion or collection gaps.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor browser artifacts, ForensicArtifacts definitions, SQLite tools, LevelDB-aware parsers, Eric Zimmerman tools where applicable. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
