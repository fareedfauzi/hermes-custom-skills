# Thunderbird Forensics

**Category:** Email client

## Locations

- %AppData%\Thunderbird\profiles.ini
- %AppData%\Thunderbird\Profiles\<profile>\global-messages-db.sqlite
- %AppData%\Thunderbird\Profiles\<profile>\places.sqlite
- %AppData%\Thunderbird\Profiles\<profile>\logins.json
- %AppData%\Thunderbird\Profiles\<profile>\ImapMail\
- %AppData%\Thunderbird\Profiles\<profile>\Mail\
- %AppData%\Thunderbird\Profiles\<profile>\calendar-data\local.sqlite
- %AppData%\Thunderbird\Profiles\<profile>\Attachments\
- %AppData%\Thunderbird\Profiles\<profile>\abook.sqlite

## Artifacts and formats

- **Mail:** MBOX or Maildir-like stores and indexes
- **Search:** global-messages-db.sqlite
- **Accounts And Credentials:** ***
- **Other:** Contacts, calendars, attachments and browser-like history

## Collection scope

- Collect profiles.ini and entire profile directories.
- Preserve SQLite sidecars and raw mail stores, not only indexes.
- Record account protocol, offline synchronization settings and profile version.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Email headers, server received lines, SQLite values and filesystem times use different clocks.
- Header Date is sender-controlled and must not be treated as authoritative.

## Version applicability and limitations

- Database and address-book formats have changed across Thunderbird versions.
- IMAP profiles may contain only partial message bodies.

## What it cannot prove

- An indexed message does not prove the user read it.
- A From header does not authenticate the sender.
- Local absence does not disprove server-side delivery.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: SQLite tools, mail parsers, ArtiFast Suite, Velociraptor. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
