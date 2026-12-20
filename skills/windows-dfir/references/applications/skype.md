# Skype Forensics

**Category:** Communications

## Locations

- **Legacy Desktop:** ['%AppData%\\Skype\\<SkypeName>\\main.db', '%AppData%\\Skype\\<SkypeName>\\']
- **Newer Desktop:** ['%AppData%\\Microsoft\\Skype for Desktop\\']
- **Store App:** ['%LocalAppData%\\Packages\\Microsoft.SkypeApp_kzf8qxf38zg5c\\LocalState\\', '%LocalAppData%\\Packages\\Microsoft.SkypeApp_kzf8qxf38zg5c\\LocalCache\\']

## Artifacts and formats

- **Legacy:** main.db SQLite, configuration, transferred files and media caches
- **Modern:** Electron or Store-package caches, IndexedDB/LevelDB, logs and application state

## Collection scope

- Identify the Skype generation and installation channel before selecting paths.
- Collect SQLite sidecars and the complete modern application/package roots.
- Correlate endpoint evidence with Microsoft account records where authorized.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Legacy SQLite commonly uses Unix timestamps; modern components may use Unix milliseconds or Chromium time.
- Validate each field against its schema.

## Version applicability and limitations

- Legacy main.db guidance does not apply to every modern Skype client.
- Skype product retirement, migrations and cloud retention can create mixed historical evidence.

## What it cannot prove

- A contact or conversation row does not prove that a call connected.
- A transferred-file reference does not prove transfer completion or execution.
- Local records may not represent the complete cloud conversation.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: SQLite tools, Electron/Chromium parsers, ArtiFast Suite. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
