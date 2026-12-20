# Microsoft Teams classic and new Teams Forensics

**Category:** Communications and collaboration

## Locations

- **Classic:** ['%AppData%\\Microsoft\\Teams\\', '%AppData%\\Microsoft\\Teams\\IndexedDB\\', '%AppData%\\Microsoft\\Teams\\Local Storage\\', '%AppData%\\Microsoft\\Teams\\Cache\\', '%AppData%\\Microsoft\\Teams\\logs.txt', '%AppData%\\Microsoft\\Teams\\desktop-config.json']
- **New Teams:** ['%LocalAppData%\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\', '%LocalAppData%\\Packages\\MSTeams_8wekyb3d8bbwe\\LocalState\\', '%LocalAppData%\\Packages\\MSTeams_8wekyb3d8bbwe\\TempState\\']

## Artifacts and formats

- **Classic:** Electron Chromium caches, IndexedDB, LevelDB, JSON configuration and text logs
- **New:** MSIX/Store package data, WebView2-style caches and databases, logs and application state
- **External Sources:** Microsoft 365 audit, Entra ID sign-in and Teams service-side records may be required for authoritative meeting or message activity

## Collection scope

- Determine whether classic, new Teams or both were installed during the relevant period.
- Collect the complete application roots, package directory, cache, IndexedDB, Local Storage and logs.
- Collect browser artifacts if Teams was used through the web client.
- Preserve tenant-side audit exports separately with export parameters and time zone.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Electron/WebView records commonly use Unix milliseconds or Chromium time; logs may use UTC or local time depending on build.
- Cloud audit times may differ from endpoint cache times and must be normalized only after preserving originals.

## Version applicability and limitations

- Classic and new Teams have sharply different paths and implementations.
- Package-family paths, log names, cache schemas and retention can change with updates.
- Client caches are not a complete or authoritative copy of tenant data.

## What it cannot prove

- Cached chat or meeting content does not prove that the user authored, read or attended it.
- A local account or tenant identifier does not prove activity at a particular time.
- Absence of a local message does not disprove server-side communication.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor, SQLite and LevelDB parsers, Microsoft 365 audit tooling. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
