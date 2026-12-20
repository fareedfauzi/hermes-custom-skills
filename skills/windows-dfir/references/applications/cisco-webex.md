# Cisco Webex Forensics

**Category:** Meetings and communications

## Locations

- %AppData%\WebEx\
- %LocalAppData%\WebEx\
- %LocalAppData%\CiscoSpark\
- %AppData%\CiscoSpark\

## Artifacts and formats

- **Client:** Version-dependent logs, caches, databases, configuration and meeting artifacts
- **Modern Webex:** Webex/CiscoSpark application state and Chromium-derived storage may coexist
- **External:** Webex Control Hub, meeting reports and cloud recordings can supply server-side context

## Collection scope

- Discover actual Webex, Meetings and CiscoSpark directories and installed executable versions.
- Collect complete application roots and browser evidence for web-based attendance.
- Request administrator reports and cloud-recording metadata where authorized.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Log timestamp conventions vary by component and release; preserve raw lines and local clock context.
- Cloud meeting times should be compared with endpoint and calendar records.

## Version applicability and limitations

- Webex branding and client architecture have changed repeatedly.
- No immutable path or schema applies across Webex Meetings and the unified Webex application.

## What it cannot prove

- A meeting cache or invitation does not prove attendance.
- A log entry may show client preparation or authentication rather than a completed meeting.
- Endpoint absence does not disprove browser or mobile participation.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, SQLite and Chromium parsers, Webex administrative reporting. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
