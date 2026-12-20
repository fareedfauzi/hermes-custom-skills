# qBittorrent Forensics

**Category:** Peer-to-peer application

## Locations

- %AppData%\qBittorrent\*.ini
- %LocalAppData%\qBittorrent\logs\
- %LocalAppData%\qBittorrent\BT_backup\
- %LocalAppData%\qBittorrent\GeoDB\

## Artifacts and formats

- **Configuration:** INI files
- **Activity:** Text logs
- **Torrent State:** .torrent and fastresume/backup state
- **Network Context:** Peer and geographic data where retained

## Collection scope

- Collect roaming and local roots, download locations and incomplete-file directories.
- Hash torrent metadata and downloaded content separately.
- Correlate with network evidence and filesystem timelines.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Torrent metadata, resume state, logs and filesystem times describe different events.
- Peer timestamps can be transient or application-generated.

## Version applicability and limitations

- Paths and log availability depend on portable mode and configuration.
- Torrent backup presence can outlive active participation.

## What it cannot prove

- A .torrent file does not prove data was downloaded or shared.
- A peer address does not prove content transfer.
- Downloaded content does not establish who initiated the transfer.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: bencode parsers, Wireshark, Zeek, filesystem timeline tools. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
