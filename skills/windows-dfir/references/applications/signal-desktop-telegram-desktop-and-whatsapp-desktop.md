# Signal Desktop, Telegram Desktop and WhatsApp Desktop Forensics

**Category:** Other material SANS communications applications

## Locations

- **Signal:** ['%AppData%\\Signal\\sql\\db.sqlite', '%AppData%\\Signal\\attachments.noindex\\', '%AppData%\\Signal\\logs\\', '%AppData%\\Signal\\config.json']
- **Telegram:** ['%AppData%\\Telegram Desktop\\', '%UserProfile%\\Downloads\\Telegram Desktop\\']
- **Whatsapp:** ['%AppData%\\WhatsApp\\', '%LocalAppData%\\Packages\\*WhatsApp*\\']

## Artifacts and formats

- **Signal:** Encrypted/version-dependent SQLite, attachments, JSON configuration and logs
- **Telegram:** TData session/application stores, cache and downloaded media
- **Whatsapp:** Electron or Store-package cache, databases and application state

## Collection scope

- Collect complete application roots and transferred/downloaded media directories.
- Do not attempt decryption without legal authority and matching keys or user context.
- Record application version, installation channel and linked-device state.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Message and attachment records commonly use Unix-based times, but units and encryption vary.
- Filesystem times can represent cache creation rather than message creation.

## Version applicability and limitations

- Encryption, schema and package paths change frequently.
- Endpoint stores can be partial, expired, remotely deleted or dependent on linked-device synchronization.

## What it cannot prove

- Local account state does not prove who operated the account.
- An attachment file does not by itself prove it was sent, received or viewed.
- Absence from a local cache does not disprove server or mobile activity.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, SQLite tools, Electron/Chromium parsers, file-signature and media metadata tools. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
