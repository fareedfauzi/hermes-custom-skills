# WinSCP, FileZilla and TeraCopy Forensics

**Category:** File transfer applications

## Locations

- **Winscp:** ['C:\\*\\WinSCP.ini', 'HKCU\\Software\\Martin Prikryl\\WinSCP 2']
- **Filezilla:** ['%AppData%\\FileZilla\\*.xml', '%AppData%\\FileZilla\\*.sqlite3']
- **Teracopy:** ['%AppData%\\TeraCopy\\']

## Artifacts and formats

- **Winscp:** INI or registry configuration, saved sites, usernames, host keys and paths
- **Filezilla:** XML and SQLite configuration, recent servers, queue and transfer state
- **Teracopy:** Version-dependent logs and state for bulk copy/move operations

## Collection scope

- Collect complete configuration roots, logs and associated OS execution artifacts.
- Handle saved credentials as sensitive material.
- Correlate destination hosts with DNS, firewall, proxy, network and server-side logs.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Transfer logs may use local or UTC time; configuration MRUs often lack a reliable event time.
- Filesystem timestamps can reflect application updates or configuration saves.

## Version applicability and limitations

- Portable WinSCP/FileZilla installations can store configuration beside the executable.
- Credential protection and logging depend on version and settings.

## What it cannot prove

- A saved site does not prove a connection.
- A queue entry does not prove transfer completion.
- A copy log does not by itself establish exfiltration or malicious intent.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: SQLite and XML tools, Eric Zimmerman tools, Velociraptor, Wireshark and Zeek. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
