# TeamViewer Forensics

**Category:** Remote access

## Locations

- %ProgramFiles%\TeamViewer\connections*.txt
- %ProgramFiles%\TeamViewer\TeamViewer*_Logfile*
- %ProgramFiles(x86)%\TeamViewer\connections*.txt
- %ProgramFiles(x86)%\TeamViewer\TeamViewer*_Logfile*
- %AppData%\TeamViewer\MRU\RemoteSupport\

## Artifacts and formats

- **Connections:** Text connection histories where enabled and retained
- **Client Logs:** Version-dependent application and service log files
- **Mru:** Recent support-target state
- **System:** Executable, service, registry, process and network evidence

## Collection scope

- Collect program directories, per-user state, service configuration and relevant registry keys.
- Record TeamViewer edition, version, installation mode and logging policy.
- Correlate IDs with Windows and network artifacts.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Log timezone and date format are version-dependent.
- MRU and filesystem times are supporting context, not substitutes for session records.

## Version applicability and limitations

- Host, QuickSupport, full client and portable versions leave different evidence.
- Connection logging can be disabled, rotated or centrally managed.

## What it cannot prove

- An MRU entry or partner ID does not prove a completed session.
- A completed connection does not establish commands, files or screen content accessed.
- Absence of a log does not disprove use.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor, Eric Zimmerman tools, Wireshark and Zeek. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
