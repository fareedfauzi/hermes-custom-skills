# AnyDesk Forensics

**Category:** Remote access

## Locations

- %AppData%\AnyDesk\*.trace
- %AppData%\AnyDesk\*.conf
- %AppData%\AnyDesk\connection_trace.txt
- %AppData%\AnyDesk\chat\
- %ProgramData%\AnyDesk\

## Artifacts and formats

- **Logs:** Trace and connection logs
- **Configuration:** Text configuration containing local identity and client settings
- **Communications:** Operator chat and related files when retained
- **System Service:** ProgramData evidence for installed/service operation

## Collection scope

- Collect per-user and ProgramData roots plus executables and service configuration.
- Preserve logs in original encoding and record AnyDesk version and service/install mode.
- Correlate remote IDs and times with Windows services, process creation, Prefetch, network, firewall and account evidence.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Trace formats and timezone handling vary by version; determine whether each timestamp is UTC or local.
- Filesystem times can reflect log rotation or update rather than session time.

## Version applicability and limitations

- Portable and installed clients can use different locations and privileges.
- Log names, verbosity and retention vary by release and configuration.

## What it cannot prove

- Installation or an AnyDesk ID does not prove a remote session occurred.
- A connection attempt does not prove successful authentication or control.
- A session does not by itself establish what actions the remote operator performed.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Eric Zimmerman Windows artifact parsers, Velociraptor, Wireshark and Zeek for network correlation. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
