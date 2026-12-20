# OneDrive Forensics

**Category:** Cloud storage and synchronization

## Locations

- %LocalAppData%\Microsoft\OneDrive\logs\
- %LocalAppData%\Microsoft\OneDrive\settings\
- %UserProfile%\OneDrive*\

## Artifacts and formats

- **Client:** Logs, settings, account and sync-root state, databases and diagnostic files
- **Filesystem:** Synchronized files, reparse points and Files On-Demand placeholders
- **External:** Microsoft 365 audit and SharePoint/OneDrive service records

## Collection scope

- Collect logs and settings for personal and business accounts plus sync roots.
- Preserve reparse-point metadata and distinguish hydrated content from cloud-only placeholders.
- Record account identifiers, tenant, Known Folder Move configuration, client version and policy.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Client logs and databases use version-specific timestamps.
- Local NTFS times are not necessarily cloud creation or modification times.
- Cloud audit events should retain original UTC values.

## Version applicability and limitations

- Files On-Demand, enterprise policy and Known Folder Move significantly affect local evidence.
- Settings and log schemas change frequently.

## What it cannot prove

- A placeholder does not prove that file content was downloaded or viewed.
- A local file does not by itself establish upload direction or successful cloud synchronization.
- A sync error can create local changes without corresponding cloud state.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: ArtiFast Suite, Velociraptor, reparse-point-aware filesystem tools, Microsoft 365 audit tooling. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
