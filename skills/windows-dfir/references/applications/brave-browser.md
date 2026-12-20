# Brave Browser Forensics

**Category:** Chromium browser

## Locations

- %LocalAppData%\BraveSoftware\Brave-Browser\User Data\Local State
- %LocalAppData%\BraveSoftware\Brave-Browser\User Data\Default\
- %LocalAppData%\BraveSoftware\Brave-Browser\User Data\Profile *\

## Artifacts and formats

- **Core:** Chromium SQLite, JSON, SNSS, cache, IndexedDB and LevelDB artifacts
- **Brave Specific:** Brave preferences, shields settings, extensions, rewards or wallet-related state where enabled

## Collection scope

- Use the full Chromium collection scope, including all profiles and database sidecars.
- Collect Brave-specific configuration directories without assuming that their presence means a feature was actively used.

## Important fields

- account/profile/workspace identifiers
- record/object/message/file/peer identifiers
- source and destination paths/URLs
- action/result/state and version/schema
- raw timestamp, timezone/epoch and source file

## Timestamp semantics

- Usually follows Chromium epochs but Brave-specific components can use Unix-based values.

## Version applicability and limitations

- Brave inherits Chromium changes while adding independently versioned features.
- Wallet or rewards data can be encrypted or incomplete and requires careful legal scoping.

## What it cannot prove

- A Brave feature directory does not prove feature activation or a transaction.
- Browser artifacts do not independently identify the operator.
- Application records alone do not establish malicious intent, compromise or the human at the keyboard.

## Correlation and installed tools

- Correlate with process creation, EVTX, authentication/session, filesystem, browser/download, DNS/proxy/PCAP and provider/server audit records.
- Distinguish local cache/state from server-confirmed activity and transfer/message outcome.

Relevant installed tools: Chromium artifact parsers, ArtiFast Suite, Velociraptor, ForensicArtifacts. Check Phase 4D verification level before use.

## Sources

`SANS-WINDOWS-APPS`, `FORENSICARTIFACTS-REPO`, vendor/application documentation, and actual acquired schema. See `../source-registry.md`; validate against vendor documentation and the acquired schema.
