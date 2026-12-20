# Windows Defender EVTX channel

> **Phase 5C routing:** EvtxECmd, Hayabusa (JSONL), Chainsaw, APT-Hunter and Zircolite are independent raw-EVTX tools and all run under `evtx-comprehensive`; Takajo runs only as a dependent of successful Hayabusa JSONL. Overlapping findings are retained; WELA is USER_EXCLUDED.

**Knowledge ID:** ART-ORIG-035  
**Category:** Windows Event Logs  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `C:\Windows\System32\winevt\Logs\<channel>.evtx`
- `C:\Windows\System32\winevt\Logs\Microsoft-Windows-Windows Defender%4Operational.evtx`

- Required input: .evtx files for channel
- Acquisition prerequisite: Collect EVTX files from image or live export (offline preferred)
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

EVTX records emitted by registered providers when channels, services, and applicable audit policies are enabled.

## Important fields

- channel
- provider
- event ID
- record ID
- computer
- user SID
- process or logon identifiers
- event data
- threat name/ID
- path
- detection source
- action
- result
- engine/signature versions

## Timestamp semantics

- SystemTime in EVTX record header, normally UTC
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Host activity, authentication, process, service, task, remote-access, and security-product timelines.
- Defender detection, scan, remediation, configuration, and health activity.

## What it cannot prove

- That an unlogged event did not occur.
- A detection rule match is a confirmed incident.
- That every detected object executed or that remediation fully removed it.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Channels may be disabled, cleared, rolled over, selectively collected, or absent because audit policy was not enabled.
- Event semantics and fields vary by provider and Windows build.
- Potentially unwanted applications and false detections occur; logs can remain after remediation.

## Correlation and validation

Correlate with: registry, Prefetch, SRUM, memory, PCAP, $MFT, application logs, Microsoft Defender DetectionHistory, Microsoft Defender quarantine and support logs, file hashes. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: EvtxECmd, Hayabusa, Chainsaw, Zircolite, APT-Hunter, Takajo
- Phase 4A primary: EvtxECmd
- Alternative/complementary: Hayabusa / Chainsaw / Zircolite / APT-Hunter / Takajo / FullEventLogView / Event Log Explorer
- Documented outputs: CSV/JSON/HTML/report
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-WINDOWS-FORENSICS, SANS-HUNT-EVIL, SANS-WINDOWS-APPS, SANS-DFIR-START, MS-EVENT-4688, MS-SYSMON. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
