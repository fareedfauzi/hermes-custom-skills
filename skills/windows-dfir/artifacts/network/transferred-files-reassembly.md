# Transferred files/reassembly

**Knowledge ID:** ART-ORIG-087  
**Category:** Network  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `PCAP/PCAPNG, flow, protocol metadata, firewall, proxy, web-server, DNS, or sensor log exports`
- `Objects reconstructed from sufficiently complete protocol streams`

- Required input: PCAP
- Acquisition prerequisite: Collect PCAP/logs offline (live capture only if authorized)
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Packet capture or device/sensor-generated connection and application-protocol records.

## Important fields

- source and destination IP
- source and destination port
- protocol
- session identifier
- host or domain
- URI
- bytes
- action
- session
- filename/type
- offset/completeness
- hash

## Timestamp semantics

- Packet or log event time with sensor timezone and clock basis retained
- Packet/session transfer times
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Observed network communication, protocol metadata, transfer, resolution, and session hypotheses at the collection point.
- Recovery and analysis of files observed in captured traffic.

## What it cannot prove

- Endpoint process or user attribution without host correlation.
- Complete traffic visibility outside the sensor scope.
- Endpoint persistence or execution.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Encryption, NAT, proxies, VPNs, packet loss, asymmetric routing, retransmission, clock drift, and collection bias affect interpretation.
- Anomalies are leads, not findings.
- Missing packets, encryption, retransmission, chunking, and compression can make objects incomplete.

## Correlation and validation

Correlate with: DNS Client EVTX, SRUM, memory sockets, browser records, firewall records, cloud audit logs, file hashes, endpoint $MFT, browser downloads, email attachments. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: TShark, Wireshark, NetworkMiner, Zodiarc
- Phase 4A primary: TShark / NetworkMiner
- Alternative/complementary: Wireshark export objects
- Documented outputs: text/CSV/JSON/HTML/recovered files
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-FOR572, SANS-DFIR-START, SANS-WINDOWS-FORENSICS, WIRESHARK-5-0-0, ZEEK-LOGS-9. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
