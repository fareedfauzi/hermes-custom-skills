# Proxy logs

**Knowledge ID:** ART-ORIG-090  
**Category:** Network  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `PCAP/PCAPNG, flow, protocol metadata, firewall, proxy, web-server, DNS, or sensor log exports`
- `Enterprise proxy, secure web gateway, cloud proxy, or PAC-related log exports`

- Required input: Proxy logs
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
- user/device
- client IP
- method
- URL/category
- status/action
- user agent

## Timestamp semantics

- Packet or log event time with sensor timezone and clock basis retained
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Observed network communication, protocol metadata, transfer, resolution, and session hypotheses at the collection point.
- Web requests observed or mediated by the proxy.

## What it cannot prove

- Endpoint process or user attribution without host correlation.
- Complete traffic visibility outside the sensor scope.
- Endpoint execution or content when TLS inspection was absent.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Encryption, NAT, proxies, VPNs, packet loss, asymmetric routing, retransmission, clock drift, and collection bias affect interpretation.
- Anomalies are leads, not findings.
- Shared egress, authentication mapping, caching, redirects, and SSL inspection policy affect attribution.

## Correlation and validation

Correlate with: DNS Client EVTX, SRUM, memory sockets, browser records, firewall records, cloud audit logs, browser history, DNS, EDR, identity logs. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: TShark, Wireshark, NetworkMiner, Zodiarc, Splunk Community, manual/vendor parser
- Phase 4A primary: UNKNOWN
- Alternative/complementary: manual/UNKNOWN
- Documented outputs: text/CSV/JSON/HTML/recovered files
- Readiness: `UNKNOWN`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-FOR572, COV-4A, SANS-DFIR-START, SANS-WINDOWS-FORENSICS, WIRESHARK-5-0-0, ZEEK-LOGS-9. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
