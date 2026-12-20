# Web server access logs

**Knowledge ID:** ART-ORIG-088  
**Category:** Network  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `PCAP/PCAPNG, flow, protocol metadata, firewall, proxy, web-server, DNS, or sensor log exports`
- `IIS, Apache, Nginx, reverse-proxy, CDN, or application access-log exports`

- Required input: Web access logs
- Acquisition prerequisite: Collect PCAP/logs offline (live capture only if authorized)
- Analysis mode: Offline-capable (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Server-generated request records using product/configuration-specific schemas.

## Important fields

- source and destination IP
- source and destination port
- protocol
- session identifier
- host or domain
- URI
- bytes
- action
- client IP
- method
- status
- user agent
- referer
- authenticated user
- request ID

## Timestamp semantics

- Packet or log event time with sensor timezone and clock basis retained
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Observed network communication, protocol metadata, transfer, resolution, and session hypotheses at the collection point.
- Requests observed by the logging server/proxy.

## What it cannot prove

- Endpoint process or user attribution without host correlation.
- Complete traffic visibility outside the sensor scope.
- True client IP without trusted proxy-chain interpretation or successful exploit from request alone.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Encryption, NAT, proxies, VPNs, packet loss, asymmetric routing, retransmission, clock drift, and collection bias affect interpretation.
- Anomalies are leads, not findings.

## Correlation and validation

Correlate with: DNS Client EVTX, SRUM, memory sockets, browser records, firewall records, cloud audit logs, application logs, WAF, proxy, PCAP, endpoint evidence. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: TShark, Wireshark, NetworkMiner, Zodiarc, Splunk Community
- Phase 4A primary: Zodiarc
- Alternative/complementary: TShark (only if PCAP)
- Documented outputs: text/CSV/JSON/HTML/recovered files
- Readiness: `NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER`; consult the exact Phase 4D tool card because documented capability is distinct from invocation or processing validation.

## Sources and limitations

Source IDs: SANS-FOR572, SANS-DFIR-START, SANS-WINDOWS-FORENSICS, WIRESHARK-5-0-0, ZEEK-LOGS-9. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
