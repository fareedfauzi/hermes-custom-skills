# Memory and Network Forensics Methodology

## Memory methods

### Volatile-memory acquisition and preservation

- **Method:** Volatile-memory acquisition and preservation
- **Mode:** Live collection followed by offline analysis
- **Sources:** ['Physical RAM acquired with a validated tool such as WinPmem or DumpIt', 'Hypervisor or VM snapshots when their memory semantics are documented', 'C:\\hiberfil.sys', 'C:\\pagefile.sys', 'C:\\swapfile.sys', 'C:\\Windows\\MEMORY.DMP']
- **Methodology:** ['Document legal authority, host identity, Windows build, clock/timezone, uptime, encryption state and acquisition operator.', 'Record acquisition tool version, executable hash, command line and privileges.', 'Acquire the most volatile evidence before shutdown when safety and authority permit.', 'Hash the output, preserve the original read-only and analyze a copy.', 'Record acquisition errors, unreadable ranges, compression/container format and any endpoint changes caused by the collector.']
- **Visibility:** ['Processes, threads, command lines, environment data, loaded modules, handles, registry state, network endpoints, sockets, cached files, drivers, services, tasks and memory-resident strings or keys.', 'Hibernation, paging and crash files can retain historical or partial pages not present in a later live capture.']
- **Limitations And False Positives:** ['Acquisition changes memory and can trigger security controls.', 'A capture is a point-in-time sample; short-lived activity can be missed.', 'Paging, compression, hardware protections, VBS, Credential Guard and encryption reduce visibility.', 'Hiberfil, pagefile and crash dumps are incomplete and can contain stale data.', 'A clean acquisition does not prove absence because rootkits and anti-forensic techniques can hide or alter objects.']
- **Cannot Prove:** ['Memory presence does not alone prove execution time, user intent or persistence.', 'Recovered credentials or keys do not prove successful use.', 'Absence of a process or connection does not prove it never existed.']
- **Tooling:** ['WinPmem', 'DumpIt', 'Volatility 3', 'MemProcFS']
- **Tool Versions:** {'volatility_3_reference': 'v2.28.2 was identified as the latest official release on 2026-12-15; installed version was not assessed.', 'note': 'Preserve symbols, plugins, renderer and exact command lines.'}

### Offline six-step memory investigation

- **Method:** Offline six-step memory investigation
- **Mode:** Offline
- **Methodology:** ['Identify rogue or anomalous processes using pslist, psscan and pstree-style cross-view enumeration.', 'Analyze command lines, SIDs, DLLs, handles, environment, files and parent/child relationships.', 'Review sockets and endpoints with netstat/netscan-style plugins.', 'Find injection or hollowing using VAD, protection, malfind, ldrmodules and executable-region analysis.', 'Check kernel modules, unloaded modules, callbacks, SSDT/IRP structures and other rootkit indicators.', 'Dump suspicious processes, modules, drivers, files and memory ranges; hash and independently analyze them.']
- **Visibility:** ['Active and exited process remnants', 'Unlinked or scan-recovered objects', 'Loaded and hidden modules', 'VADs and executable private regions', 'Handles to files, registry keys, devices, sections and processes', 'Network structures and endpoints', 'Kernel drivers and callbacks']
- **Validation:** ['Compare linked-list enumeration with pool or signature scans.', 'Validate Windows build and symbol provenance.', 'Correlate process start times, tokens, command lines and network state with EVTX, Prefetch, Amcache, filesystem and network evidence.', 'Confirm high-impact findings with another plugin, MemProcFS, a debugger or manual raw-structure review.']
- **Limitations And False Positives:** ['Browsers, .NET, JIT engines, security software and application updaters legitimately create executable private memory.', 'Unlinked DLL results can arise from normal loader behavior or parser limitations.', 'Exited processes can leave structures after resources have been deallocated.', 'Incorrect symbols or unsupported builds can create convincing but invalid output.']
- **Cannot Prove:** ['malfind-like output is a lead, not proof of malicious injection.', 'An anomalous parent or module does not establish malicious intent.', 'A network structure may be stale or incomplete and does not prove data transfer.']
- **Tooling:** ['Volatility 3', 'MemProcFS', 'YARA', 'debuggers and independent binary-analysis tools']

### Live memory and injection triage

- **Method:** Live memory and injection triage
- **Mode:** Live
- **Methodology:** ['Run narrowly scoped, documented tools with administrator authority.', 'Capture process trees, command lines, open handles, modules, memory-region anomalies and network endpoints.', 'Preserve tool output and tool hashes before remediation.', 'Acquire full memory as soon as practical for repeatable offline validation.']
- **Visibility:** ['Current process and memory-region state', 'Injected threads or suspicious executable regions', 'Hollowed or modified process images', 'Currently open connections and handles']
- **Tools:** ['Moneta', 'HollowsHunter', 'Get-InjectedThreadEx', 'Process Explorer', 'TCPView', 'ProcDump']
- **Limitations And False Positives:** ['Live scanners alter state and can be blocked, deceived or detected.', 'Endpoint protection, JIT compilation, application compatibility and legitimate hooking can generate alerts.', 'Administrator-level output is not inherently complete or trustworthy on a compromised kernel.', 'Live tools may use definitions or heuristics that change between versions.']
- **Cannot Prove:** ['A live-scanner alert does not prove malicious code.', 'No live alert does not prove the host is clean.', 'A process dump does not prove that credentials or sensitive content were present without validated examination.']

### Memory-resident lateral-movement and remote-access analysis

- **Method:** Memory-resident lateral-movement and remote-access analysis
- **Mode:** Offline preferred; live triage can supplement
- **Methodology:** ['Search process trees and command lines for mstsc.exe, rdpclip.exe, wsmprovhost.exe, powershell.exe, pwsh.exe, wmiprvse.exe, services.exe and conhost.exe relationships.', 'Review ports and sockets associated with RDP, SMB and WinRM, including 3389, 445 and configured WinRM endpoints.', 'Inspect handles and device paths for MUP shares and named pipes.', 'Correlate memory with RDP cache, Default.rdp, Security/System/TerminalServices/PowerShell/WinRM/WMI event logs and destination-side execution artifacts.']
- **Visibility:** ['Active or residual command lines', 'Remote hostnames and IP addresses', 'Mapped-share paths', 'Named-pipe or service handles', 'Authentication material or session objects when present']
- **Limitations And False Positives:** ['Administrative tools are dual-use.', 'Network structures can persist after closure or be missing after deallocation.', 'Ports identify protocols or listeners, not operator intent.', 'Strings can be residual and disconnected from an active process.']
- **Cannot Prove:** ['mstsc.exe or port 3389 does not prove successful interactive access.', 'A named pipe does not by itself prove PsExec.', 'A PowerShell or WMI process does not establish remote malicious execution.']

### Memory timeline and extraction cross-validation

- **Method:** Memory timeline and extraction cross-validation
- **Mode:** Offline
- **Methodology:** ['Generate process, network, registry, driver, service, task, file and memory timelines where supported.', 'Export suspicious objects with provenance linking them to source offsets and plugin output.', 'Hash extracted objects and compare signatures, imports, strings, certificates and YARA results.', 'Align memory times with independent host and network clocks while retaining raw values.']
- **Visibility:** ['Temporal relationships among process creation, network activity, file objects and loaded code', 'Cached or deleted files recoverable from memory', 'Registry, NTFS and service/task views exposed by MemProcFS']
- **Limitations And False Positives:** ['Memory timelines are incomplete and derived from structures with different lifetime rules.', 'Recovered files can be partial, mixed with stale pages or lack original metadata.', 'YARA matches can occur in benign libraries, signatures or cached content.']
- **Cannot Prove:** ['Temporal proximity does not prove causation.', 'A YARA match does not prove that a sample executed.', 'A recovered fragment does not prove the complete object existed in that exact form on disk.']

## Network methods

### Full-packet capture preservation and offline analysis

- **Method:** Full-packet capture preservation and offline analysis
- **Mode:** Offline analysis of PCAP/PCAPNG; capture itself may be live
- **Methodology:** ['Record capture point, interface, direction, filter, snap length, link type, clock source, timezone and packet-loss indicators.', 'Hash and preserve the original PCAP/PCAPNG.', 'Use capinfos and capture statistics to assess duration, encapsulation, truncation and gaps.', 'Reduce by time, host, port or indicator only into derived copies.', 'Follow streams, inspect raw bytes and export relevant objects with provenance.']
- **Visibility:** ['Packet headers, timing, addressing, ports, TCP state and retransmissions', 'Unencrypted application content', 'TLS handshakes, certificates and observable metadata', 'Protocol details supported by dissectors']
- **Tools:** ['Wireshark', 'tshark', 'tcpdump', 'editcap', 'mergecap', 'capinfos', 'ngrep', 'tcpflow', 'NetworkMiner', 'tcpxtract']
- **Version Context:** Wireshark 5.0.0 was identified as the current stable release on 2026-12-15; installed version was not assessed.
- **Limitations And False Positives:** ['Encryption hides content unless lawful keys are available.', 'Packet loss, asymmetric routing, snap-length truncation and offloading can distort streams.', 'NAT, proxies, VPNs and CDNs weaken endpoint attribution.', 'Dissectors can misclassify traffic or contain version-specific bugs.']
- **Cannot Prove:** ['A connection does not prove successful authentication or meaningful data transfer.', 'An exported object does not prove it was opened or executed.', 'An IP address does not by itself identify a person or originating host.']

### Zeek protocol-metadata generation and correlation

- **Method:** Zeek protocol-metadata generation and correlation
- **Mode:** Offline from preserved PCAP or live sensor
- **Methodology:** ['Run Zeek against a preserved capture or documented live interface.', 'Preserve conn.log and protocol logs such as dns.log, http.log, ssl/tls.log, x509.log, files.log, smb files, rdp.log, smtp.log, software.log, signatures.log and weird.log as generated.', 'Correlate records using Zeek UID values.', 'Export the generated schema, loaded_scripts.log, package inventory, packet filter and capture-loss telemetry.', 'Validate material findings against the original packets.']
- **Visibility:** ['Scalable connection metadata', 'DNS queries and responses', 'HTTP transactions when visible', 'TLS and certificate metadata', 'File hashes and extraction metadata where configured', 'RDP, SMB, SMTP, Kerberos, NTLM and other protocol records where analyzers are active']
- **Tools:** ['Zeek', 'zeek-cut', 'jq', 'SOF-ELK']
- **Version Context:** The source summary references Zeek 9.0.0 documentation; deployed version and local scripts must be recorded.
- **Limitations And False Positives:** ['The exact logs and fields are site-, script-, package- and version-dependent.', 'Encrypted, truncated, asymmetric or malformed traffic can prevent analyzer activation.', 'Protocol detection can fail or produce weird notices for benign implementation differences.', 'Metadata is less complete than packet content.']
- **Cannot Prove:** ['The absence of a Zeek log does not prove the protocol was absent.', 'A weird or signature event does not prove exploitation.', 'A files.log record does not prove the user opened or executed the object.']

### NetFlow and flow-record analysis

- **Method:** NetFlow and flow-record analysis
- **Mode:** Offline records or live collector
- **Methodology:** ['Preserve exporter identity, observation domain, sampling policy, active/inactive timeout, template records and collector clock.', 'Derive flows from PCAP with nfpcapd where appropriate while preserving the original capture.', 'Use nfdump or equivalent to group by source, destination, ports, protocol, bytes, packets, duration and direction.', 'Compare suspicious flows with firewall, proxy, DNS, endpoint and packet evidence.']
- **Visibility:** ['Who communicated with whom at an address/port level', 'Start/end time, duration, byte and packet counts', 'Top talkers and volume patterns', 'Long-lived, periodic or rare external communication']
- **Tools:** ['nfpcapd', 'nfdump', 'SOF-ELK', 'flow-capable SIEM tools']
- **Limitations And False Positives:** ['Flow lacks payload and often lacks application identity.', 'Sampling and exporter timeout settings can distort counts and split sessions.', 'NAT and load balancers can obscure original endpoints.', 'Large cloud or backup transfers can resemble exfiltration.']
- **Cannot Prove:** ['Byte counts do not establish the content transferred.', 'A periodic flow is not necessarily command and control.', 'A high-volume outbound flow is not by itself data exfiltration.']

### Passive DNS analysis

- **Method:** Passive DNS analysis
- **Mode:** Offline logs or live sensor
- **Methodology:** ['Collect query and response times, client/resolver address, queried name, response code, record type, answer and TTL.', 'Separate NXDOMAIN activity from successful answers.', 'Correlate domains with TLS certificates, HTTP hostnames, endpoint DNS cache and historical infrastructure.', 'Retain collection-point and resolver topology because client identity may otherwise be lost.']
- **Visibility:** ['Historical name-to-address mappings', 'Queried domains and record types', 'NXDOMAIN and unusual TTL patterns', 'Domain-generation or fast-flux leads']
- **Tools:** ['passivedns', 'Zeek dns.log', 'SOF-ELK', 'DNS log analytics']
- **Limitations And False Positives:** ['DoH, DoT, VPNs and local caches can bypass the sensor.', 'Shared recursive resolvers may hide the originating client.', 'CDNs and cloud services legitimately produce many domains, short TTLs and changing addresses.', 'A DNS answer does not prove a subsequent connection.']
- **Cannot Prove:** ['A query does not prove the user visited the domain.', 'NXDOMAIN bursts do not alone prove a DGA.', 'A domain-to-IP mapping does not establish ownership or malicious control at the incident time.']

### Network baselining and anomaly hunting

- **Method:** Network baselining and anomaly hunting
- **Mode:** Offline analytics over multiple representative cycles; can support live monitoring
- **Methodology:** ['Establish baselines for top talkers, ports, protocols, HTTP methods/statuses, user agents, DNS domains, TTLs, record counts, ASNs, newly observed infrastructure and periodic traffic volume.', 'Segment baselines by asset role, location, business cycle and maintenance window.', 'Investigate deviations by returning to endpoint, DNS, flow, proxy and packet evidence.', 'Document baseline period, exclusions, data gaps and model changes.']
- **Visibility:** ['Rare destinations or services', 'Unexpected protocol use', 'Beacon-like periodicity', 'Volume shifts and new external infrastructure', 'Potential tunneling or protocol misuse leads']
- **Limitations And False Positives:** ['Software updates, backups, remote work, cloud scaling and business events generate legitimate outliers.', 'A short or contaminated baseline can label normal behavior as anomalous.', 'Compromise already present during the baseline can be normalized.', 'Changes in collection point or parsing can appear as behavioral change.']
- **Cannot Prove:** ['An anomaly is a lead, not a finding.', 'Periodicity does not prove command and control.', 'A new domain, ASN or user agent does not prove maliciousness.']

### Live endpoint network triage

- **Method:** Live endpoint network triage
- **Mode:** Live
- **Methodology:** ['Capture current connections, listeners, owning processes, routes, ARP/neighbor cache, DNS cache, firewall state and interface configuration.', 'Record commands, tool versions, privileges and collection time.', 'Correlate process IDs with process creation, executable hashes, user sessions and memory.', 'Follow with packet capture or offline endpoint acquisition when warranted.']
- **Visibility:** ['Current sockets and listeners', 'Process-to-connection ownership', 'Local routes and name-resolution cache', 'Transient connections visible at collection time']
- **Tools:** ['TCPView', 'netstat', 'PowerShell networking cmdlets', 'Sysmon network events when configured', 'Wireshark or dumpcap']
- **Limitations And False Positives:** ['Collection changes system state and short-lived connections may disappear.', 'PID reuse can cause incorrect correlation if timestamps are ignored.', 'Kernel compromise can falsify live output.', 'Sysmon network visibility depends on configuration filters and enabled event types.']
- **Cannot Prove:** ['A listener does not prove external access.', "A process-owned connection does not establish the process's higher-level action.", 'No current connection does not disprove earlier communication.']

### Remote-access and lateral-movement network correlation

- **Method:** Remote-access and lateral-movement network correlation
- **Mode:** Offline preferred; live telemetry can supplement
- **Methodology:** ['Identify RDP, SMB, WinRM, WMI/DCOM, SSH and remote-support traffic using packet, Zeek, flow, firewall and endpoint telemetry.', 'Correlate source and destination clocks, authentication events, process creation, service/task installation and application logs.', 'For AnyDesk and TeamViewer, correlate vendor endpoints and session identifiers cautiously because relays and cloud infrastructure are shared.', 'For RDP and SMB, compare network records with Terminal Services, Security, share-access, RDP cache, named-pipe and memory evidence.']
- **Visibility:** ['Connection attempts and established sessions', 'Remote service endpoints', 'Authentication or protocol metadata where visible', 'Potential file-transfer volume and timing']
- **Limitations And False Positives:** ['Ports can be remapped and protocols tunneled.', 'Shared relays, VPNs, proxies and NAT weaken source attribution.', 'Legitimate administration closely resembles malicious lateral movement.', 'Encryption limits command and content visibility.']
- **Cannot Prove:** ['Port 3389, 445 or 5985 traffic does not alone prove malicious lateral movement.', 'A remote-support relay connection does not prove a human-controlled session.', 'A network session does not establish which commands or files were accessed.']

