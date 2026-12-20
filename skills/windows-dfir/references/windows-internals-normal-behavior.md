# Windows Internals and Normal Behaviour

Baselines are version-, role-, policy-, session- and product-specific. Deviations are leads requiring validation, not proof.

## Critical processes

### System

- **Image Path:** Kernel process; normally represented as System rather than a user-mode executable path
- **Typical Parent:** None
- **Typical Session:** 0
- **Typical Account:** LocalSystem/kernel context
- **Typical Instances:** One
- **Start Timing:** Created during boot before ordinary user-mode processes

**Suspicious deviations / checks**
- Multiple System process objects
- Unexpected session assignment or late creation time
- User-mode image masquerading as System
- Kernel threads whose start addresses do not map to expected signed modules

**Legitimate exceptions**


**Evidence and limits**
- Memory process enumeration and cross-view scans
- Boot-time process timeline
- Threads, handles, loaded kernel modules, network endpoints, and process identifier
- Security or EDR telemetry that models kernel-originated activity
- A normal name and PID do not prove the kernel or all kernel threads are uncompromised
- A clean linked-list process view does not exclude hidden objects, malicious drivers, or acquisition evasion

### smss.exe

- **Image Path:** C:\Windows\System32\smss.exe
- **Typical Parent:** System for the initial instance; session initialization can create additional short-lived instances
- **Typical Session:** Initial instance in session 0; transient children may correspond to new sessions
- **Typical Account:** LocalSystem
- **Typical Instances:** One persistent initial instance plus possible transient session-creation instances
- **Start Timing:** Very early boot and when sessions are initialized

**Suspicious deviations / checks**
- Execution from a non-System32 path
- Unexpected parent, user account, command line, or network activity
- A persistent extra instance not explained by session creation

**Legitimate exceptions**


**Evidence and limits**
- Process path, parent PID, creation time, session ID, token SID, command line, and digital signature
- Memory process trees and terminated-process scans
- File metadata and executable hash
- Correct path and parentage do not prove the process memory is not injected
- An extra instance alone does not prove masquerading because session creation can produce transient instances

### csrss.exe

- **Image Path:** C:\Windows\System32\csrss.exe
- **Typical Parent:** smss.exe, although the creating smss.exe instance may have exited
- **Typical Session:** Normally one instance per active Windows session
- **Typical Account:** LocalSystem
- **Typical Instances:** Multiple instances are normal when multiple sessions exist
- **Start Timing:** At boot for system sessions and at creation of additional user or remote sessions

**Suspicious deviations / checks**
- Instance count inconsistent with known sessions
- Non-System32 path, unexpected account, network connections, or abnormal child processes
- Unsigned or modified image or unbacked executable memory

**Legitimate exceptions**


**Evidence and limits**
- Session-aligned instance count, image path, creation time, token, command line, signature, handles, and loaded modules
- Memory process tree and cross-view enumeration
- Session and logon events correlated to process creation
- Multiple instances are not inherently malicious
- An absent live parent does not disprove normal ancestry because smss.exe session children can exit
- Normal disk image metadata does not exclude runtime injection

### wininit.exe

- **Image Path:** C:\Windows\System32\wininit.exe
- **Typical Parent:** smss.exe
- **Typical Session:** 0
- **Typical Account:** LocalSystem
- **Typical Instances:** Normally one
- **Start Timing:** Early boot

**Suspicious deviations / checks**
- Non-System32 path, multiple unexplained instances, unexpected account or session
- Late start unrelated to reboot
- Unexpected network activity or unusual child processes

**Legitimate exceptions**


**Evidence and limits**
- Path, parent, session, token, creation time, signature, command line, modules, and children
- Expected children such as services.exe and lsass.exe
- Memory and process-creation telemetry
- Expected children and path do not prove process memory integrity
- Missing process-creation events may reflect audit configuration or retention rather than abnormal creation

### services.exe

- **Image Path:** C:\Windows\System32\services.exe
- **Typical Parent:** wininit.exe
- **Typical Session:** 0
- **Typical Account:** LocalSystem
- **Typical Instances:** Normally one
- **Start Timing:** Early boot

**Suspicious deviations / checks**
- Non-System32 path or unexpected parent
- Unexplained duplicate instance
- Service children executing from user-writable or administrative-share paths
- New or modified services temporally associated with remote logons or file copies

**Legitimate exceptions**


**Evidence and limits**
- Process ancestry, image signature, service database, SYSTEM hive service keys, service-control events, loaded modules, handles, and child processes
- Security 4697 where enabled and System 7034-7045 events
- Service executable paths, accounts, start types, failure actions, and creation or modification times
- A process launched by services.exe is not necessarily malicious
- A service registry entry does not prove the service started successfully
- Missing service events do not exclude installation when auditing, retention, or collection is incomplete

### svchost.exe

- **Image Path:** C:\Windows\System32\svchost.exe
- **Typical Parent:** services.exe
- **Typical Session:** Usually session 0 for service-host instances
- **Typical Account:** LocalSystem, LocalService, NetworkService, or service-specific identities
- **Typical Instances:** Many; count and grouping vary by build, memory, role, and service-hosting policy
- **Start Timing:** Mostly during boot, with additional instances starting as demand-start services activate

**Suspicious deviations / checks**
- Non-System32 image, parent other than services.exe, missing expected command-line parameters, or account inconsistent with hosted services
- Unsigned modules, executable private memory, unusual child processes, or unexplained external connections
- Name masquerading with subtle spelling or path differences

**Legitimate exceptions**


**Evidence and limits**
- Command line including service group or service name
- Hosted-service mapping from service configuration and memory
- Parent, token SID, session, signature, modules, handles, ports, DNS activity, and network connections
- Service-control and process-creation events
- High instance count or external network activity alone does not prove compromise
- Correct service-group syntax does not prove every loaded module is legitimate
- A service-to-PID mapping is time-sensitive because PIDs are reusable

### lsass.exe

- **Image Path:** C:\Windows\System32\lsass.exe
- **Typical Parent:** wininit.exe
- **Typical Session:** 0
- **Typical Account:** LocalSystem
- **Typical Instances:** Normally one
- **Start Timing:** Early boot

**Suspicious deviations / checks**
- Additional lsass.exe instance, non-System32 path, unexpected parent, or unprotected state where protection is expected
- Unusual processes opening high-access handles or creating LSASS dumps
- Injected or unbacked executable regions and anomalous authentication packages

**Legitimate exceptions**


**Evidence and limits**
- Path, parent, creation time, signature, token, modules, handles, protection status, and memory regions
- Process-access telemetry such as Sysmon Event ID 10 when configured
- Dump-file creation, suspicious handle acquisition, diagnostic-tool command lines, and subsequent credential use
- Authentication events correlated by Logon ID or Logon GUID
- Access to LSASS does not prove credentials were recovered
- A dump file does not prove it contains usable credentials
- A clean process listing does not exclude in-process tampering, kernel-assisted access, or acquisition evasion

### lsaiso.exe

- **Image Path:** C:\Windows\System32\lsaiso.exe
- **Typical Parent:** Secure-system and VBS initialization context; displayed ancestry can vary by telemetry source
- **Typical Session:** 0
- **Typical Account:** Isolated security context
- **Typical Instances:** Normally one when Credential Guard or applicable VBS isolation is active; absence can be normal when it is disabled or unsupported
- **Start Timing:** Early boot when VBS and Credential Guard initialize

**Suspicious deviations / checks**
- Lookalike executable outside System32
- Unexpected ordinary user token or conventional user-mode network activity
- Configuration claiming Credential Guard is active without expected supporting components

**Legitimate exceptions**


**Evidence and limits**
- Process presence, path, signature, start time, session, VBS state, Credential Guard configuration, Secure System process, and relevant system logs
- Memory evidence of isolated security components where acquisition supports them
- Absence does not prove security controls were disabled maliciously
- Presence does not prove all credentials are protected
- Conventional memory acquisition may not expose isolated-memory contents

### winlogon.exe

- **Image Path:** C:\Windows\System32\winlogon.exe
- **Typical Parent:** smss.exe, with the creating smss.exe instance potentially no longer present
- **Typical Session:** Normally one per interactive or remote-interactive session
- **Typical Account:** LocalSystem
- **Typical Instances:** Multiple instances can be normal when multiple sessions exist
- **Start Timing:** When an interactive session is initialized

**Suspicious deviations / checks**
- Instance without a corresponding session
- Non-System32 path, unexpected account, suspicious child, or modified Winlogon configuration
- Injected memory or unsigned modules

**Legitimate exceptions**


**Evidence and limits**
- Session ID, path, parent history, token, creation time, signature, child processes, loaded modules, and handles
- Security 4624 logon types 2 and 10, Terminal Services events, and session connect or disconnect events
- Registry configuration for Winlogon components
- Multiple instances do not by themselves prove masquerading
- Winlogon-associated registry values do not prove a payload executed
- A corresponding 4624 event does not establish who physically controlled the session

### explorer.exe

- **Image Path:** C:\Windows\explorer.exe
- **Typical Parent:** Often user-session initialization through Winlogon/Userinit; recorded parent can vary or have exited
- **Typical Session:** Interactive user session
- **Typical Account:** The logged-on user
- **Typical Instances:** Usually one shell instance per interactive user session, with additional instances possible
- **Start Timing:** After interactive logon or shell restart

**Suspicious deviations / checks**
- Execution from a non-Windows path, SYSTEM token without explanation, or launch in a noninteractive context
- Unexpected script interpreters or unsigned binaries spawned from Explorer
- Injected memory, malicious shell extensions, or modified shell configuration

**Legitimate exceptions**


**Evidence and limits**
- User and session mapping, image path, parent, command line, signature, loaded shell extensions, child processes, handles, and network connections
- UserAssist, LNK files, Jump Lists, RecentDocs, ShellBags, Prefetch, and process-creation events
- Winlogon shell configuration
- Explorer parentage alone does not prove the user intentionally launched a child
- UserAssist, LNK, or Jump List records can show interaction or presence without proving successful payload execution
- A normal Explorer image does not exclude malicious extensions or injection

### RuntimeBroker.exe

- **Image Path:** C:\Windows\System32\RuntimeBroker.exe
- **Typical Parent:** Parentage can vary through Windows application activation and broker infrastructure
- **Typical Session:** User sessions and application-related contexts
- **Typical Account:** The relevant user or constrained application context
- **Typical Instances:** Multiple instances are common and workload-dependent
- **Start Timing:** On demand as packaged applications and Windows components require brokers

**Suspicious deviations / checks**
- Lookalike file outside System32
- Unexpected persistence, scripting children, unbacked executable memory, or network activity inconsistent with the activated application
- Signer or hash mismatch

**Legitimate exceptions**


**Evidence and limits**
- Path, signer, session, user token, command line, activation context, parent history, modules, handles, and child processes
- Packaged-application and process-creation telemetry
- Multiple instances, variable parents, or network activity alone do not establish maliciousness
- A Microsoft signature does not exclude runtime injection

### taskhostw.exe

- **Image Path:** C:\Windows\System32\taskhostw.exe
- **Typical Parent:** Scheduled-task and service infrastructure; observed parent can vary by build and task activation path
- **Typical Session:** Session 0 or a user session depending on the task principal
- **Typical Account:** SYSTEM, service accounts, or the configured task user
- **Typical Instances:** Variable and task-dependent
- **Start Timing:** At boot, logon, scheduled times, or event-triggered task activation

**Suspicious deviations / checks**
- Non-System32 path or image masquerading
- Task action loading content from user-writable, temporary, network, or administrative-share paths
- Hidden or recently modified tasks temporally associated with remote access or payload staging

**Legitimate exceptions**


**Evidence and limits**
- TaskScheduler Operational events, Security 4698 and 4702 where enabled, TaskCache registry data, task XML, task principal and action
- Process command line, session, token, parent, loaded modules, and child processes
- Filesystem timestamps and registry last-write times for task definitions
- taskhostw.exe activity does not prove a malicious task
- A task definition does not prove its trigger fired or action succeeded
- Task timestamps can be affected by updates, import, repair, and scheduler maintenance

## Normal-behaviour topics

### sessions_and_desktops

- **Topic:** sessions_and_desktops
- **Normal Behavior:** ['Boot establishes session 0 for services; interactive console, Fast User Switching, and RDP create or reconnect additional sessions', 'Per-session csrss.exe and winlogon.exe instances can be normal', 'Disconnected RDP sessions can retain processes after the network connection ends']
- **Observable Evidence:** ['Security 4624 logon types, 4778 and 4779 reconnect or disconnect events, Terminal Services channels, session IDs in memory, and process tokens', 'RDP client Default.rdp, Terminal Server Client registry keys, bitmap cache, mstsc.exe or rdpclip.exe memory, and network port 3389', 'Logon ID or GUID correlation across authentication and process events']
- **Cannot Prove:** ['A successful session event does not identify the human operator', 'An RDP client artifact does not prove that a connection completed', 'Absence of bitmap cache or retained processes does not exclude RDP use']
- **Legitimate Alternatives:** ['Help-desk support, server administration, jump hosts, virtual desktop infrastructure, and automated session brokers', 'Session reconnection after network interruption']
- **Sources:** ['MS-EVENT-4624', 'SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, pages 1-2', 'SANS Digital Forensic Poster, page 2']

### accounts_tokens_and_privileges

- **Topic:** accounts_tokens_and_privileges
- **Normal Behavior:** ['Processes inherit or receive access tokens containing user and group SIDs, integrity level, privileges, and logon-session identifiers', 'SYSTEM, LocalService, NetworkService, managed service accounts, domain accounts, and virtual service accounts have distinct normal uses', 'Privileged logons can generate event 4672 depending on account privileges and audit policy']
- **Observable Evidence:** ['4624, 4648, 4672, 4768, 4769, and 4776 events', 'Process token SIDs, integrity levels, privileges, group membership, logon IDs, service accounts, and scheduled-task principals', 'Local SAM, SECURITY, SYSTEM, domain-controller logs, and identity-provider telemetry where available']
- **Cannot Prove:** ['A privileged token does not prove privilege abuse', 'An account name does not establish the actual operator', 'Event 4648 can result from legitimate explicit credentials and does not alone prove credential theft']
- **Legitimate Alternatives:** ['RunAs, service logons, scheduled tasks, software deployment, backup, domain administration, and network drive access', 'Authentication fallback or application-specific credential use']
- **Sources:** ['MS-EVENT-4624', 'SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, page 2', 'SANS Digital Forensic Poster, page 2']

### services_and_drivers

- **Topic:** services_and_drivers
- **Normal Behavior:** ['The Service Control Manager starts boot, automatic, delayed, demand, and trigger-start services under configured accounts', 'Services can be executable programs, hosted DLLs, or drivers', 'Legitimate installers and management systems create and modify services']
- **Observable Evidence:** ['SYSTEM\\CurrentControlSet\\Services keys, service executable or DLL paths, start type, account, dependencies, and failure actions', 'Security 4697, System 7034-7045, process creation, driver-load telemetry, Prefetch, Amcache, Shimcache, and memory service mappings', 'File signatures, hashes, ACLs, creation times, and loaded-driver state']
- **Cannot Prove:** ['A service key does not prove successful start', 'A running service does not prove malicious intent', 'Event-log absence does not exclude service creation']
- **Legitimate Alternatives:** ['Operating-system updates, hardware drivers, monitoring, EDR, backup, remote management, and line-of-business software', 'Service repair, migration, or recovery']
- **Sources:** ['SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, pages 1-2', 'JPCERT-TOOL-SHEET-2026', 'FORENSICARTIFACTS-REPO']

### startup_and_autostart

- **Topic:** startup_and_autostart
- **Normal Behavior:** ['Windows and applications use services, scheduled tasks, Run keys, Startup folders, Winlogon components, shell extensions, browser extensions, and packaged-app registration for legitimate startup', 'Enterprise logon scripts and management agents can start programs at boot or user logon']
- **Observable Evidence:** ['Registry autostart locations, Startup folders, TaskCache and task XML, service keys, Winlogon shell and userinit values, WMI subscriptions, and Autoruns-style inventories', 'Registry last-write times, file timestamps, process creation, Prefetch, UserAssist, BAM or DAM, and application logs']
- **Cannot Prove:** ['Autostart presence does not prove execution in the investigated interval', 'A recent registry last-write does not identify the responsible process without corroboration', 'An unsigned startup item is not automatically malicious']
- **Legitimate Alternatives:** ['Updaters, synchronization clients, accessibility software, VPNs, security agents, hardware utilities, and enterprise scripts', 'Application repair or migration following an upgrade']
- **Sources:** ['SANS Digital Forensic Poster, pages 1-2', 'SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, page 2', 'FORENSICARTIFACTS-REPO', 'ERIC-ZIMMERMAN-DOCS']

### authentication

- **Topic:** authentication
- **Normal Behavior:** ['Interactive, network, batch, service, unlock, NewCredentials, cached-interactive, and RemoteInteractive logons produce different evidence', 'Kerberos, NTLM, Negotiate, cloud authentication, and local authentication can populate different fields', 'Authentication events must be related to sessions and processes using time-bounded Logon IDs or GUIDs']
- **Observable Evidence:** ['4624 logon type and account fields, 4648 explicit credentials, 4672 special privileges, 4768 and 4769 Kerberos activity, and 4776 NTLM validation', 'Domain-controller, endpoint, VPN, RDP, WinRM, SMB, identity-provider, and network telemetry', 'Source IP, workstation, authentication package, process, Logon ID, and Logon GUID when recorded']
- **Cannot Prove:** ['A 4624 event alone does not prove interactive attacker control', 'Missing IP, workstation, or GUID fields do not prove local authentication', 'Successful authentication does not prove subsequent command execution']
- **Legitimate Alternatives:** ['Mapped drives, service accounts, scheduled tasks, remote administration, single sign-on, proxy authentication, and credential delegation', 'Normal Kerberos renewals and service-ticket requests']
- **Sources:** ['MS-EVENT-4624', 'SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, page 2']

### registry

- **Topic:** registry
- **Normal Behavior:** ['Registry hives hold system, service, application, user, policy, device, and shell state', 'Last-write times apply to keys rather than individual values and are changed by many legitimate operations', 'Transaction logs and recovered deleted records may extend the visible state beyond the primary hive']
- **Observable Evidence:** ['SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, and UsrClass.dat with transaction logs', 'Key paths, values, last-write times, cell allocation state, service keys, Run keys, MountedDevices, MountPoints2, TaskCache, BAM or DAM, and application MRUs', 'Sysmon registry events where configured and process telemetry around changes']
- **Cannot Prove:** ['A key last-write time does not identify which value changed', 'Presence of a value does not prove it was consumed or executed', 'Recovered deleted cells can be stale or partially overwritten']
- **Legitimate Alternatives:** ['Updates, installers, group policy, application preferences, device attachment, user interaction, and endpoint management', 'Registry virtualization or redirection']
- **Sources:** ['SANS Digital Forensic Poster, pages 1-2', 'MS-SYSMON', 'FORENSICARTIFACTS-REPO', 'ERIC-ZIMMERMAN-DOCS']

### filesystem_and_ntfs

- **Topic:** filesystem_and_ntfs
- **Normal Behavior:** ['NTFS maintains multiple timestamp sets, allocation metadata, file-record identifiers, sequence numbers, journaling, and alternate data streams', 'Copy, rename, local move, cross-volume move, extraction, synchronization, and application-specific writes can produce different timestamp patterns', 'MFT and USN records can outlive a file but are finite and reusable']
- **Observable Evidence:** ['$MFT, $UsnJrnl, $LogFile, $STANDARD_INFORMATION, $FILE_NAME, reparse points, alternate data streams, ACLs, hashes, signatures, and file content', 'Prefetch referenced paths, LNK and Jump List target metadata, Amcache file identifiers, browser downloads, and application transfer logs', 'Volume serial numbers and file-record entry or sequence numbers']
- **Cannot Prove:** ['Timestamp patterns alone do not prove timestomping or attacker intent', 'File presence does not prove execution', 'A deleted-file record may not preserve complete content or the latest filename']
- **Legitimate Alternatives:** ['Backup and restore, archive extraction, cloud synchronization, antivirus quarantine, software deployment, and file migration', 'Application behavior that preserves or rewrites timestamps']
- **Sources:** ['SANS Digital Forensic Poster, page 1', 'SANS Eric Zimmerman Tools CheatSheet.pdf, pages 1-2', 'ERIC-ZIMMERMAN-DOCS']

### memory

- **Topic:** memory
- **Normal Behavior:** ['Processes can remain discoverable after exit while resources are deallocated', 'Loaded-module lists, handles, VADs, threads, tokens, sockets, drivers, and kernel structures provide different views of activity', 'Legitimate JIT runtimes, browsers, security tools, and packed commercial software can create executable private memory']
- **Observable Evidence:** ['Process list and scan cross-views, process trees, command lines, tokens, handles, DLL lists, VADs, thread start addresses, sockets, drivers, services, tasks, and extracted objects', 'Alternate sources including hiberfil.sys, pagefile.sys, swapfile.sys, and MEMORY.DMP', 'Acquisition hash, Windows build, symbols, plugin version, and plugin output']
- **Cannot Prove:** ['A clean memory result does not exclude acquisition evasion, rapidly changing protections, hidden objects, or activity that ended before capture', 'An executable private region is not automatically injected malware', 'Strings recovered from memory do not prove execution or ownership']
- **Legitimate Alternatives:** ['JIT compilation, application unpacking, antivirus emulation, browser sandboxes, graphics drivers, and diagnostic tools', 'Symbol mismatch, paging, partial dump type, or corrupted acquisition']
- **Sources:** ['SANS Memory Forensics Poster, pages 1-2', 'SANS_Memory_Forensics_CheatSheet_3.0.pdf, pages 1-2', 'VOLATILITY3-RELEASE', 'VOLATILITY3-DOCS']

### event_logging

- **Topic:** event_logging
- **Normal Behavior:** ['Event availability depends on audit policy, channel enablement, provider state, retention, forwarding, and product configuration', 'Security, System, Application, TaskScheduler, PowerShell, WMI-Activity, WinRM, Terminal Services, Defender, and Sysmon channels cover different activities', 'Sysmon records configured events but does not itself determine maliciousness']
- **Observable Evidence:** ['EVTX metadata, event record IDs, provider GUIDs, channel configuration, log size and retention, clear events, gaps, bookmarks, forwarded copies, and collector telemetry', 'Security 4624, 4648, 4672, 4688, 4697, 4698, 4702, 4768, 4769, 4776, 4778, 4779, 5140, and 5145 where enabled', 'System 7034-7045 and operational channels for tasks, WMI, PowerShell, WinRM, and Terminal Services']
- **Cannot Prove:** ['An absent event does not prove the behavior did not occur', 'A single event does not prove malicious intent or successful completion', 'Cleared or missing logs do not by themselves identify who caused the loss']
- **Legitimate Alternatives:** ['Normal rollover, policy changes, system repair, forwarding failures, provider crashes, and storage pressure', 'Administrative log clearing during approved maintenance']
- **Sources:** ['MS-SYSMON', 'MS-EVENT-4688', 'MS-EVENT-4624', 'SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, page 2', 'JPCERT-TOOL-SHEET-JP']

### security_architecture

- **Topic:** security_architecture
- **Normal Behavior:** ['Windows separates user and kernel mode and applies access tokens, integrity levels, ACLs, privileges, service isolation, session isolation, code signing, Protected Process Light, VBS, Credential Guard, and security products', 'Security controls vary by edition, hardware, role, policy, and build', 'EDR and antivirus commonly inject, inspect, open process handles, load drivers, and create extensive telemetry']
- **Observable Evidence:** ['Secure Boot, VBS and Credential Guard state, code-integrity logs, driver inventory, signer information, process protection level, token privileges, security-product services and drivers, Defender history, quarantine, and support logs', 'Memory structures, loaded modules, callback-bearing drivers, and security-control configuration', 'Policy and registry state correlated with boot and service events']
- **Cannot Prove:** ['A control reported as enabled does not prove it blocked every technique', 'A signed binary or driver is not necessarily benign', 'Absence of a detection does not establish absence of malicious activity']
- **Legitimate Alternatives:** ['Compatibility-driven exclusions, temporary troubleshooting, vendor drivers, virtualization software, anticheat, backup, and endpoint security', 'Unsupported hardware or editions that lack specific protections']
- **Sources:** ['SANS Hunt Evil Poster / SANS_DFPS_FOR508_v4.11_0624.pdf, page 1', 'SANS Memory Forensics Poster, pages 1-2', 'SANS_DFPS_Windows-Apps-v1.5_0624.pdf, page 2', 'MS-SYSMON']

