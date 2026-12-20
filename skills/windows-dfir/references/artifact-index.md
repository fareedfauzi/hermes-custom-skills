# Artifact Index (Phase 4E)

107 original artifacts plus 30 newly discovered/deduplicated candidates (137 total cards). Load one card, then the relevant Phase 4D tool card. Offline evidence is preferred. Presence, alert or IOC match is not proof of compromise.

## Manual-only routing preferences (Phase 4F.1)

Where the Phase 4A primary mapping is a `MANUAL_ONLY` tool, prefer the validated CLI/programmatic path below for automated processing; use the GUI manually only when visual/interactive inspection adds value. Manual recommendations are not completed analysis. Full list: `manual-only-tools.md`.

| Artifact | Manual-only tool(s) in prior mapping | Preferred CLI/programmatic path |
|---|---|---|
| $LogFile | Autopsy | The Sleuth Kit read-only; MFTECmd version-dependent |
| Volume Shadow Copies | Arsenal Image Mounter | The Sleuth Kit / read-only image parsing; OSFMount only with approval |
| UserAssist | Registry Explorer | RegRipper / RECmd |
| RecentDocs | Registry Explorer | RECmd / RegRipper |
| Registry hives (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT/UsrClass.dat) | Registry Explorer | RECmd / RegRipper / RLA |
| Registry transaction logs | Registry Explorer | RECmd / RLA |
| Scheduled task registrations | Registry Explorer / Task Scheduler files | EvtxECmd/Hayabusa TaskScheduler events; RECmd task cache |
| WMI persistence | WMI Explorer (live) | Manual offline WMI repository review; registry RECmd/RegRipper; no live WMI without approval |
| COM hijacking indicators | Registry Explorer | RECmd / RegRipper |
| Other persistence locations | Autoruns / PersistenceSniper | RECmd / RegRipper; Autoruns manual for live/cross-check |
| USB device history | USBDeview | RECmd / RegRipper (USBSTOR/USB/system hives) |
| Mounted volumes / drive mappings | Registry Explorer | RECmd / RegRipper |
| Network sessions/conversations | NetworkMiner / Wireshark | TShark |
| Transferred files/reassembly | NetworkMiner / Wireshark | TShark field extraction; manual/GUI for object export |
| Web server access logs | Zodiarc | TShark only if PCAP; manual log parsing otherwise |
| OneNote files | OneNoteAnalyzer | Manual GUI review; no verified CLI adapter |

## Browser

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Chrome history & downloads | [ART-ORIG-045](../artifacts/browser/chrome-history-and-downloads.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Chrome cookies | [ART-ORIG-046](../artifacts/browser/chrome-cookies.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Chrome cache | [ART-ORIG-047](../artifacts/browser/chrome-cache.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Chrome sessions | [ART-ORIG-048](../artifacts/browser/chrome-sessions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Chrome extensions | [ART-ORIG-049](../artifacts/browser/chrome-extensions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Chrome browser storage | [ART-ORIG-050](../artifacts/browser/chrome-browser-storage.md) | Hindsight / SQLECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge history & downloads | [ART-ORIG-051](../artifacts/browser/edge-history-and-downloads.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge cookies | [ART-ORIG-052](../artifacts/browser/edge-cookies.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge cache | [ART-ORIG-053](../artifacts/browser/edge-cache.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge sessions | [ART-ORIG-054](../artifacts/browser/edge-sessions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge extensions | [ART-ORIG-055](../artifacts/browser/edge-extensions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Edge browser storage | [ART-ORIG-056](../artifacts/browser/edge-browser-storage.md) | Hindsight / SQLECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox history & downloads | [ART-ORIG-057](../artifacts/browser/firefox-history-and-downloads.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox cookies | [ART-ORIG-058](../artifacts/browser/firefox-cookies.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox cache | [ART-ORIG-059](../artifacts/browser/firefox-cache.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox sessions | [ART-ORIG-060](../artifacts/browser/firefox-sessions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox extensions | [ART-ORIG-061](../artifacts/browser/firefox-extensions.md) | Hindsight | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firefox browser storage | [ART-ORIG-062](../artifacts/browser/firefox-browser-storage.md) | Hindsight / SQLECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |

## Cloud and Identity

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Microsoft 365 audit logs | [ART-ORIG-101](../artifacts/cloud-and-identity/microsoft-365-audit-logs.md) | Hawk / Microsoft-Extractor-Suite | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Microsoft Entra ID logs | [ART-ORIG-102](../artifacts/cloud-and-identity/microsoft-entra-id-logs.md) | Hawk / Microsoft-Extractor-Suite | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Azure activity logs | [ART-ORIG-103](../artifacts/cloud-and-identity/azure-activity-logs.md) | Microsoft-Extractor-Suite / Hawk | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| AWS CloudTrail | [ART-ORIG-104](../artifacts/cloud-and-identity/aws-cloudtrail.md) | Senrigan / Suzaku | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Cloud authentication activity | [ART-ORIG-105](../artifacts/cloud-and-identity/cloud-authentication-activity.md) | Suzaku / Hawk / MES | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Mailbox audit logs | [ART-ORIG-106](../artifacts/cloud-and-identity/mailbox-audit-logs.md) | Hawk / Microsoft-Extractor-Suite | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Cloud identity and access changes | [ART-ORIG-107](../artifacts/cloud-and-identity/cloud-identity-and-access-changes.md) | Hawk / MES / Suzaku | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |

## Email and Documents

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Email attachments | [ART-ORIG-091](../artifacts/email-and-documents/email-attachments.md) | oletools / ExifTool | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Email headers | [ART-ORIG-092](../artifacts/email-and-documents/email-headers.md) | email-security skill (method) + manual | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| OLE documents | [ART-ORIG-093](../artifacts/email-and-documents/ole-documents.md) | oledump (stream inventory; Phase 5C.2 processing-validated) / olevba | PHASE5C2_PROCESSING_VALIDATED_STREAM_INVENTORY |
| OOXML documents | [ART-ORIG-094](../artifacts/email-and-documents/ooxml-documents.md) | oletools (olevba etc.) | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| PDF files | [ART-ORIG-095](../artifacts/email-and-documents/pdf-files.md) | PDFiD / pdf-parser | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| OneNote files | [ART-ORIG-096](../artifacts/email-and-documents/onenote-files.md) | OneNoteAnalyzer | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Embedded objects | [ART-ORIG-097](../artifacts/email-and-documents/embedded-objects.md) | oletools / oledump | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Document metadata | [ART-ORIG-098](../artifacts/email-and-documents/document-metadata.md) | ExifTool | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Suspicious macros | [ART-ORIG-099](../artifacts/email-and-documents/suspicious-macros.md) | olevba / oledump | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Embedded scripts | [ART-ORIG-100](../artifacts/email-and-documents/embedded-scripts.md) | oledump / manual | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |

## Execution

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Prefetch | [ART-ORIG-011](../artifacts/execution/prefetch.md) | PECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Amcache | [ART-ORIG-012](../artifacts/execution/amcache.md) | AmcacheParser | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Shimcache / AppCompatCache | [ART-ORIG-013](../artifacts/execution/shimcache-appcompatcache.md) | AppCompatCacheParser | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| UserAssist | [ART-ORIG-014](../artifacts/execution/userassist.md) | Registry Explorer / RegRipper | NEEDS_MANUAL_GUI+NEEDS_COMMAND_DOCUMENTATION |
| BAM / DAM | [ART-ORIG-015](../artifacts/execution/bam-dam.md) | RECmd / RegRipper | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| SRUM | [ART-ORIG-016](../artifacts/execution/srum.md) | SrumECmd (Phase 5C.2 processing-validated) / srum-dump | PHASE5C2_PROCESSING_VALIDATED |
| Jump Lists | [ART-ORIG-017](../artifacts/execution/jump-lists.md) | JLECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| LNK files | [ART-ORIG-018](../artifacts/execution/lnk-files.md) | LECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| RecentDocs | [ART-ORIG-019](../artifacts/execution/recentdocs.md) | RECmd / Registry Explorer | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| MUICache | [ART-ORIG-020](../artifacts/execution/muicache.md) | RegRipper / RECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| PCA (Program Compatibility Assistant) artifacts | [ART-ORIG-021](../artifacts/execution/pca-program-compatibility-assistant-artifacts.md) | RECmd / RegRipper | UNKNOWN |

## Filesystem

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| $MFT | [ART-ORIG-001](../artifacts/filesystem/dollar-mft.md) | MFTECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| $UsnJrnl | [ART-ORIG-002](../artifacts/filesystem/dollar-usnjrnl.md) | MFTECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| $LogFile | [ART-ORIG-003](../artifacts/filesystem/dollar-logfile.md) | Autopsy / The Sleuth Kit | NEEDS_MANUAL_GUI / UNKNOWN |
| NTFS timestamps / $STANDARD_INFORMATION vs $FILE_NAME | [ART-ORIG-004](../artifacts/filesystem/ntfs-timestamps-dollar-standard-information-vs-dollar-file-name.md) | MFTECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Alternate Data Streams (ADS) | [ART-ORIG-005](../artifacts/filesystem/alternate-data-streams-ads.md) | The Sleuth Kit (fls/icat) | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Recycle Bin ($I/$R) | [ART-ORIG-006](../artifacts/filesystem/recycle-bin-dollar-i-dollar-r.md) | RBCmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Volume Shadow Copies | [ART-ORIG-007](../artifacts/filesystem/volume-shadow-copies.md) | Arsenal Image Mounter / OSFMount (mount) | NEEDS_ELEVATION+NEEDS_MANUAL_GUI |
| Deleted files / file carving | [ART-ORIG-008](../artifacts/filesystem/deleted-files-file-carving.md) | PhotoRec / TSK | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| File metadata | [ART-ORIG-009](../artifacts/filesystem/file-metadata.md) | ExifTool / MFTECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| File hashes | [ART-ORIG-010](../artifacts/filesystem/file-hashes.md) | hashdeep / Get-FileHash | READY_FOR_AUTOMATION |

## Memory

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Process information & trees | [ART-ORIG-070](../artifacts/memory/process-information-and-trees.md) | MemProcFS + Volatility 3 | PROCESSING_VALIDATED (Phase 5C.2) |
| Command lines | [ART-ORIG-071](../artifacts/memory/command-lines.md) | MemProcFS + Volatility 3 | PROCESSING_VALIDATED (Phase 5C.2) |
| Loaded modules | [ART-ORIG-072](../artifacts/memory/loaded-modules.md) | MemProcFS + Volatility 3 | PROCESSING_VALIDATED (Phase 5C.2) |
| Network connections | [ART-ORIG-073](../artifacts/memory/network-connections.md) | MemProcFS + Volatility 3 | PROCESSING_VALIDATED (Phase 5C.2) |
| Handles | [ART-ORIG-074](../artifacts/memory/handles.md) | MemProcFS + Volatility 3 | PROCESSING_VALIDATED (Phase 5C.2) |
| Registry in memory | [ART-ORIG-075](../artifacts/memory/registry-in-memory.md) | Volatility 3 (`windows.registry.hivelist`) | PROCESSING_VALIDATED (Phase 5C.2; hivelist) |
| Injected memory regions | [ART-ORIG-076](../artifacts/memory/injected-memory-regions.md) | Volatility 3 (`windows.malfind` / `windows.vadinfo`) | PROCESSING_VALIDATED (Phase 5C.2; bounded PID) |
| Suspicious executable memory | [ART-ORIG-077](../artifacts/memory/suspicious-executable-memory.md) | Volatility 3 (`windows.malfind` / `windows.vadinfo`) | PROCESSING_VALIDATED (Phase 5C.2; bounded PID) |
| Extracted/dumped files | [ART-ORIG-078](../artifacts/memory/extracted-dumped-files.md) | MemProcFS / PE-sieve | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Memory-resident malware indicators | [ART-ORIG-079](../artifacts/memory/memory-resident-malware-indicators.md) | MemProcFS `findevil` + Volatility 3 bounded `malfind` | PROCESSING_VALIDATED (Phase 5C.2) |

## Network

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| PCAP/PCAPNG parsing | [ART-ORIG-080](../artifacts/network/pcap-pcapng-parsing.md) | TShark | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| DNS analysis | [ART-ORIG-081](../artifacts/network/dns-analysis.md) | TShark | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| HTTP analysis | [ART-ORIG-082](../artifacts/network/http-analysis.md) | TShark | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| TLS metadata | [ART-ORIG-083](../artifacts/network/tls-metadata.md) | TShark | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| SMB sessions | [ART-ORIG-084](../artifacts/network/smb-sessions.md) | TShark | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| RDP sessions | [ART-ORIG-085](../artifacts/network/rdp-sessions.md) | TShark / EVTX | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Network sessions/conversations | [ART-ORIG-086](../artifacts/network/network-sessions-conversations.md) | TShark / NetworkMiner | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Transferred files/reassembly | [ART-ORIG-087](../artifacts/network/transferred-files-reassembly.md) | TShark / NetworkMiner | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Web server access logs | [ART-ORIG-088](../artifacts/network/web-server-access-logs.md) | Zodiarc | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Firewall logs | [ART-ORIG-089](../artifacts/network/firewall-logs.md) | UNKNOWN | UNKNOWN |
| Proxy logs | [ART-ORIG-090](../artifacts/network/proxy-logs.md) | UNKNOWN | UNKNOWN |

## Registry

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Registry hives (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT/UsrClass.dat) | [ART-ORIG-022](../artifacts/registry/registry-hives-system-software-sam-security-ntuser-dat-usrclass-dat.md) | RECmd / Registry Explorer | NEEDS_COMMAND_DOCUMENTATION |
| Registry transaction logs | [ART-ORIG-023](../artifacts/registry/registry-transaction-logs.md) | Registry Explorer | NEEDS_MANUAL_GUI |
| Run / RunOnce keys | [ART-ORIG-024](../artifacts/registry/run-runonce-keys.md) | RECmd / RegRipper | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Services | [ART-ORIG-025](../artifacts/registry/services.md) | RECmd / RegRipper | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Scheduled task registrations | [ART-ORIG-026](../artifacts/registry/scheduled-task-registrations.md) | Registry Explorer / Task Scheduler files | NEEDS_MANUAL_GUI / UNKNOWN |
| WMI persistence | [ART-ORIG-027](../artifacts/registry/wmi-persistence.md) | WMI Explorer (live) | NEEDS_MANUAL_GUI |
| COM hijacking indicators | [ART-ORIG-028](../artifacts/registry/com-hijacking-indicators.md) | Registry Explorer / RECmd | NEEDS_COMMAND_DOCUMENTATION |
| Other persistence locations | [ART-ORIG-029](../artifacts/registry/other-persistence-locations.md) | PersistenceSniper / Autorunsc | NEEDS_COMMAND_DOCUMENTATION |

## User Activity

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| ShellBags | [ART-ORIG-063](../artifacts/user-activity/shellbags.md) | SBECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| USB device history | [ART-ORIG-064](../artifacts/user-activity/usb-device-history.md) | USBDeview / RECmd | NEEDS_COMMAND_DOCUMENTATION |
| Network connections (system-wide) | [ART-ORIG-065](../artifacts/user-activity/network-connections-system-wide.md) | TShark? / PowerShell netstat live | NEEDS_COMMAND_DOCUMENTATION |
| Mounted volumes / drive mappings | [ART-ORIG-066](../artifacts/user-activity/mounted-volumes-drive-mappings.md) | Registry Explorer / RECmd | NEEDS_COMMAND_DOCUMENTATION |
| Recent files | [ART-ORIG-067](../artifacts/user-activity/recent-files.md) | LECmd / JLECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Windows Search database | [ART-ORIG-068](../artifacts/user-activity/windows-search-database.md) | ESEDatabaseView manual; WxTCmd is for ActivitiesCache.db (Windows Timeline) only | NEEDS_MANUAL_GUI (Windows.edb); TIMELINE_ACTIVITESCACHE_PROCESSING_VALIDATED (Phase 5C.2) |
| Clipboard-related artifacts | [ART-ORIG-069](../artifacts/user-activity/clipboard-related-artifacts.md) | UNKNOWN | UNKNOWN |

## Windows Event Logs

| Artifact | Knowledge card | Primary tool | Readiness |
|---|---|---|---|
| Security EVTX channel | [ART-ORIG-030](../artifacts/windows-event-logs/security-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| System EVTX channel | [ART-ORIG-031](../artifacts/windows-event-logs/system-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Application EVTX channel | [ART-ORIG-032](../artifacts/windows-event-logs/application-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Sysmon EVTX channel | [ART-ORIG-033](../artifacts/windows-event-logs/sysmon-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| PowerShell EVTX channel | [ART-ORIG-034](../artifacts/windows-event-logs/powershell-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Windows Defender EVTX channel | [ART-ORIG-035](../artifacts/windows-event-logs/windows-defender-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Task Scheduler EVTX channel | [ART-ORIG-036](../artifacts/windows-event-logs/task-scheduler-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| WMI Activity EVTX channel | [ART-ORIG-037](../artifacts/windows-event-logs/wmi-activity-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Terminal Services EVTX channel | [ART-ORIG-038](../artifacts/windows-event-logs/terminal-services-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| RDP EVTX channel | [ART-ORIG-039](../artifacts/windows-event-logs/rdp-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| Windows Firewall EVTX channel | [ART-ORIG-040](../artifacts/windows-event-logs/windows-firewall-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| SMB EVTX channel | [ART-ORIG-041](../artifacts/windows-event-logs/smb-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| WinRM EVTX channel | [ART-ORIG-042](../artifacts/windows-event-logs/winrm-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| BITS EVTX channel | [ART-ORIG-043](../artifacts/windows-event-logs/bits-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |
| DNS Client EVTX channel | [ART-ORIG-044](../artifacts/windows-event-logs/dns-client-evtx-channel.md) | EvtxECmd | NEEDS_COMMAND_DOCUMENTATION+NEEDS_OUTPUT_PARSER |

## New Phase 4E artifact candidates

| Artifact | Category | Knowledge card | Source / duplicate assessment |
|---|---|---|---|
| RDP bitmap cache | Remote access | [ART-NEW-001](../artifacts/additional/applications/rdp-bitmap-cache.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Low; current index has RDP EVTX but not bitmap-cache files. |
| Default.rdp and per-user RDP client configuration | Remote access | [ART-NEW-002](../artifacts/additional/applications/default-rdp-and-per-user-rdp-client-configuration.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Low; not separately represented in the existing index. |
| Windows User Access Logging (UAL) | Server activity | [ART-NEW-003](../artifacts/additional/server-activity/windows-user-access-logging-ual.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Low; absent from the existing artifact index. |
| PSReadLine command history | PowerShell and execution | [ART-NEW-004](../artifacts/additional/powershell-and-execution/psreadline-command-history.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Low; PowerShell EVTX exists in the index but command-history files do not. |
| PowerShell execution-policy state | PowerShell and execution | [ART-NEW-005](../artifacts/additional/powershell-and-execution/powershell-execution-policy-state.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Medium; broadly overlaps registry/persistence analysis but is not named in the index. |
| Offline WMI repository | WMI | [ART-NEW-006](../artifacts/additional/wmi/offline-wmi-repository.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Medium; existing WMI-persistence entry mentions a repository generically but lacks this explicit path and remote-execution use. |
| PsExec-specific traces | Remote execution | [ART-NEW-007](../artifacts/additional/remote-execution/psexec-specific-traces.md) | SANS_DFPS_FOR508_v4.11_0624.pdf; Medium; overlaps generic services/registry/Prefetch artifacts but is a distinct technique bundle. |
| SQLite WAL and rollback-journal sidecars | Application databases | [ART-NEW-008](../artifacts/additional/application-databases/sqlite-wal-and-rollback-journal-sidecars.md) | SANS_DFIR_Cheat_Sheet_Booklet_v2.pdf; Low; not represented in the existing index. |
| Alternate Windows memory sources | Memory | [ART-NEW-009](../artifacts/additional/memory/alternate-windows-memory-sources.md) | SANS_Memory_Forensics_CheatSheet_3.0.pdf; Medium; current memory entries assume a memory dump but do not enumerate these source artifacts. |
| Microsoft Defender DetectionHistory | Security product telemetry | [ART-NEW-010](../artifacts/additional/security-product-telemetry/microsoft-defender-detectionhistory.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; existing index has Defender EVTX but not DetectionHistory files. |
| Microsoft Defender quarantine and support logs | Security product telemetry | [ART-NEW-011](../artifacts/additional/security-product-telemetry/microsoft-defender-quarantine-and-support-logs.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; not represented beyond the generic Defender EVTX channel. |
| AnyDesk traces and chat | Remote access applications | [ART-NEW-012](../artifacts/additional/remote-access-applications/anydesk-traces-and-chat.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; third-party remote-access application artifacts are absent from the index. |
| TeamViewer connection and application logs | Remote access applications | [ART-NEW-013](../artifacts/additional/remote-access-applications/teamviewer-connection-and-application-logs.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| WinSCP configuration | File transfer applications | [ART-NEW-014](../artifacts/additional/file-transfer-applications/winscp-configuration.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| FileZilla profile artifacts | File transfer applications | [ART-NEW-015](../artifacts/additional/file-transfer-applications/filezilla-profile-artifacts.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| TeraCopy activity artifacts | File transfer applications | [ART-NEW-016](../artifacts/additional/file-transfer-applications/teracopy-activity-artifacts.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Signal Desktop database and attachments | Communications applications | [ART-NEW-017](../artifacts/additional/communications-applications/signal-desktop-database-and-attachments.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Discord Desktop cache and LevelDB | Communications applications | [ART-NEW-018](../artifacts/additional/communications-applications/discord-desktop-cache-and-leveldb.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Telegram Desktop data and download folder | Communications applications | [ART-NEW-019](../artifacts/additional/communications-applications/telegram-desktop-data-and-download-folder.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Microsoft Teams desktop stores | Communications applications | [ART-NEW-020](../artifacts/additional/communications-applications/microsoft-teams-desktop-stores.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; paths vary sharply between classic and new Teams. |
| Slack Desktop stores | Communications applications | [ART-NEW-021](../artifacts/additional/communications-applications/slack-desktop-stores.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Thunderbird profile evidence set | Email applications | [ART-NEW-022](../artifacts/additional/email-applications/thunderbird-profile-evidence-set.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; existing index covers generic email attachments/headers, not client profile stores. |
| Zoom client logs, data, and recordings | Communications applications | [ART-NEW-023](../artifacts/additional/communications-applications/zoom-client-logs-data-and-recordings.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| qBittorrent logs and backup state | P2P applications | [ART-NEW-024](../artifacts/additional/p2p-applications/qbittorrent-logs-and-backup-state.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Dropbox client metadata databases | Cloud storage clients | [ART-NEW-025](../artifacts/additional/applications/dropbox-client-metadata-databases.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low; cloud audit logs exist in the index, endpoint cloud-client state does not. |
| OneDrive client logs and settings | Cloud storage clients | [ART-NEW-026](../artifacts/additional/applications/onedrive-client-logs-and-settings.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Google Drive for desktop / DriveFS state | Cloud storage clients | [ART-NEW-027](../artifacts/additional/applications/google-drive-for-desktop-drivefs-state.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Low. |
| Brave and Opera browser profile artifacts | Browser | [ART-NEW-028](../artifacts/additional/browser/brave-and-opera-browser-profile-artifacts.md) | SANS_DFPS_Windows-Apps-v1.5_0624.pdf; Medium; overlaps generic Chromium artifact types but adds distinct application locations. |
| Zeek network metadata logs | Network | [ART-NEW-029](../artifacts/additional/network/zeek-network-metadata-logs.md) | SANS_DFPS-FOR572_v1.13_09-23.pdf; Medium; existing network entries are protocol-level but do not name Zeek log artifacts. |
| PassiveDNS query/response logs | Network | [ART-NEW-030](../artifacts/additional/network/passivedns-query-response-logs.md) | SANS_DFPS-FOR572_v1.13_09-23.pdf; Medium; overlaps DNS analysis but is a distinct retained log source. |


## Phase 5E correlation routing addendum

All 137 artifact cards remain valid. The Phase 5E correlation registry (`scripts/intelligence/rules.py`, `windows-dfir-phase5e-correlation-rules.json`) maps supported artifacts to evidence-backed rules: process execution artifacts (4688/Sysmon 1, Prefetch, Amcache, Shimcache, BAM/DAM, UserAssist, SRUM, PowerShell, memory), persistence (services, tasks, Run keys, startup, WMI, Winlogon, IFEO, AppInit, COM, browser extensions), filesystem activity (MFT, USN, Recycle Bin, LNK, Jump Lists, ShellBags), authentication/account events, network artifacts, memory/compromise assessment, browser downloads and cross-host remote activity. Artifacts with no validated correlation rule remain explicit gaps/lead-only; no new parser or adapter claims were added in Phase 5E.
