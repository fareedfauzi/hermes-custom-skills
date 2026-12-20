# Tool Index (Phase 4D — linked to tool reference cards)

**Source of truth:** `D:\DFIR-Tools\TOOL-INVENTORY.json` (108 entries). Every inventory entry now has an individual card under `references/tools/<category>/<Tool>.md`. This index is for selection/readiness and card lookup; load a card only when needed for the chosen tool.

**Primary readiness counts (Phase 4A, unchanged):** 67 READY_FOR_AUTOMATION · 25 NEEDS_MANUAL_GUI · 4 NEEDS_DEPENDENCY_RESOLUTION · 1 NEEDS_COMMAND_DOCUMENTATION · 1 STAGED_ONLY · 1 UNKNOWN · 1 DUPLICATE · 1 DEFERRED · 7 EXCLUDED.

**Phase 4F.1 execution classification (effective):** 66 automation candidates · **27 MANUAL_ONLY** (25 formerly GUI + FTK Imager + Arsenal Image Mounter) · 4 dependency-blocked · 7 excluded · 1 staged · 1 unknown · 1 duplicate · 1 deferred. Manual-only tools are rejected by the automated runner; see `references/manual-only-tools.md` for alternatives and guidance.

**Verification labels:** synthetic-validated = synthetic-processing-validated on synthetic files; invocation-verified = installed help/version captured; path/version-verified = binary metadata checked (GUI/not launched); source-inspected = script parameters read from source; dependency-blocked/excluded/deferred/staged = not operational as noted; documented-only = workflow/container status from reports; module-path-verified = PowerShell module files present, no cmdlet run. Full probe evidence in `windows-dfir-tool-validation-matrix.json` under `/root/dfir-audit/`.

**Integration:** artifact→tool mapping in `references/artifact-index.md`; overlap/selection criteria and case output/provenance rules in `references/tool-selection.md`; case outputs/provenance via `dfir_case.py` (`references/case-management.md`).

## 01-Evidence-Collection-and-Triage

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| DFIR ORC | v10.4.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/01-Evidence-Collection-and-Triage/DFIR-ORC.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\DFIR-ORC\DFIR-ORC_x64.exe` |
| DumpIt | UNKNOWN | CMD | EXCLUDED_BY_USER | excluded | [card](tools/01-Evidence-Collection-and-Triage/DumpIt.md) | `UNKNOWN` |
| FTK Imager | 4.7.1.2 | CMD/GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/01-Evidence-Collection-and-Triage/FTK-Imager.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\FTK Imager\FTK Imager.exe` |
| Inquisitor | UNKNOWN | CMD | READY_FOR_AUTOMATION | source-inspected | [card](tools/01-Evidence-Collection-and-Triage/Inquisitor.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\inquisitor.ps1` |
| KAPE | 1.3.0.2 | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/01-Evidence-Collection-and-Triage/KAPE.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE\kape.exe; gkape.exe` |
| Magnet RAM Capture | 1.2.0 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/01-Evidence-Collection-and-Triage/Magnet-RAM-Capture.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\MRCv120.exe` |
| Magnet RESPONSE | UNKNOWN | CMD | EXCLUDED_BY_USER | excluded | [card](tools/01-Evidence-Collection-and-Triage/Magnet-RESPONSE.md) | `UNKNOWN` |
| SysinternalsSuite | bundled suite | CMD/GUI | READY_FOR_AUTOMATION | path/status-verified | [card](tools/01-Evidence-Collection-and-Triage/SysinternalsSuite.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite` |
| Triager | 0.0.3 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/01-Evidence-Collection-and-Triage/Triager.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe` |
| Velociraptor | 0.77.4 | CMD/WEB GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/01-Evidence-Collection-and-Triage/Velociraptor.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe` |
| WinPmem | 1.6.2 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/01-Evidence-Collection-and-Triage/WinPmem.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe` |

## 02-Disk-Forensics

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| Arsenal Image Mounter | 3.10.257 | CMD/GUI | MANUAL_ONLY | invocation-verified; manual-only | [card](tools/02-Disk-Forensics/Arsenal-Image-Mounter.md) | `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter\ArsenalImageMounter.exe; aim_cli.exe` |
| Autopsy | 4.22.1 (also 4.21.0 installed) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/02-Disk-Forensics/Autopsy.md) | `C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe` |
| bulk_extractor | 2.2.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/02-Disk-Forensics/bulk_extractor.md) | `D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe` |
| HxD | 2.5 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/02-Disk-Forensics/HxD.md) | `C:\Program Files\HxD\HxD.exe` |
| OSFMount | 3.3.1000.0 | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/02-Disk-Forensics/OSFMount.md) | `C:\Program Files\OSFMount\OSFMount.exe (GUI); C:\Program Files\OSFMount\OSFMount.com (CLI)` |
| PhotoRec | bundled (Autopsy 4.22.1) | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/02-Disk-Forensics/PhotoRec.md) | `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\photorec_win.exe` |
| TestDisk | bundled (Autopsy 4.22.1) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/02-Disk-Forensics/TestDisk.md) | `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\testdisk_win.exe` |
| The Sleuth Kit | 4.15.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/02-Disk-Forensics/The-Sleuth-Kit.md) | `D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe` |

## 03-Memory-Analysis

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| MemProcFS | 5.18.1.240 | CMD/Virtual Filesystem | READY_FOR_AUTOMATION | PROCESSING_VALIDATED (Phase 5C.1 offline pythonexec export) | [card](tools/03-Memory-Analysis/MemProcFS.md) | `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe` |
| MemProcFS-Analyzer | 1.3.0 | CMD | READY_FOR_AUTOMATION | source-inspected | [card](tools/03-Memory-Analysis/MemProcFS-Analyzer.md) | `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS-Analyzer\MemProcFS-Analyzer.ps1` |
| Strings | Sysinternals (bundled); GNU binutils (msys64) | CMD | READY_FOR_AUTOMATION | synthetic-validated | [card](tools/03-Memory-Analysis/Strings.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe` |
| Volatility 3 | 2.26.2 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/03-Memory-Analysis/Volatility-3.md) | `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe` |
| Volatility Workbench | 3.0.1006.0 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/03-Memory-Analysis/Volatility-Workbench.md) | `D:\DFIR-Tools\03-Memory-Analysis\VolatilityWorkbench\VolatilityWorkbench.exe; vol.exe` |

## 04-Windows-Forensic-Artifact-Analysis

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| AmcacheParser | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/AmcacheParser.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe` |
| AppCompatCacheParser | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/AppCompatCacheParser.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AppCompatCacheParser.exe` |
| AppCompatProcessor | master (2026-12-15) | CMD | NEEDS_DEPENDENCY_RESOLUTION | dependency-blocked | [card](tools/04-Windows-Forensic-Artifact-Analysis/AppCompatProcessor.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\AppCompatProcessor\AppCompatProcessor.py` |
| bmc-tools | 3.05 (script 2026-08-04) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/bmc-tools.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py` |
| BrowsingHistoryView | 2.62 | CMD/GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/BrowsingHistoryView.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\BrowsingHistoryView\BrowsingHistoryView.exe` |
| DB Browser for SQLite | 3.13.1 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/DB-Browser-for-SQLite.md) | `C:\Program Files\DB Browser for SQLite\DB Browser for SQLite.exe` |
| Dissect | dissect.cstruct 3.14 | CMD/Python Library | UNKNOWN | dependency-blocked | [card](tools/04-Windows-Forensic-Artifact-Analysis/Dissect.md) | `Python package dissect.cstruct (no dissect CLI found)` |
| ESEDatabaseView | bundled | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/ESEDatabaseView.md) | `C:\Program Files\Autopsy-4.22.1\autopsy\ESEDatabaseView\ESEDatabaseView.exe` |
| Hindsight | v2026.11 | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/Hindsight.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe; D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight_gui.exe` |
| JLECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/JLECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe` |
| Juntei | 1.3.1 | CMD | READY_FOR_AUTOMATION | PROCESSING_VALIDATED (Phase 5C.1 browser/prefetch/persistence) | [card](tools/04-Windows-Forensic-Artifact-Analysis/Juntei.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe` |
| LECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/LECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\LECmd.exe` |
| MFTECmd | 1.2.2.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/MFTECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe` |
| OneNoteAnalyzer | UNKNOWN | GUI/CLI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/OneNoteAnalyzer.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\OneNoteAnalyzer.lnk` |
| PECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/PECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe` |
| RBCmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/RBCmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RBCmd.exe` |
| RECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/RECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RECmd\RECmd.exe` |
| Registry Explorer | bundled (2023 suite) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/Registry-Explorer.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RegistryExplorer\RegistryExplorer.exe` |
| RegRipper | 3.0 (master, 2024 build) | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/RegRipper.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rr.exe; rip.exe; rr.pl; rip.pl` |
| RLA | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/RLA.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\rla.exe` |
| SBECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/SBECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SBECmd.exe` |
| ShellBags Explorer | bundled (2023 suite) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/ShellBags-Explorer.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\ShellBagsExplorer\ShellBagsExplorer.exe` |
| SQLECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | PROCESSING_VALIDATED (Phase 5C.1 with Maps_Clean + benign History fixture) | [card](tools/04-Windows-Forensic-Artifact-Analysis/SQLECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe` |
| SrumECmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/SrumECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe` |
| Thumbcache Viewer | bundled | CMD/GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/Thumbcache-Viewer.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\thumbcache_viewer_64\thumbcache_viewer.exe` |
| USBDeview | 3.10 | CMD/GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/04-Windows-Forensic-Artifact-Analysis/USBDeview.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\USBDeview\USBDeview.exe` |
| WxTCmd | bundled (2023 suite) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/04-Windows-Forensic-Artifact-Analysis/WxTCmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe` |

## 05-Windows-Event-Log-Analysis

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| APT-Hunter | V4.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/05-Windows-Event-Log-Analysis/APT-Hunter.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe` |
| Chainsaw | 2.18.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/05-Windows-Event-Log-Analysis/Chainsaw.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe` |
| Event Log Explorer | 5.1 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/05-Windows-Event-Log-Analysis/Event-Log-Explorer.md) | `C:\Program Files (x86)\Event Log Explorer\elex.exe` |
| EvtxECmd | 1.5.0.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/05-Windows-Event-Log-Analysis/EvtxECmd.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\EvtxECmd\EvtxECmd.exe` |
| FullEventLogView | 1.81 | CMD/GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/05-Windows-Event-Log-Analysis/FullEventLogView.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\FullEventLogView\FullEventLogView.exe` |
| Hayabusa | 3.10.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/05-Windows-Event-Log-Analysis/Hayabusa.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe` |
| Takajo | 2.17.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/05-Windows-Event-Log-Analysis/Takajo.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe` |
| WELA | 3.1.0 | CMD | EXCLUDED_BY_USER | historical card; USER_EXCLUDED Phase 5C — not manual, not active | [card](tools/05-Windows-Event-Log-Analysis/WELA.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\WELA\WELA.ps1` (retained, inactive) |
| Zircolite | 4.11.0 | CMD | READY_FOR_AUTOMATION (PROCESSING_VALIDATED Phase 5C) | direct raw EVTX adapter + fixture-validated CSV parser | [card](tools/05-Windows-Event-Log-Analysis/Zircolite.md) | `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe` |

## 06-Persistence

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| Autoruns | Sysinternals (bundled) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/06-Persistence/Autoruns.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\Autoruns64.exe` |
| Autorunsc | Sysinternals (bundled) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/06-Persistence/Autorunsc.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\autorunsc64.exe` |
| PersistenceSniper | 1.17.1 (PowerShell module); folder copy PersistenceSniper-main | PowerShell | READY_FOR_AUTOMATION | source-inspected | [card](tools/06-Persistence/PersistenceSniper.md) | `D:\DFIR-Tools\06-Persistence\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psm1` |
| Registry Hunter | v0.7.5 (exe); repo main 2026-12-15 | CMD (standalone) / Velociraptor artifact (expected) | STAGED_ONLY | invocation-verified | [card](tools/06-Persistence/Registry-Hunter.md) | `D:\DFIR-Tools\06-Persistence\Registry-Hunter\reg_hunter.exe` |
| WMI Explorer | 2.0.0.2 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/06-Persistence/WMI-Explorer.md) | `D:\DFIR-Tools\06-Persistence\WMI-Explorer\WmiExplorer.exe` |

## 07-Forensic-Timeline-Analysis

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| IRFlow Timeline Windows | 1.0.16 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/07-Forensic-Timeline-Analysis/IRFlow-Timeline-Windows.md) | `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\IRFlow-Timeline-Windows\IRFlow Timeline.exe` |
| Plaso / log2timeline | bundled 2018 build (plaso-20180818-amd64) | CMD | READY_FOR_AUTOMATION | PROCESSING_VALIDATED (storage) + psort JSONL phase validated Phase 5C.1 | [card](tools/07-Forensic-Timeline-Analysis/Plaso-log2timeline.md) | `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe; psort.exe` |
| srum-dump | bundled script/exe | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/07-Forensic-Timeline-Analysis/srum-dump.md) | `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump\srum_dump.exe; srum_dump.py` |
| Timeline Explorer | bundled in Zimmerman suite | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/07-Forensic-Timeline-Analysis/Timeline-Explorer.md) | `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\TimelineExplorer\TimelineExplorer.exe` |

## 08-Compromise-Assessment

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| HollowsHunter | 0.4.1.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/08-Compromise-Assessment/HollowsHunter.md) | `D:\DFIR-Tools\08-Compromise-Assessment\HollowsHunter\hollows_hunter.exe` |
| Loki | 0.51.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/08-Compromise-Assessment/Loki.md) | `D:\DFIR-Tools\08-Compromise-Assessment\Loki\loki.exe` |
| Moneta | 1.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/08-Compromise-Assessment/Moneta.md) | `D:\DFIR-Tools\08-Compromise-Assessment\Moneta\Moneta64.exe` |
| PE-sieve | 0.4.1.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/08-Compromise-Assessment/PE-sieve.md) | `D:\DFIR-Tools\08-Compromise-Assessment\PE-sieve\pe-sieve.exe` |
| Process Explorer | Sysinternals (bundled) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/08-Compromise-Assessment/Process-Explorer.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\procexp64.exe` |
| Process Monitor | Sysinternals (bundled) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/08-Compromise-Assessment/Process-Monitor.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\Procmon64.exe` |
| TCPView | Sysinternals (bundled) | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/08-Compromise-Assessment/TCPView.md) | `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\tcpview64.exe` |
| THOR Lite | 10.7.17 (Lite pack); full THOR 10.7.17 also present | CMD | DUPLICATE | path/version-verified | [card](tools/08-Compromise-Assessment/THOR-Lite.md) | `D:\DFIR-Tools\08-Compromise-Assessment\THOR\Windows\Windows THOR APT Scanner 10.7.17\thor64.exe (full); ...\thor10.7lite-win-pack\thor64-lite.exe (Lite)` |
| YARA | yara-python 4.5.4 / plyara 2.2.8 / yarac64.exe (Autopsy) | CMD | NEEDS_DEPENDENCY_RESOLUTION | invocation-verified | [card](tools/08-Compromise-Assessment/YARA.md) | `yara-python library; yarac64.exe` |
| YARA-X | 1.22.1 | CMD | NEEDS_DEPENDENCY_RESOLUTION | invocation-verified | [card](tools/08-Compromise-Assessment/YARA-X.md) | `yara-x Python package` |

## 09-Linux-Forensics

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| AVML | UNKNOWN | CMD/Linux | EXCLUDED_BY_USER | excluded | [card](tools/09-Linux-Forensics/AVML.md) | `UNKNOWN` |
| Iwatobi | 1.0.0 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/09-Linux-Forensics/Iwatobi.md) | `D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe` |
| LiME | UNKNOWN | CMD/Linux | EXCLUDED_BY_USER | excluded | [card](tools/09-Linux-Forensics/LiME.md) | `UNKNOWN` |
| UAC | UNKNOWN | CMD/Linux | EXCLUDED_BY_USER | excluded | [card](tools/09-Linux-Forensics/UAC.md) | `UNKNOWN` |

## 10-Cloud-Forensics

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| Hawk | 4.0 | PowerShell | READY_FOR_AUTOMATION | module-path-verified | [card](tools/10-Cloud-Forensics/Hawk.md) | `C:\Users\<USER>\Documents\WindowsPowerShell\Modules\HAWK\4.0` |
| Microsoft-Extractor-Suite | 4.1.0 | PowerShell | READY_FOR_AUTOMATION | module-path-verified | [card](tools/10-Cloud-Forensics/Microsoft-Extractor-Suite.md) | `C:\Users\<USER>\Documents\WindowsPowerShell\Modules\Microsoft-Extractor-Suite\4.1.0` |
| Senrigan | v1.1.0 repo main (images built locally) | WEB GUI/Docker | READY_FOR_AUTOMATION | documented-only | [card](tools/10-Cloud-Forensics/Senrigan.md) | `D:\DFIR-Tools\10-Cloud-Forensics\Senrigan\docker\docker-compose.yml (agent http://localhost:8501, dashboard http://localhost:8088, config-viz http://localhost:8502)` |
| Suzaku | 3.1.1 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/10-Cloud-Forensics/Suzaku.md) | `D:\DFIR-Tools\10-Cloud-Forensics\Suzaku\suzaku-3.1.1-win-x64.exe` |
| Untitled Goose Tool | 2.0.4 (develop snapshot) | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/10-Cloud-Forensics/Untitled-Goose-Tool.md) | `D:\DFIR-Tools\10-Cloud-Forensics\Untitled-Goose-Tool\.venv\Scripts\goosey.exe` |

## 11-Investigation-and-Case-Management

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| CyberChef | 11.7.0 | WEB GUI/Offline | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/11-Investigation-and-Case-Management/CyberChef.md) | `D:\DFIR-Tools\11-Investigation-and-Case-Management\CyberChef\CyberChef_v11.7.0.html` |

## 12-Network-Forensics

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| NetworkMiner | 3.2.0 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/12-Network-Forensics/NetworkMiner.md) | `D:\DFIR-Tools\12-Network-Forensics\NetworkMiner\NetworkMiner.exe` |
| TShark | 4.6.3 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/12-Network-Forensics/TShark.md) | `C:\Program Files\Wireshark\tshark.exe` |
| Wireshark | 4.6.3 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/12-Network-Forensics/Wireshark.md) | `C:\Program Files\Wireshark\Wireshark.exe` |
| Zodiarc | v1.0.0 | GUI | MANUAL_ONLY | path/version-verified; manual-only | [card](tools/12-Network-Forensics/Zodiarc.md) | `D:\DFIR-Tools\12-Network-Forensics\Zodiarc\zodiarc.exe` |
| Zui | 1.18.0 | GUI | DEFERRED | deferred | [card](tools/12-Network-Forensics/Zui.md) | `UNKNOWN` |

## 14-Email-and-Document-Forensics

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| ExifTool | bundled with ShareX | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/14-Email-and-Document-Forensics/ExifTool.md) | `C:\Program Files\ShareX\exiftool.exe` |
| libpff | UNKNOWN | CMD | EXCLUDED_BY_USER | excluded | [card](tools/14-Email-and-Document-Forensics/libpff.md) | `UNKNOWN` |
| oledump | 0.0.85 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/14-Email-and-Document-Forensics/oledump.md) | `D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py` |
| oletools | 0.60.2 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/14-Email-and-Document-Forensics/oletools.md) | `D:\DFIR-Tools\14-Email-and-Document-Forensics\oletools\.venv\Scripts\olevba.exe` |
| pdf-parser | 0.7.14 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/14-Email-and-Document-Forensics/pdf-parser.md) | `D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py` |
| PDFiD | 0.2.10 | CMD | READY_FOR_AUTOMATION | invocation-verified | [card](tools/14-Email-and-Document-Forensics/PDFiD.md) | `D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py` |

## 15-File-Analysis-and-Data-Recovery

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| Binwalk | UNKNOWN | CMD | EXCLUDED_BY_USER | excluded | [card](tools/15-File-Analysis-and-Data-Recovery/Binwalk.md) | `UNKNOWN` |
| hashdeep | 4.4 | CMD | READY_FOR_AUTOMATION | synthetic-validated | [card](tools/15-File-Analysis-and-Data-Recovery/hashdeep.md) | `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe` |
| ssdeep | 2.14.1 | CMD | READY_FOR_AUTOMATION | synthetic-validated | [card](tools/15-File-Analysis-and-Data-Recovery/ssdeep.md) | `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe` |
| TLSH | py-tlsh 5.0.0 | CMD | NEEDS_DEPENDENCY_RESOLUTION | invocation-verified | [card](tools/15-File-Analysis-and-Data-Recovery/TLSH.md) | `Python package py-tlsh (no tlsh.exe found)` |
| TrID | 2.24 | CMD | READY_FOR_AUTOMATION | synthetic-validated | [card](tools/15-File-Analysis-and-Data-Recovery/TrID.md) | `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe` |

## 17-Utilities-and-Dependencies

| Tool | Version | Interface | Readiness | Verification | Card | Entry point / path |
|---|---|---|---|---|---|---|
| 7-Zip | 25.01 | CMD/GUI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/17-Utilities-and-Dependencies/7-Zip.md) | `C:\Program Files\7-Zip\7z.exe; 7zFM.exe` |
| ripgrep | bundled (VS Code / Antigravity) | CMD | READY_FOR_AUTOMATION | synthetic-validated | [card](tools/17-Utilities-and-Dependencies/ripgrep.md) | `C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe` |
| Splunk Community | Splunk Enterprise 10.4.0.0 | GUI/CLI | READY_FOR_AUTOMATION | invocation-verified | [card](tools/17-Utilities-and-Dependencies/Splunk-Community.md) | `C:\Program Files\Splunk\bin\splunk.exe` |
