# D:\DFIR-Tools layout (refreshed 2026-12-15 after Phase 3 / Phase 4A audit)

Authoritative tool list: `D:\DFIR-Tools\TOOL-INVENTORY.json` (108 entries, verified against disk).
Reports/manifests: `TOOL-INVENTORY.md`, `PHASE-1-REPORT.md`, `PHASE-2-REPORT.md`, `PHASE-2-INSTALLATION-LIST.md`,
`PHASE-3-REPORT.md`, `PHASE-3-REMAINING-TOOLS.md`, `PHASE-3-INSTALLATION-LIST.md`, `PHASE-3-DOWNLOAD-MANIFEST.json`,
`PHASE-3-CLEANUP-MANIFEST.json`, `DOWNLOAD-MANIFEST.json`, `CLEANUP-MANIFEST.json`; logs under `_logs\phase-2` and `_logs\phase-3`.

Numbering follows typical DFIR flow; 13 and 16 are intentionally absent — never renumber on your own. Always re-list the live directory before bulk moves; the tree can change between turns.

## Category contents (current inventory)

### 01-Evidence-Collection-and-Triage
- **DFIR ORC** v10.4.1 — installed+verified: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\DFIR-ORC\DFIR-ORC_x64.exe`
- **DumpIt** — excluded: `UNKNOWN` — do not install
- **FTK Imager** 4.7.1.2 — ready: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\FTK Imager\FTK Imager.exe`
- **Inquisitor** — ready: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\inquisitor.ps1`
- **KAPE** 1.3.0.2 — ready: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\KAPE\kape.exe; gkape.exe`
- **Magnet RAM Capture** 1.2.0 — ready: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\MRCv120.exe`
- **Magnet RESPONSE** — excluded: `UNKNOWN` — do not install
- **SysinternalsSuite** bundled suite — ready: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite`
- **Triager** 0.0.3 — installed+verified: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe`
- **Velociraptor** 0.77.4 — installed+verified: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe`
- **WinPmem** 1.6.2 — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe`

### 02-Disk-Forensics
- **Arsenal Image Mounter** 3.10.257 — ready: `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter\ArsenalImageMounter.exe; aim_cli.exe`
- **Autopsy** 4.22.1 (also 4.21.0 installed) — installed app: `C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe`
- **HxD** 2.5 — installed app: `C:\Program Files\HxD\HxD.exe`
- **OSFMount** 3.3.1000.0 — installed+verified: `C:\Program Files\OSFMount\OSFMount.exe (GUI); C:\Program Files\OSFMount\OSFMount.com (CLI)`
- **PhotoRec** bundled (Autopsy 4.22.1) — available/bundled: `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\photorec_win.exe`
- **TestDisk** bundled (Autopsy 4.22.1) — available/bundled: `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\testdisk_win.exe`
- **The Sleuth Kit** 4.15.0 — installed+verified: `D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe`
- **bulk_extractor** 2.2.0 — installed+verified: `D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe`

### 03-Memory-Analysis
- **MemProcFS** 5.18.1.240 — ready: `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe`
- **MemProcFS-Analyzer** 1.3.0 — installed+verified: `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS-Analyzer\MemProcFS-Analyzer.ps1`
- **Strings** Sysinternals (bundled); GNU binutils (msys64) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe`
- **Volatility 3** 2.26.2 — available/bundled: `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe`
- **Volatility Workbench** 3.0.1006.0 — ready: `D:\DFIR-Tools\03-Memory-Analysis\VolatilityWorkbench\VolatilityWorkbench.exe; vol.exe`

### 04-Windows-Forensic-Artifact-Analysis
- **AmcacheParser** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe`
- **AppCompatCacheParser** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AppCompatCacheParser.exe`
- **AppCompatProcessor** master (2026-12-15) — legacy blocked: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\AppCompatProcessor\AppCompatProcessor.py`
- **BrowsingHistoryView** 2.62 — GUI untested: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\BrowsingHistoryView\BrowsingHistoryView.exe`
- **DB Browser for SQLite** 3.13.1 — installed app: `C:\Program Files\DB Browser for SQLite\DB Browser for SQLite.exe`
- **Dissect** dissect.cstruct 3.14 — review required: `Python package dissect.cstruct (no dissect CLI found)`
- **ESEDatabaseView** bundled — available/bundled: `C:\Program Files\Autopsy-4.22.1\autopsy\ESEDatabaseView\ESEDatabaseView.exe`
- **Hindsight** v2026.11 — installed+verified: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe; D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight_gui.exe`
- **JLECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe`
- **Juntei** 1.3.1 — installed+verified: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe`
- **LECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\LECmd.exe`
- **MFTECmd** 1.2.2.1 — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe`
- **OneNoteAnalyzer** — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\OneNoteAnalyzer.lnk`
- **PECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe`
- **RBCmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RBCmd.exe`
- **RECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RECmd\RECmd.exe`
- **RLA** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\rla.exe`
- **RegRipper** 3.0 (master, 2024 build) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rr.exe; rip.exe; rr.pl; rip.pl`
- **Registry Explorer** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\RegistryExplorer\RegistryExplorer.exe`
- **SBECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SBECmd.exe`
- **SQLECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe`
- **ShellBags Explorer** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\ShellBagsExplorer\ShellBagsExplorer.exe`
- **SrumECmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe`
- **Thumbcache Viewer** bundled — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\thumbcache_viewer_64\thumbcache_viewer.exe`
- **USBDeview** 3.10 — GUI untested: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\USBDeview\USBDeview.exe`
- **WxTCmd** bundled (2023 suite) — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe`
- **bmc-tools** 3.05 (script 2026-08-04) — installed+verified: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py`

### 05-Windows-Event-Log-Analysis
- **APT-Hunter** V4.0 — installed+verified: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe`
- **Chainsaw** 2.18.1 — installed+verified: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe`
- **Event Log Explorer** 5.1 — installed app: `C:\Program Files (x86)\Event Log Explorer\elex.exe`
- **EvtxECmd** 1.5.0.0 — ready: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\EvtxECmd\EvtxECmd.exe`
- **FullEventLogView** 1.81 — GUI untested: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\FullEventLogView\FullEventLogView.exe`
- **Hayabusa** 3.10.0 — ready: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe`
- **Takajo** 2.17.0 — installed+verified: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe`
- **WELA** 3.1.0 — installed+verified: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\WELA\WELA.ps1`
- **Zircolite** 4.11.0 — installed+verified: `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe`

### 06-Persistence
- **Autoruns** Sysinternals (bundled) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\Autoruns64.exe`
- **Autorunsc** Sysinternals (bundled) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\autorunsc64.exe`
- **PersistenceSniper** 1.17.1 (PowerShell module); folder copy PersistenceSniper-main — ready: `D:\DFIR-Tools\06-Persistence\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psm1`
- **Registry Hunter** v0.7.5 (exe); repo main 2026-12-15 — staged: `D:\DFIR-Tools\06-Persistence\Registry-Hunter\reg_hunter.exe`
- **WMI Explorer** 2.0.0.2 — GUI untested: `D:\DFIR-Tools\06-Persistence\WMI-Explorer\WmiExplorer.exe`

### 07-Forensic-Timeline-Analysis
- **IRFlow Timeline Windows** 1.0.16 — GUI untested: `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\IRFlow-Timeline-Windows\IRFlow Timeline.exe`
- **Plaso / log2timeline** bundled 2018 build (plaso-20180818-amd64) — available/bundled: `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe; psort.exe`
- **Timeline Explorer** bundled in Zimmerman suite — available/bundled: `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\TimelineExplorer\TimelineExplorer.exe`
- **srum-dump** bundled script/exe — ready: `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump\srum_dump.exe; srum_dump.py`

### 08-Compromise-Assessment
- **HollowsHunter** 0.4.1.1 — installed+verified: `D:\DFIR-Tools\08-Compromise-Assessment\HollowsHunter\hollows_hunter.exe`
- **Loki** 0.51.0 — installed+verified: `D:\DFIR-Tools\08-Compromise-Assessment\Loki\loki.exe`
- **Moneta** 1.0 — installed+verified: `D:\DFIR-Tools\08-Compromise-Assessment\Moneta\Moneta64.exe`
- **PE-sieve** 0.4.1.1 — installed+verified: `D:\DFIR-Tools\08-Compromise-Assessment\PE-sieve\pe-sieve.exe`
- **Process Explorer** Sysinternals (bundled) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\procexp64.exe`
- **Process Monitor** Sysinternals (bundled) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\Procmon64.exe`
- **TCPView** Sysinternals (bundled) — available/bundled: `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\tcpview64.exe`
- **THOR Lite** 10.7.17 (Lite pack); full THOR 10.7.17 also present — duplicate: `D:\DFIR-Tools\08-Compromise-Assessment\THOR\Windows\Windows THOR APT Scanner 10.7.17\thor64.exe (full); ...\thor10.7lite-win-pack\thor64-lite.exe (Lite)`
- **YARA** yara-python 4.5.4 / plyara 2.2.8 / yarac64.exe (Autopsy) — available/bundled: `yara-python library; yarac64.exe`
- **YARA-X** 1.22.1 — available/bundled: `yara-x Python package`

### 09-Linux-Forensics
- **AVML** — excluded: `UNKNOWN` — do not install
- **Iwatobi** 1.0.0 — installed+verified: `D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe`
- **LiME** — excluded: `UNKNOWN` — do not install
- **UAC** — excluded: `UNKNOWN` — do not install

### 10-Cloud-Forensics
- **Hawk** 4.0 — installed+verified: `C:\Users\<USER>\Documents\WindowsPowerShell\Modules\HAWK\4.0`
- **Microsoft-Extractor-Suite** 4.1.0 — installed+verified: `C:\Users\<USER>\Documents\WindowsPowerShell\Modules\Microsoft-Extractor-Suite\4.1.0`
- **Senrigan** v1.1.0 repo main (images built locally) — container running: `D:\DFIR-Tools\10-Cloud-Forensics\Senrigan\docker\docker-compose.yml (agent http://localhost:8501, dashboard http://localhost:8088, config-viz http://localhost:8502)`
- **Suzaku** 3.1.1 — installed+verified: `D:\DFIR-Tools\10-Cloud-Forensics\Suzaku\suzaku-3.1.1-win-x64.exe`
- **Untitled Goose Tool** 2.0.4 (develop snapshot) — installed+verified: `D:\DFIR-Tools\10-Cloud-Forensics\Untitled-Goose-Tool\.venv\Scripts\goosey.exe`

### 11-Investigation-and-Case-Management
- **CyberChef** 11.7.0 — GUI untested: `D:\DFIR-Tools\11-Investigation-and-Case-Management\CyberChef\CyberChef_v11.7.0.html`

### 12-Network-Forensics
- **NetworkMiner** 3.2.0 — GUI untested: `D:\DFIR-Tools\12-Network-Forensics\NetworkMiner\NetworkMiner.exe`
- **TShark** 4.6.3 — installed app: `C:\Program Files\Wireshark\tshark.exe`
- **Wireshark** 4.6.3 — installed app: `C:\Program Files\Wireshark\Wireshark.exe`
- **Zodiarc** v1.0.0 — GUI untested: `D:\DFIR-Tools\12-Network-Forensics\Zodiarc\zodiarc.exe`
- **Zui** 1.18.0 — deferred: `UNKNOWN`

### 14-Email-and-Document-Forensics
- **ExifTool** bundled with ShareX — available/bundled: `C:\Program Files\ShareX\exiftool.exe`
- **PDFiD** 0.2.10 — installed+verified: `D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py`
- **libpff** — excluded: `UNKNOWN` — do not install
- **oledump** 0.0.85 — installed+verified: `D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py`
- **oletools** 0.60.2 — installed+verified: `D:\DFIR-Tools\14-Email-and-Document-Forensics\oletools\.venv\Scripts\olevba.exe`
- **pdf-parser** 0.7.14 — installed+verified: `D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py`

### 15-File-Analysis-and-Data-Recovery
- **Binwalk** — excluded: `UNKNOWN` — do not install
- **TLSH** py-tlsh 5.0.0 — available/bundled: `Python package py-tlsh (no tlsh.exe found)`
- **TrID** 2.24 — installed+verified: `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe`
- **hashdeep** 4.4 — installed+verified: `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe`
- **ssdeep** 2.14.1 — installed+verified: `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe`

### 17-Utilities-and-Dependencies
- **7-Zip** 25.01 — installed app: `C:\Program Files\7-Zip\7z.exe; 7zFM.exe`
- **Splunk Community** Splunk Enterprise 10.4.0.0 — installed app: `C:\Program Files\Splunk\bin\splunk.exe`
- **ripgrep** bundled (VS Code / Antigravity) — available/bundled: `C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe`

## Conventions

- Installed applications and multi-tool suites stay in Program Files / their suite folder; category folders hold `.lnk` shortcuts to them (e.g. HxD, Event Log Explorer, Splunk, Wireshark, Autopsy, DB Browser).
- Portable tools live in their own dedicated directory inside the category; keep sibling DLLs/rules/configs with the executable.
- Bundled utilities are referenced in place rather than copied out (Autopsy-bundled TestDisk/PhotoRec/Plaso/ESEDatabaseView/Thumbcache Viewer; SysinternalsSuite tools; Inquisitor's winpmem; ShareX's exiftool; VS Code's ripgrep; Python 3.11 packages Volatility 3/dissect.cstruct/yara-python/yara-x/py-tlsh).
- Phase 3 installed OSFMount at `C:\Program Files\OSFMount`; its category folder holds shortcut references only. Senrigan runs from `10-Cloud-Forensics\Senrigan\docker` via Docker Desktop Compose (dashboard/agent healthy, config-viz unhealthy without DuckDB data).
- Known unresolved: AppCompatProcessor (legacy dependency blocked), Registry Hunter (staged; no Velociraptor YAML), Zui (deferred installer-only), THOR Lite (duplicate), Dissect (review required), YARA/YARA-X/TLSH need verified CLI entry if automation required.
- Excluded by user (do not install): DumpIt, Magnet RESPONSE, UAC, AVML, LiME, libpff, Binwalk.
