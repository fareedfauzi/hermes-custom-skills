# DFIR tool inventory / Phase-1 discovery and organizing runs

Recipe for a "discover and organize existing tools, no installing" task on the DFIR PC.

## Discovery (read-only)

1. `skill_view` dfir-pc, verify SSH (`hostname`), re-list `D:\DFIR-Tools` and `D:\` (state changes
   between turns).
2. Create only the missing category folders (exact user names/numbering, never rename/delete
   existing dirs in this step).
3. Upload one `discovery.ps1` (scp to `C:/Users/<USER>/discovery.ps1`, run with
   `-ExecutionPolicy Bypass -File`), collecting:
   - registry uninstall keys: `HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*`,
     `HKLM:\Software\WOW6432Node\...\Uninstall\*`, `HKCU:\Software\...\Uninstall\*` ->
     name/version/InstallLocation/DisplayIcon.
   - PATH resolution via `Get-Command` for a list of candidate CLI names.
   - filesystem walk over: `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`,
     `C:\Tools`, `C:\Users\<USER>\Downloads`, Desktop, Documents,
     `AppData\Local\Programs`, Start Menu, `D:\DFIR-Tools`, `D:\Tools`, `D:\DEV`,
     `D:\TRAINING MATERIALS`. Match filenames AND directories against a tool-keyword regex;
     keep only tool extensions (`.exe .bat .cmd .ps1 .py .jar .lnk .msi .whl .ko .vbs .psm1`).
     Skip `D:\WORK` (case data), `D:\VM`, `D:\GAMES`, `D:\Others` archives, `$RECYCLE.BIN`.
   - Python envs: probe the known interpreters (`C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe`,
     `C:\Program Files\Python313\python.exe`) with `-m pip list --format=json`.
   - `Get-Module -ListAvailable` (catches PersistenceSniper etc.), and an optional WSL check
     (`wsl -d Ubuntu -- bash -c "which ..."`).
   Write each section to its own `C:\Users\<USER>\disc_<key>.json`; scp back and analyze in Python
   (`encoding='utf-8-sig'`).
4. Tool names that match huge noise (e.g. `strings`, `thor`) need filtering by directory prefix and
   extension; `C:\Program Files\WindowsApps`, Adobe, Visual Studio, NVIDIA, dotnet, Copilot are
   noise.

## Where tools hide on this host

- Autopsy installs bundle: `autopsy\ESEDatabaseView\ESEDatabaseView.exe`, `autopsy\photorec_exec\bin\{testdisk_win,photorec_win,qphotorec_win}.exe`,
  `autopsy\plaso\plaso-20180818-amd64\{log2timeline,psort}.exe`, `autopsy\rr`, `autopsy\yara\yarac64.exe`,
  `autopsy\Volatility\volatility_2.6_win64_standalone.exe`, Sleuth Kit jar only (no TSK CLI).
- `KAPE\Modules\bin\` bundles a full Zimmerman set (duplicate).
- `01-...\Inquisitor\bin\` bundles winpmem 1.6.2, autorunsc, NirSoft viewers (`esedatabaseview`, `thumbcache_viewer_32/64`, `lastactivityview`, …), `srum-dump`.
- `01-...\SysinternalsSuite` supplies Autoruns/Autorunsc, Procmon, Procexp, TcpView, Strings.
- Python 3.11 env: volatility3, pytsk3, dissect.cstruct (only the C-struct lib, no CLI), yara-python,
  yara-x, plyara, flare-capa, pefile, py-tlsh, pdf libs (but NOT oletools/PDFiD/pdf-parser/libpff).
- `C:\Program Files\ShareX\exiftool.exe` (bundled ExifTool), VS Code / Antigravity
  `resources\app\node_modules\@vscode\ripgrep\bin\rg.exe` (bundled ripgrep), `C:\msys64\mingw32\bin\strings.exe`.
- Installed apps are registered in the uninstall keys: Autopsy 4.21.0 + 4.22.1, HxD 2.5,
  DB Browser for SQLite 3.13.1, Event Log Explorer 5.1, Wireshark 4.6.3, Splunk Enterprise 10.4.0,
  7-Zip 25.01, IDA Pro 9.3, Everything, Nmap.
- Trainee copies of the same tools exist under `D:\TRAINING MATERIALS\...\dfir_training\Tools` —
  record as DUPLICATE, never move/delete.

## Status vocabulary (use exactly)

ORGANIZED (portable tool moved), ALREADY_ORGANIZED, INSTALLED (kept in place, shortcut created),
AVAILABLE (PATH / Python package / PowerShell module / bundled inside another app),
MISSING, PLATFORM_SPECIFIC (Linux-only), DUPLICATE (multiple copies/versions — record and ask
before consolidating), REVIEW_REQUIRED (cannot safely relocate/verify, or move awaits approval).

## Deliverable files (write into `D:\DFIR-Tools\`)

- `TOOL-INVENTORY.md` — per-tool fields: Tool, Category, Interface, Version, Status, Original
  location, Current location, Entry point, Execution command, Dependencies, Notes.
- `TOOL-INVENTORY.json` — same data, keys: `generated`, `hostname`, `phase`, `status_counts`,
  `tools[{name,category,interface,version,status,original_location,current_location,entry_point,execution_command,dependencies,notes}]`.
- `PHASE-1-REPORT.md` — hostname, execution date, dirs created, discovered/organized/installed/
  missing/duplicate/platform-specific/review sections, errors & blockers, final dir tree.
- `PHASE-2-INSTALLATION-LIST.md` — MISSING + PLATFORM_SPECIFIC grouped by category, table with
  Tool | Target directory | Required platform | Known dependencies | Installation considerations.
Build all four locally in Python, scp up (no BOM issues if written from Linux), verify with
`dir /a /b`.

## Shortcut creation (installed apps / bundled tools)

```powershell
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut((Join-Path $catDir 'HxD.lnk'))
$s.TargetPath = 'C:\Program Files\HxD\HxD.exe'
$s.Save()
```
Create shortcuts only after the user approves the relocation plan; never move individual exes out
of `SysinternalsSuite`, `Autopsy`, or `Inquisitor` — point shortcuts at them instead.

## Gates and blockers

- The skill's safety gate applies: propose the relocation + shortcut list, wait for explicit
  approval before moving files.
- If the approval prompt times out, do NOT move anything; still write the four deliverable files
  (marks pending moves REVIEW_REQUIRED, notes "awaiting confirmation") and report clearly that no
  files were relocated.
- Never install/download/update/uninstall, never edit PATH/registry/services, never touch evidence
  or training-material copies during Phase 1.
