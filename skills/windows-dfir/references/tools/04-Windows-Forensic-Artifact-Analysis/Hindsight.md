# Hindsight

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/Hindsight.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Browser history forensics tool for Chrome/Chromium/Edge/Firefox/Tor profiles (CLI v2026.11).

- **Artifacts / inputs:** Browser profile directories: history, downloads, cookies, cache, extensions, sessions.
- **Matrix supported inputs:** Chrome/Edge/Firefox profiles

## Installed version and verified executable path

- **Inventory version:** `v2026.11`
- **Verified file/version output:** `2026.11`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe` — verified exists (file); file_version=2026.11
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight_gui.exe` — verified exists (file); file_version=2026.11
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Standalone PyInstaller executables
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe" -h` | ran | 0 | stdout 5731 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Hindsight\hindsight.exe -h` (exit 0):

```text
_                 _             _     _                     
                  | |    *          | |    *      | |   | |                    
                  | |__  _ _ __   __| |___ _  __ _| |__ | |_                   
                  | '_ \| | '_ \ / _` / __| |/ _` | '_ \| __|                  
                  | | | | | | | | (_| \__ \ | (_| | | | | |_                   
                  |_| |_|_|_| |_|\__,_|___/_|\__, *_| |_|\__|                  
                                              __/ |                            
                       by ryan@hindsig.ht    |___/  v2026.11                   
                                                                               
usage: hindsight.exe [-h] -i INPUT [-o OUTPUT] [-b BROWSER_TYPE]
                     [-f {sqlite,jsonl,xlsx}] [-l LOG]
                     [--log-level {debug,info,warning,error}] [-t TIMEZONE]
                     [-d {mac,linux}] [-c CACHE] [--only ARTIFACTS]
                     [--skip ARTIFACTS] [--list-artifacts] [--nocopy]
                     [--temp_dir TEMP_DIR]

Hindsight v2026.11 - Internet history forensics for Google Chrome/Chromium.

This script parses the files in the Chrome/Chromium data folder, runs various plugins
   against the data, and then outputs the results in a spreadsheet. 

options:
  -h, --help            show this help message and exit
  -i, --input INPUT     Path to the Chrome(ium) profile directory (typically
                        "Default"). If a higher-level directory is specified
                        instead, Hindsight will recursively search for
                        profiles.
  -o, --output OUTPUT   Name of the output file (without extension)
  -b, --browser_type BROWSER_TYPE
                        Force a browser for every profile, overriding auto-
                        detection (case-insensitive: Chrome, Edge, Brave,
                        Vivaldi, Firefox, Tor; Chromium maps to Chrome). Omit
                        to auto-detect each profile from its files.
  -f, --format {sqlite,jsonl,xlsx}
                        Output format
  -l, --log LOG         Location Hindsight should log to (will append if
                        exists)
  --log-level, --log_level {debug,info,warning,error}
                        How much detail to write to the log. "info" (the
                        default) keeps the run's options and input listing,
                        the per-artifact counts, the skip and failure lines
                        and the "Not Parsed items" summary; "debug" adds the
                        per-record detail those totals are made of and the
                        per-directory file listings. Only Hindsight's own
                        loggers are set; dependencies stay at warning either
                        way.
  -t, --timezone TIMEZONE
                        Display timezone for the timestamps in the output (all
                        formats): an IANA name such as "Asia/Kolkata" or
                        "America/New_York", or an offset from UTC such as
                        "UTC+05:30"
  -d, --decrypt {mac,linux}
                        Try to decrypt Chrome data from a Lin
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `hindsight.exe -h  (verified)`
- `hindsight.exe -i "<profile_dir>" -o <outbase> -f jsonl  (syntax from verified help; not run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** xlsx,json,csv,html
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL, XLSX
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Standalone exe; browser version coverage limits

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\hindsight\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Hindsight" --tool-version "v2026.11" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\hindsight\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/RyanDFIR/hindsight
- Download URL recorded: https://github.com/RyanDFIR/hindsight/releases/download/v2026.11/hindsight.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

