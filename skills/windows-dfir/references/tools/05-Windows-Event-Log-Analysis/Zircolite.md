# Zircolite

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION` (Phase 5C: `PROCESSING_VALIDATED`)  
**Interface:** `CMD`  
**Verification level:** processing-validated in Phase 5C (Zircolite 4.11.0 direct EVTX fixture; 2 detections / zero-finding min-level fixture)  
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C against retained Windows output).  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/Zircolite.md`

## Purpose and supported forensic artifacts

Sigma-based detection engine for EVTX/logs using embedded/offline rules.

- **Artifacts / inputs:** EVTX/JSON logs; rule matching outputs.
- **Matrix supported inputs:** EVTX/JSON logs

## Installed version and verified executable path

- **Inventory version:** `4.11.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled rules and configs
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe" --help` | ran | 0 | stdout 15292 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Zircolite\Zircolite.exe --help` (exit 0):

```text
Usage: Zircolite.exe [-e PATH] [options]

Examples (from the source checkout)
  Zircolite.exe -e tests/fixtures/sample_bitsadmin.evtx
  Zircolite.exe -e tests/fixtures -r rules/rules_windows_sysmon.json
  Zircolite.exe -e tests/fixtures/sample_bitsadmin.evtx --timeline

Options:
  -h, --help            show this help message and exit

Input Files And Filtering:
  -e, --evtx, --events EVTX
                        Log file or directory. Scan each input format
                        separately
  -s, --select SELECT [SELECT ...]
                        Process only files with filenames containing the
                        specified string (applied before exclusions)
  -a, --avoid AVOID [AVOID ...]
                        Skip files with filenames containing the specified
                        string
  -f, --fileext FILEEXT
                        File extension of the log files to process
  -fp, --file-pattern FILE_PATTERN
                        Python Glob pattern to select files (only works with
                        directories)
  --no-recursion        Search for log files only in the specified directory
                        (disable recursive search)
  --archive-password PASSWORD
                        Password for encrypted ZIP or 7-Zip archives. Visible
                        to other local users in the process list: prefer
                        --ask-archive-password or the
                        ZIRCOLITE_ARCHIVE_PASSWORD environment variable
  --ask-archive-password
                        Prompt for the password of encrypted ZIP or 7-Zip
                        archives without echoing it

Events Filtering:
  Time bounds are inclusive and use UTC (YYYY-MM-DDTHH:MM:SS). The time filter keeps events without a readable timestamp.

  -A, --after AFTER     Drop events dated before this time (default
                        1970-01-01T00:00:00)
  -B, --before BEFORE   Drop events dated after this time (default
                        9999-12-12T23:59:59)
  --no-event-filter     Disable early filtering by Channel and EventID. File
                        and time filters still apply

Input Formats:
  -j, --json-input, --jsononly, --jsonline, --jsonl
                        Input logs are in JSON lines format
  --json-array-input, --jsonarray, --json-array
                        Input logs are in JSON array format
  --db-input, -D, --dbonly
                        Use a previously saved database file (time range
                        filters will not work)
  -S, --sysmon-linux-input, --sysmon4linux, --sysmon-linux
                        Process Sysmon for Linux log files (default extension:
                        '.log')
  -AU, --auditd-input, --auditd
                        Process Auditd log files (default extension: '.log')
  -x, --xml-input, --xml
                        Process EVTX files converted to XML format (default
                        extension: '.xml')
  --evtxtract-input, --evtxtract
                        Process log files extracted with EVTXtract (default
                        extension: '.log')
  --csv-input, --csvonly
                        Process log files in CSV format (extension: '.csv')

Rules
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `Zircolite.exe --help  (verified)`
- `Zircolite.exe -e <evtx_or_dir> --timeline  (syntax from verified help examples)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** json,csv,html
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, XML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Rules (Sigma)

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\zircolite\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Zircolite" --tool-version "4.11.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\zircolite\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/wagga40/Zircolite
- Download URL recorded: https://github.com/wagga40/Zircolite/releases/download/v4.11.0/Zircolite-4.11.0-windows-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

