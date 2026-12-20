# Hayabusa

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/Hayabusa.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

> **Phase 5C:** Hayabusa remains an independent raw-EVTX scanner. Its `json-timeline` output (`format=jsonl`) is the validated upstream artifact for the dependent Takajo task in `evtx-comprehensive`. Do not replace Hayabusa with Takajo or vice versa; both preserve independent outputs and provenance.

Yamato Security Windows event log threat-hunting/timeline tool with Sigma-like rules (help verified).

- **Artifacts / inputs:** EVTX files/directories; detection timeline output.
- **Matrix supported inputs:** EVTX files / directory

## Installed version and verified executable path

- **Inventory version:** `3.10.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe` — verified exists (file)
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled rules/config
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe" --help` | ran | 2 | stdout 0 / stderr 123 chars |
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe" help` | ran | 0 | stdout 1499 / stderr 0 chars |
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe" csv-timeline --help` | ran | 0 | stdout 5897 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe csv-timeline --help` (exit 0):

```text
Hayabusa v3.10.0 - Independence Day Release
Yamato Security (https://github.com/Yamato-Security/hayabusa - @SecurityYamato)

Usage:
  hayabusa.exe csv-timeline <INPUT> [OPTIONS]

Input:
  -d, --directory <DIR>  Directory of multiple .evtx files
  -f, --file <FILE>      File path to one .evtx file
  -l, --live-analysis    Analyze the local C:\Windows\System32\winevt\Logs folder

General Options:
  -C, --clobber                        Overwrite files when saving
  -h, --help                           Show the help menu
  -J, --JSON-input                     Scan JSON formatted logs instead of .evtx (.json or .jsonl)
  -w, --no-wizard                      Do not ask questions. Scan for all events and alerts
  -Q, --quiet-errors                   Quiet errors mode: do not save error logs
  -x, --recover-records                Carve evtx records from slack space (default: disabled)
  -r, --rules <DIR/FILE>               Specify a custom rule directory or file (default: ./rules)
  -c, --rules-config <DIR>             Specify custom rule config directory (default: ./rules/config)
  -s, --sort                           Sort results before saving the file (warning: this uses much more memory!)
  -t, --threads <NUMBER>               Number of threads (default: optimal number for performance)
      --target-file-ext <FILE-EXT...>  Specify additional evtx file extensions (ex: evtx_data)
  -V, --validate-checksums             Enable checksum validation

Filtering:
  -E, --EID-filter                      Scan only common EIDs for faster speed (./rules/config/target_event_IDs.txt)
  -A, --enable-all-rules                Enable all rules regardless of loaded evtx files (disable channel filter for rules)
  -D, --enable-deprecated-rules         Enable rules with a status of deprecated
  -n, --enable-noisy-rules              Enable rules set to noisy (./rules/config/noisy_rules.txt)
  -u, --enable-unsupported-rules        Enable rules with a status of unsupported
  -e, --exact-level <LEVEL>             Only load rules with a specific level (informational, low, medium, high, critical)
      --exclude-category <CATEGORY...>  Do not load rules with specified logsource categories (ex: process_creation,pipe_created)
      --exclude-computer <COMPUTER...>  Do not scan specified computer names (ex: ComputerA) (ex: ComputerA,ComputerB)
      --exclude-eid <EID...>            Do not scan specific EIDs for faster speed (ex: 1) (ex: 1,4688)
      --exclude-status <STATUS...>      Do not load rules according to status (ex: experimental) (ex: stable,test)
      --exclude-tag <TAG...>            Do not load rules with specific tags (ex: sysmon)
      --include-category <CATEGORY...>  Only load rules with specified logsource categories (ex: process_creation,pipe_created)
      --include-computer <COMPUTER...>  Scan only specified computer names (ex: ComputerA) (ex: ComputerA,ComputerB)
      --include-eid <EID...>            Scan only specified EIDs for faster speed (ex: 1) (ex: 1,4688)
      --include-status <STATUS...>      Only load rules with specific status (ex: experimental) (ex: stable,test)
      --include-tag <TAG...>            Only load rules with specific tags (ex
...[truncated; run the installed command with -h for full options]
```

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\hayabusa-3.10.0-win-x64\hayabusa-3.10.0-win-x64.exe help` (exit 0):

```text
Hayabusa v3.10.0 - Independence Day Release
Yamato Security (https://github.com/Yamato-Security/hayabusa - @SecurityYamato)

Usage:
  hayabusa.exe <COMMAND> [OPTIONS]
  hayabusa.exe help <COMMAND> or hayabusa.exe <COMMAND> -h

Commands:
  computer-metrics         Output the total number of events according to computer names
  config-critical-systems  Find critical systems like domain controllers and file servers
  csv-timeline             Create a DFIR timeline and save it in CSV format
  eid-metrics              Output event ID metrics
  expand-list              Extract expand placeholders from the rules folder
  extract-base64           Extract and decode base64 strings from events
  json-timeline            Create a DFIR timeline and save it in JSON/JSONL format
  level-tuning             Tune alert levels for the DFIR timeline
  list-contributors        Print the list of contributors
  list-profiles            List the output profiles for the DFIR timeline
  log-metrics              Output evtx file metadata
  logon-summary            Output a summary of successful and failed logons
  pivot-keywords-list      Create a list of pivot keywords
  search                   Search all events by keyword(s) or regular expression
  set-default-profile      Set default output profile for the DFIR timeline
  update-rules             Update to the latest rules in the hayabusa-rules github repository
  help                     Print this message or the help of the given subcommand(s)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `hayabusa-3.10.0-win-x64.exe help  (verified)`
- `hayabusa-3.10.0-win-x64.exe csv-timeline --help  (verified)`
- `hayabusa-3.10.0-win-x64.exe csv-timeline -d <evtx_dir> -o timeline.csv  (inventory baseline; -d/-o shown in verified help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json,html
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Rules bundled; release validated

## Common errors and troubleshooting

- Probe `['--help']` exited `2`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\hayabusa\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Hayabusa" --tool-version "3.10.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\hayabusa\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/hayabusa
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

