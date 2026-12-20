# SQLECmd

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.1 against retained Windows benign fixture output).

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/SQLECmd.md`

## Purpose and supported forensic artifacts

Parses browser/application SQLite databases using map files.

- **Artifacts / inputs:** SQLite files: browser history, downloads, extensions and mapped schemas.
- **Matrix supported inputs:** SQLite DBs (browser/apps)

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `1.0.0.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe` — verified exists (file); file_version=1.0.0.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe" -h` | ran | 0 | stdout 1677 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\SQLECmd.exe -h` (exit 0):

```text
Description:
  SQLECmd version 1.0.0.0
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/SQLECmd
  
  Examples: SQLECmd.exe -f "C:\Temp\someFile.db" --csv "c:\temp\out" 
  	    SQLECmd.exe -d "C:\Temp\" --csv "c:\temp\out"
  	    SQLECmd.exe -d "C:\Temp\" --hunt --csv "c:\temp\out"
  	 
  	    Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

Usage:
  SQLECmd [options]

Options:
  -f <f>          File to process. This or -d is required
  -d <d>          Directory to process that contains SQLite files. This or -f is required
  --csv <csv>     Directory to save CSV formatted results to
  --json <json>   Directory to save JSON formatted results to
  --dedupe        Deduplicate -f or -d files based on SHA-1. First file found wins [default: True]
  --hunt          When true, all files are looked at regardless of name and file header is used to identify SQLite files, else filename in map is used to find databases [default: False]
  --maps <maps>   The path where event maps are located. Defaults to 'Maps' folder where program was executed [default: D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SQLECmd\Maps]
  --sync          If true, the latest maps from https://github.com/EricZimmerman/SQLECmd/tree/master/SQLMap/Maps are downloaded and local maps updated [default: False]
  --debug         Show debug information during processing [default: False]
  --trace         Show trace information during processing [default: False]
  --version       Show version information
  -?, -h, --help  Show help and usage information
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `SQLECmd.exe -h  (verified)`
- `SQLECmd.exe -f "<file.db>" --csv <outdir>  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Maps for many apps

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\sqlecmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "SQLECmd" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\sqlecmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Phase 5C.1 offline automation

- Adapter `sqlecmd` runs `SQLECmd.exe -f <input> --csv <run-output> --maps <tool-dir>\Maps_Clean`; `Maps_Clean` is a non-destructive copy of 77 valid maps (26 malformed tab-indented maps excluded; original `Maps/` untouched).
- Fixture validation: benign synthetic `History` (114,688 bytes) with Chromium schema tables produced 46 HistoryVisits + 5 KeywordSearch CSV rows; parser `sqlsecmd_csv_v1` normalized both files preserving tool fields and raw values.
- Profiles: `browser-comprehensive`, workspace browser profile routing. Maps/parser limitations are tracked in `windows-dfir-phase5c1-blockers.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/SQLECmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

