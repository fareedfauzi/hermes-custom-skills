# PECmd

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/PECmd.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Eric Zimmerman PECmd parsing Windows Prefetch files.

- **Artifacts / inputs:** Prefetch .pf files (execution, run counts, timestamps, referenced files).
- **Matrix supported inputs:** Prefetch .pf files

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `1.5.0.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe` — verified exists (file); file_version=1.5.0.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe" -h` | ran | 0 | stdout 2468 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\PECmd.exe -h` (exit 0):

```text
Description:
  PECmd version 1.5.0.0
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/PECmd
  
  Examples: PECmd.exe -f "C:\Temp\CALC.EXE-3FBEF7FD.pf"
  	    PECmd.exe -f "C:\Temp\CALC.EXE-3FBEF7FD.pf" --json "D:\jsonOutput" --jsonpretty
  	    PECmd.exe -d "C:\Temp" -k "system32, fonts"
  	    PECmd.exe -d "C:\Temp" --csv "c:\temp" --csvf foo.csv --json c:\temp\json
  	    PECmd.exe -d "C:\Windows\Prefetch"
  	 
  	    Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

Usage:
  PECmd [options]

Options:
  -f <f>           File to process. Either this or -d is required
  -d <d>           Directory to recursively process. Either this or -f is required
  -k <k>           Comma separated list of keywords to highlight in output. By default, 'temp' and 'tmp' are highlighted. Any additional keywords will be added to these
  -o <o>           When specified, save prefetch file bytes to the given path. Useful to look at decompressed Win10 files
  -q               Do not dump full details about each file processed. Speeds up processing when using --json or --csv [default: False]
  --json <json>    Directory to save JSON formatted results to. Be sure to include the full path in double quotes
  --jsonf <jsonf>  File name to save JSON formatted results to. When present, overrides default name
  --csv <csv>      Directory to save CSV formatted results to. Be sure to include the full path in double quotes
  --csvf <csvf>    File name to save CSV formatted results to. When present, overrides default name
  --html <html>    Directory to save xhtml formatted results to. Be sure to include the full path in double quotes
  --dt <dt>        The custom date/time format to use when displaying time stamps. See https://goo.gl/CNVq0k for options [default: yyyy-MM-dd HH:mm:ss]
  --mp             When true, display higher precision for timestamps [default: False]
  --vss            Process all Volume Shadow Copies that exist on drive specified by -f or -d [default: False]
  --dedupe         Deduplicate -f or -d & VSCs based on SHA-1. First file found wins [default: False]
  --debug          Show debug information during processing [default: False]
  --trace          Show trace information during processing [default: False]
  --version        Show version information
  -?, -h, --help   Show help and usage information
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `PECmd.exe -h  (verified)`
- `PECmd.exe -f "<prefetch.pf>"  (from verified help example; add --csv for output)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json,body
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Win10/11 versions supported

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\pecmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "PECmd" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\pecmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/PECmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

