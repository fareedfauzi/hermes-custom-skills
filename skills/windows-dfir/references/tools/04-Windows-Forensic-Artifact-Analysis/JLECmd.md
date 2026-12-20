# JLECmd

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/JLECmd.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Parses Windows Jump List files (AutomaticDestinations/CustomDestinations).

- **Artifacts / inputs:** Jump Lists: entries, LNK references, timestamps, AppIDs.
- **Matrix supported inputs:** AutomaticDestinations/CustomDestinations

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `1.5.0.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe` — verified exists (file); file_version=1.5.0.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe" -h` | ran | 0 | stdout 2812 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\JLECmd.exe -h` (exit 0):

```text
Description:
  JLECmd version 1.5.0.0
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/JLECmd
  
  Examples: JLECmd.exe -f "C:\Temp\f01b4d95cf55d32a.customDestinations-ms" --mp
  	  JLECmd.exe -f "C:\Temp\f01b4d95cf55d32a.automaticDestinations-ms" --json "D:\jsonOutput" --jsonpretty
  	  JLECmd.exe -d "C:\CustomDestinations" --csv "c:\temp" --html "c:\temp" -q
  	  JLECmd.exe -d "C:\Users\e\AppData\Roaming\Microsoft\Windows\Recent" --dt "ddd yyyy MM dd HH:mm:ss.fff" 
  	
  	  Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes
  

Usage:
  JLECmd [options]

Options:
  -f <f>             File to process. Either this or -d is required
  -d <d>             Directory to recursively process. Either this or -f is required
  --all              Process all files in directory vs. only files matching *.automaticDestinations-ms or *.customDestinations-ms [default: False]
  --csv <csv>        Directory to save CSV formatted results to. This or --json required unless --de or --body is specified
  --csvf <csvf>      File name to save CSV formatted results to. When present, overrides default name
  --json <json>      Directory to save json representation to. Use --pretty for a more human readable layout
  --html <html>      Directory to save xhtml formatted results to. Be sure to include the full path in double quotes
  --pretty           When exporting to json, use a more human readable layout [default: False]
  -q                 Only show the filename being processed vs all output. Useful to speed up exporting to json and/or csv [default: False]
  --ld               Include more information about lnk files [default: False]
  --fd               Include full information about lnk files (Alternatively, dump lnk files using --dumpTo and process with LECmd) [default: False]
  --appIds <appIds>  Path to file containing AppIDs and descriptions (appid|description format). New appIds are added to the built-in list, existing appIds will have their descriptions updated
  --dumpTo <dumpTo>  Directory to save exported lnk files
  --dt <dt>          The custom date/time format to use when displaying timestamps. See https://goo.gl/CNVq0k for options. Default is: yyyy-MM-dd HH:mm:ss [default: yyyy-MM-dd HH:mm:ss]
  --mp               Display higher precision for timestamps [default: False]
  --withDir          When true, show contents of Directory not accounted for in DestList entries [default: False]
  --debug            Show debug information during processing [default: False]
  --trace            Show trace information during processing [default: False]
  --version          Show version information
  -?, -h, --help     Show help and usage information
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `JLECmd.exe -h  (verified)`
- `JLECmd.exe -f "<jumplist>" --csv <outdir>  (inventory baseline; -f verified in help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\jlecmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "JLECmd" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\jlecmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/JLECmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

