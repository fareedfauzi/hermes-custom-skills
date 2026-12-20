# AmcacheParser

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/AmcacheParser.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Parses Amcache.hve application execution/install metadata.

- **Artifacts / inputs:** Amcache.hve registry hive.
- **Matrix supported inputs:** Amcache.hve

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `1.5.1.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe` — verified exists (file); file_version=1.5.1.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe" -h` | ran | 0 | stdout 1917 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\AmcacheParser.exe -h` (exit 0):

```text
Description:
  AmcacheParser version 1.5.1.0
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/AmcacheParser
  
  Examples: AmcacheParser.exe -f "C:\Temp\amcache\AmcacheWin10.hve" --csv C:\temp
  	    AmcacheParser.exe -f "C:\Temp\amcache\AmcacheWin10.hve" -i --csv C:\temp --csvf foo.csv
  	    AmcacheParser.exe -f "C:\Temp\amcache\AmcacheWin10.hve" -w "c:\temp\whitelist.txt" --csv C:\temp
  	
  	    Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

Usage:
  AmcacheParser [options]

Options:
  -f <f> (REQUIRED)       Amcache.hve file to parse
  -i                      Include file entries for Programs entries [default: False]
  -w <w>                  Path to file containing SHA-1 hashes to *exclude* from the results. Blacklisting overrides whitelisting
  -b <b>                  Path to file containing SHA-1 hashes to *include* from the results. Blacklisting overrides whitelisting
  --csv <csv> (REQUIRED)  Directory to save CSV formatted results to. Be sure to include the full path in double quotes
  --csvf <csvf>           File name to save CSV formatted results to. When present, overrides default name
  --dt <dt>               The custom date/time format to use when displaying time stamps. See https://goo.gl/CNVq0k for options [default: yyyy-MM-dd HH:mm:ss]
  --mp                    Display higher precision for time stamps [default: False]
  --nl                    When true, ignore transaction log files for dirty hives. Default is FALSE
                           [default: False]
  --debug                 Show debug information during processing [default: False]
  --trace                 Show trace information during processing [default: False]
  --version               Show version information
  -?, -h, --help          Show help and usage information
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `AmcacheParser.exe -h  (verified)`
- `AmcacheParser.exe -f "<Amcache.hve>" --csv <outdir>  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\amcacheparser\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "AmcacheParser" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\amcacheparser\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/AmcacheParser
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

