# SrumECmd

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/SrumECmd.md`

## Purpose and supported forensic artifacts

Parses SRUM database (SRUDB.dat) into structured output, optionally resolving network names with SOFTWARE hive.

- **Artifacts / inputs:** SRUDB.dat + SOFTWARE hive; per-app resource/network usage.
- **Matrix supported inputs:** SOFTWARE hive + SRUDB.dat

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `0.5.1.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe` — verified exists (file); file_version=0.5.1.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe" -h` | ran | 0 | stdout 1435 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\SrumECmd.exe -h` (exit 0):

```text
Description:
  SrumECmd version 0.5.1.0
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/Srum
  
  Examples: SrumECmd.exe -f "C:\Temp\SRUDB.dat" -r "C:\Temp\SOFTWARE" --csv "C:\Temp\" 
  	    SrumECmd.exe -f "C:\Temp\SRUDB.dat" --csv "c:\temp"
  	    SrumECmd.exe -d "C:\Temp" --csv "c:\temp"
  	 
  	    Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes
  

Usage:
  SrumECmd [options]

Options:
  -f <f>                  SRUDB.dat file to parse
  -r <r>                  SOFTWARE hive to process. This is optional, but recommended
  -d <d>                  Directory to recursively process, looking for SRUDB.dat and SOFTWARE hive. This mode is primarily used with KAPE so both SRUDB.dat and SOFTWARE hive can be located
  --csv <csv> (REQUIRED)  Directory to save CSV formatted results to. Be sure to include the full path in double quotes
  --dt <dt>               The custom date/time format to use when displaying time stamps. See https://goo.gl/CNVq0k for options
                           [default: yyyy-MM-dd HH:mm:ss]
  --debug                 Show debug information during processing [default: False]
  --trace                 Show trace information during processing [default: False]
  --version               Show version information
  -?, -h, --help          Show help and usage information
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `SrumECmd.exe -h  (verified)`
- `SrumECmd.exe -f "<SRUDB.dat>" -r "<SOFTWARE>" --csv <outdir>  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json,db
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Maps SIDs to users

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\srumecmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "SrumECmd" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\srumecmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/SrumECmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

## Phase 5C.2 validation

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.2 against retained Windows benign fixture output).

- **Execution status:** `PROCESSING_VALIDATED`.
- **Adapter command:** `SrumECmd.exe -f <SRUDB.dat> --csv <output_dir>` (fixed: removed unsupported `--csvf` option; `--csv` is a directory).
- **Benign fixture:** public SRUDB.dat (Win10 BelkasoftCTF clean, SHA256 `b2c06003c6763b1f15272381f5d3f077264168975ee0aa8d08bac92e1c99e796`, DFIRArtifactMuseum MIT) processed on Windows; CSV tables normalized to **6,811 records** (AppResourceUseInfo 2,087; AppTimelineProvider 4,107; EnergyUsage 1; NetworkConnections 50; NetworkUsages 465; PushNotifications 0; vfuprov 101).
- **Parser:** `srumecmd_csv_v1`; preserves every original CSV column and source table filename; a missing PushNotifications table reported by the tool is retained in raw logs and yields zero rows, not a parser failure.
- **Profile:** `srum-comprehensive`.


