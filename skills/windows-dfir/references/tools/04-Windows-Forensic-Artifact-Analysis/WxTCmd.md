# WxTCmd

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/WxTCmd.md`

## Purpose and supported forensic artifacts

Parses Windows Timeline ActivitiesCache.db.

- **Artifacts / inputs:** ActivitiesCache.db; application/activity history and timestamps.
- **Matrix supported inputs:** Windows Timeline `ActivitiesCache.db` (SQLite); not Windows Search `Windows.edb`

## Installed version and verified executable path

- **Inventory version:** `bundled (2023 suite)`
- **Verified file/version output:** `0.6.0.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe` — verified exists (file); file_version=0.6.0.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe" -h` | ran | 0 | stdout 791 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\WxTCmd.exe -h` (exit 0):

```text
WxTCmd version 0.6.0.0

Author: Eric Zimmerman (saericzimmerman@gmail.com)
https://github.com/EricZimmerman/WxTCmd

	f		File to process. Required
	csv		Directory to save CSV formatted results to. Be sure to include the full path in double quotes
	dt		The custom date/time format to use when displaying timestamps. See https://goo.gl/CNVq0k for options. Default is: yyyy-MM-dd HH:mm:ss

Examples: WxTCmd.exe -f "C:\Users\eric\AppData\Local\ConnectedDevicesPlatform\L.eric\ActivitiesCache.db" --csv c:\temp
	 
	  Database files are typically found at 'C:\Users\<profile>\AppData\Local\ConnectedDevicesPlatform\L.<profile>\ActivitiesCache.db'
	
	  Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

-f is required. Exiting
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `WxTCmd.exe -h  (verified)`
- `WxTCmd.exe -f "<ActivitiesCache.db>" --csv <outdir>  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats:** Windows Timeline SQLite `ActivitiesCache.db`
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations:** WxTCmd does not parse the Windows Search ESE database `Windows.edb`; route that artifact to the separately classified manual/future-ESE-parser path.

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\wxtcmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "WxTCmd" --tool-version "bundled (2023 suite)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\wxtcmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/WxTCmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

## Phase 5C.2 validation

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.2 against retained Windows benign fixture output).

- **Execution status:** `PROCESSING_VALIDATED`.
- **Fixture:** public benign `ActivitiesCache.db` (Win10 BelkasoftCTF, SHA256 `2ae1b2312584eadf02f3c52470c457ddb16bb71876a0ffd3516529d0996e0454`, from WxTCmd test data; gzip source `9bdce926...`) processed on Windows: **62 Activity rows + 169 Activity_PackageIDs rows**.
- **Parser:** `wxtcmd_csv_bundle_v1` (two selectors: `*_Activity.csv`, `*_Activity_PackageIDs.csv`); original columns preserved, timestamps mapped for Activity start/end/modified/expiration and package expiration.
- **Profile:** `wxt-comprehensive`.


