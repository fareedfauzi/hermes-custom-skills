# MFTECmd

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/MFTECmd.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Eric Zimmerman MFTECmd parsing $MFT/$J/$Boot/$SDS/$I30 into structured rows.

- **Artifacts / inputs:** NTFS $MFT, $UsnJrnl, $Boot, $SDS, $I30.
- **Matrix supported inputs:** $MFT, $Boot, $J, $LogFile?

## Installed version and verified executable path

- **Inventory version:** `1.2.2.1`
- **Verified file/version output:** `1.2.2.1`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe` — verified exists (file); file_version=1.2.2.1
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Zimmerman .NET 6 runtime (bundled net6 folder)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe" -h` | ran | 0 | stdout 3829 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Zimmerman\MFTECmd.exe -h` (exit 0):

```text
Description:
  MFTECmd version 1.2.2.1
  
  Author: Eric Zimmerman (saericzimmerman@gmail.com)
  https://github.com/EricZimmerman/MFTECmd
  
  Examples: MFTECmd.exe -f "C:\Temp\SomeMFT" --csv "c:\temp\out" --csvf MyOutputFile.csv
  	    MFTECmd.exe -f "C:\Temp\SomeMFT" --csv "c:\temp\out"
  	    MFTECmd.exe -f "C:\Temp\SomeMFT" --json "c:\temp\jsonout"
  	    MFTECmd.exe -f "C:\Temp\SomeMFT" --body "c:\temp\bout" --bdl c
  	    MFTECmd.exe -f "C:\Temp\SomeMFT" --de 5-5
  	    MFTECmd.exe -f "c:\temp\SomeJ" --csv c:\temp
  	    MFTECmd.exe -f "c:\temp\SomeBoot"
  	    MFTECmd.exe -f "c:\temp\SomeSecure_SDS" --csv c:\temp
  	    MFTECmd.exe -f "c:\temp\SomeI30" --csv c:\temp
  	    Short options (single letter) are prefixed with a single dash. Long commands are prefixed with two dashes

Usage:
  MFTECmd [options]

Options:
  -f <f>           File to process ($MFT | $J | $Boot | $SDS | $I30). Required
  -m <m>           $MFT file to use when -f points to a $J file (Use this to resolve parent path in $J CSV output)
  --json <json>    Directory to save JSON formatted results to. This or --csv required unless --de or --body is specified
  --jsonf <jsonf>  File name to save JSON formatted results to. When present, overrides default name
  --csv <csv>      Directory to save CSV formatted results to. This or --json required unless --de or --body is specified
  --csvf <csvf>    File name to save CSV formatted results to. When present, overrides default name
  --body <body>    Directory to save bodyfile formatted results to. --bdl is also required when using this option
  --bodyf <bodyf>  File name to save body formatted results to. When present, overrides default name
  --bdl <bdl>      Drive letter (C, D, etc.) to use with bodyfile. Only the drive letter itself should be provided
  --blf            When true, use LF vs CRLF for newlines [default: False]
  --dd <dd>        Directory to save exported $MFT FILE record. --do is also required when using this option
  --do <do>        Offset of the $MFT FILE record to dump as decimal or hex. Ex: 5120 or 0x1400 Use --de or --debug to see offsets
  --de <de>        Dump full details for $MFT entry/sequence #. Format is 'Entry' or 'Entry-Seq' as decimal or hex. Example: 5, 624-5 or 0x270-0x5.
  --dr             When true, dump $MFT resident files to dir specified by --csv, in 'Resident' subdirectory. Files will be named '<EntryNumber>-<SequenceNumber>_<FileName>.bin'
  --fls            When true, displays contents of directory from $MFT specified by --de. Ignored when --de points to a file [default: False]
  --ds <ds>        Dump full details for Security Id from $SDS as decimal or hex. Example: 624 or 0x270
  --dt <dt>        The custom date/time format to use when displaying time stamps. See https://goo.gl/CNVq0k for options [default: yyyy-MM-dd HH:mm:ss.fffffff]
  --sn             Include DOS file name types in $MFT output [default: False]
  --fl             Generate condensed file listing of parsed $MFT contents. Requires --csv [default: False]
  --at             When true, include all timestamps from 0x30 attribute vs only when they differ from 0x10 in the $MFT [default: False]
  --rs             When tru
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `MFTECmd.exe -h  (verified)`
- `MFTECmd.exe -f "<$MFT>" --csv "<outdir>"  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json,body
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** USN parsing depends on $J

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\mftecmd\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "MFTECmd" --tool-version "1.2.2.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\mftecmd\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/EricZimmerman/MFTECmd
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

