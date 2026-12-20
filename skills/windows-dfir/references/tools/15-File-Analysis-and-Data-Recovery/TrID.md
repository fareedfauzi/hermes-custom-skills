# TrID

**Category:** `15-File-Analysis-and-Data-Recovery`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** synthetic-processing-validated + invocation-verified  
**Card path:** `references/tools/15-File-Analysis-and-Data-Recovery/TrID.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

File type identification using definitions database (synthetic file processing verified).

- **Artifacts / inputs:** Unknown files; identifies types by content signatures.
- **Matrix supported inputs:** files

## Installed version and verified executable path

- **Inventory version:** `2.24`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** triddefs.trd placed alongside trid.exe
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe" -?` | ran | 1 | stdout 681 / stderr 0 chars |
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe" D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 0 | stdout 362 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe -?` (exit 1):

```text
TrID/32 - File Identifier v2.24 - (C) 2003-16 By M.Pontello

Usage: TrID <[path]filespec(s)...> [-ae|-ce] [-d:file] [-ns] [-n:nn]
                                   [-@] [-v] [-w] [-?]

Where: <filespec> Files to identify/analyze
       -ae        Add guessed extension to filename
       -ce        Change filename extension
       -d:file    Use the specified defs package
       -ns        Disable unique strings check
       -n:nn      Number of matches to show (default: 5)
       -@         Read file list from stdin
       -v         Verbose mode - display def name, author, etc.
       -w         Wait for a key before exiting
       -?         This help!
```

Captured from `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\TrID\trid.exe D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 0):

```text
TrID/32 - File Identifier v2.24 - (C) 2003-16 By M.Pontello
Definitions found:  22930
Analyzing...

Collecting data from file: D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin
 41.6% (.SYN) FL Studio SimSynth Preset (5000/1)
 33.3% (.) Future Composer SynthSound (4000/1)
 25.0% (.SNG) Synder SNG-Player module (3000/1)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `trid.exe -?  (verified)`
- `trid.exe <synthetic_file>  (synthetic-processing verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- Probe `['-?']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\trid\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "TrID" --tool-version "2.24" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\trid\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://mark0.net/soft-trid-e.html
- Download URL recorded: https://mark0.net/download/trid_w32.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

