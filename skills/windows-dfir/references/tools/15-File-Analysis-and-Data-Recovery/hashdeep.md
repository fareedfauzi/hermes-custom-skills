# hashdeep

**Category:** `15-File-Analysis-and-Data-Recovery`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** synthetic-processing-validated + invocation-verified  
**Card path:** `references/tools/15-File-Analysis-and-Data-Recovery/hashdeep.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Hashing utility with recursive manifests and multi-hash support (synthetic SHA256 processing verified).

- **Artifacts / inputs:** Files/directories; MD5/SHA1/SHA256 manifests and auditing.
- **Matrix supported inputs:** files/directories

## Installed version and verified executable path

- **Inventory version:** `4.4`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled accompanying hash utilities (md5deep64.exe, sha256deep64.exe, etc.)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe" -h` | ran | 0 | stdout 1299 / stderr 0 chars |
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe" -c sha256 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 0 | stdout 506 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe -h` (exit 0):

```text
hashdeep64.exe version 4.4 by Jesse Kornblum and Simson Garfinkel.
C:\> hashdeep64.exe [OPTION]... [FILES]...
-c <alg1,[alg2]> - Compute hashes only. Defaults are MD5 and SHA-256
                   legal values: md5,sha1,sha256,tiger,whirlpool,
-p <size> - piecewise mode. Files are broken into blocks for hashing
-r        - recursive mode. All subdirectories are traversed
-d        - output in DFXML (Digital Forensics XML)
-k <file> - add a file of known hashes
-a        - audit mode. Validates FILES against known hashes. Requires -k
-m        - matching mode. Requires -k
-x        - negative matching mode. Requires -k
-w        - in -m mode, displays which known file was matched
-M and -X act like -m and -x, but display hashes of matching files
-e        - compute estimated time remaining for each file
-s        - silent mode. Suppress all error messages
-b        - prints only the bare name of files; all path information is omitted
-l        - print relative paths for filenames
-i/-I     - only process files smaller than the given threshold
-o        - only process certain types of files. See README/manpage
-v        - verbose mode. Use again to be more verbose
-d        - output in DFXML; -W FILE - write to FILE.
-j <num>  - use num threads (default 32)
```

Captured from `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe -c sha256 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 0):

```text
%%%% HASHDEEP-1.0
%%%% size,sha256,filename
## Invoked from: D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep
## D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep> D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\hashdeep\hashdeep64.exe -c sha256 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin
## 
1045,348069adc64cd54804b85f8d3f0a057c3c0238d71af1a7618062c868d8a49ac3,D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `hashdeep64.exe -h  (verified)`
- `hashdeep64.exe -c sha256 <synthetic_file>  (synthetic-processing verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** txt,csv
- **Output formats (Phase 4A / help-derived):** help mentions: XML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\hashdeep\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "hashdeep" --tool-version "4.4" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\hashdeep\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/jessek/hashdeep
- Download URL recorded: https://github.com/jessek/hashdeep/releases/download/v4.4/md5deep-4.4.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

