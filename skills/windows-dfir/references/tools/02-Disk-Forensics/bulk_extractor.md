# bulk_extractor

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/02-Disk-Forensics/bulk_extractor.md`

## Purpose and supported forensic artifacts

High-speed bulk data scanner extracting strings/features from raw disk/memory images without parsing the filesystem.

- **Artifacts / inputs:** Raw images: emails, URLs, domains, IPs, credit card patterns, features.
- **Matrix supported inputs:** disk image/files

## Installed version and verified executable path

- **Inventory version:** `2.2.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Standalone executable
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe" -h` | ran | 1 | stdout 8989 / stderr 0 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe" -V` | ran | 0 | stdout 21 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\02-Disk-Forensics\bulk_extractor\bulk_extractor64.exe -h` (exit 1):

```text
bulk_extractor version 2.2.0: A high-performance flexible digital forensics program.
Usage:
  bulk_extractor [OPTION...] image_name

  -A, --offset_add arg          Offset added (in bytes) to feature locations 
                                (default: 0)
  -b, --banner_file arg         Path of file whose contents are prepended to 
                                top of all feature files
  -C, --context_window arg      Size of context window reported in bytes 
                                (default: 16)
  -d, --debug                   enable debug-level diagnostic logging
  -E, --enable_exclusive arg    disable all scanners except the one specified. 
                                Same as -x all -E scanner.
  -e, --enable arg              enable a scanner (can be repeated)
  -x, --disable arg             disable a scanner (can be repeated)
  -f, --find arg                search for a pattern (can be repeated)
  -F, --find_file arg           read patterns to search from a file (can be 
                                repeated)
      --find-case-sensitive     make -f and -F patterns case-sensitive
  -G, --pagesize arg            page size in bytes (default: 16777216)
  -g, --marginsize arg          margin size in bytes (default: 4194304)
  -j, --threads arg             number of threads (default: 32)
  -J, --no_threads              read and process data in the primary thread
  -M, --max_depth arg           max recursion depth (default: 12)
      --max_bad_alloc_errors arg
                                max bad allocation errors (default: 3)
      --max_minute_wait arg     maximum number of minutes to wait until all 
                                data are read (default: 60)
      --log-level arg           diagnostic log level: trace, debug, info, 
                                warning, error, critical, or off
      --log-file arg            diagnostic log file (default: 
                                <outdir>/bulk_extractor.log)
      --notify_main_thread      Display notifications in the main thread after 
                                phase1 completes. Useful for running with 
                                ThreadSanitizer
      --notify_async            Display notifications asynchronously (default)
      --dedupe-mode arg         duplicate processing mode: 0=none, 1=ZIP 
                                recursion, 2=legacy (default) (default: 2)
  -o, --outdir arg              output directory [REQUIRED]
  -P, --scanner_dir arg         directories for scanner shared libraries (can 
                                be repeated). Default directories include 
                                /usr/local/lib/bulk_extractor, 
                                /usr/lib/bulk_extractor and any directories 
                                specified in the BE_PATH environment variable.
  -p, --path arg                print the value of <path>[:length][/h][/r] with 
                                optional length, hex output, or raw output.
  -q, --quit                    no status or performance output
  -r, --alert_list arg          file to read alert list from
  -R, --recurse                 treat image file as a directory to recursively 
   
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `bulk_extractor64.exe -h  (verified)`
- `bulk_extractor64.exe -V  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** txt,json,xml,zip
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL, XML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- Probe `['-h']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\bulk-extractor\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "bulk_extractor" --tool-version "2.2.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\bulk-extractor\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/simsong/bulk_extractor
- Download URL recorded: https://github.com/simsong/bulk_extractor/releases/download/v2.2.0/bulk_extractor64.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

