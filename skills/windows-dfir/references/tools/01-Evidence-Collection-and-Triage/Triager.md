# Triager

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/Triager.md`

## Purpose and supported forensic artifacts

DFIR triage automation that runs parsers over collected triage archives/directories and searches IOCs.

- **Artifacts / inputs:** Triage output from Velociraptor/UAC/Aralez profiles, zip/tar.gz collections.
- **Matrix supported inputs:** live triage profiles / target paths

## Installed version and verified executable path

- **Inventory version:** `0.0.3`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe` — verified exists (file)
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Standalone PyInstaller exe (197 MB)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe" --help` | ran | 0 | stdout 4288 / stderr 0 chars |
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe" --version` | ran | 0 | stdout 58 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe --help` (exit 0):

```text
usage: Triager.exe [-h] [-V] [--workers WORKERS] [-d DIR] [--search SEARCH]
                   [--find-iocs FIND_IOCS] [--save-iocs SAVE_IOCS]
                   [--search-case-sensitive]
                   [--search-max-hits SEARCH_MAX_HITS] [-z ZIP]
                   [--profile {aralez,uac,velociraptor}] [-c CONFIG]
                   [--root ROOT] [-o OUTPUT] [--compress] [--skip-large-files]
                   [--max-file-size-mb MAX_FILE_SIZE_MB]
                   [--exclude-parser NAME] [--list-parsers] [--update] [--web]
                   [--port PORT] [--host HOST] [--no-browser]
                   [--data-dir DATA_DIR]

DFIR triage automation

options:
  -h, --help            show this help message and exit
  -V, --version         show program's version number and exit
  --workers WORKERS     Number of worker threads for running parsers in
                        parallel (0 = auto). (default: 0)
  -d, --dir DIR         Existing OUTPUT directory to post-process (use with
                        --search or --find-iocs) (default: None)
  --search SEARCH       Search for a string in the OUTPUT directory (use with
                        -d/--dir). Prints path:line:content. (default: None)
  --find-iocs FIND_IOCS
                        Search for common malicious IOCs from a text file (one
                        IOC per line). Use with -d/--dir. (default: None)
  --save-iocs SAVE_IOCS
                        Directory where IOC hits will be saved (one file per
                        IOC). If not set, results are only printed. (default:
                        None)
  --search-case-sensitive
                        Make --search case sensitive (default: False)
  --search-max-hits SEARCH_MAX_HITS
                        Stop after N hits (0 = no limit) (default: 0)
  -z, --zip ZIP         ZIP or tar.gz archive containing the triage
                        collection. Extracted to a temp folder for processing.
                        (default: None)
  --profile {aralez,uac,velociraptor}
                        Built-in triage collection profile to use when
                        -c/--config is not given. (default: velociraptor)
  -c, --config CONFIG   Path to an external config.yml file. Overrides
                        --profile if given. (default: None)
  --root ROOT           Override triage root path for this run (directory
                        path) (default: None)
  -o, --output OUTPUT   Output directory to create (must not exist). Required
                        unless using --search/--find-iocs with -d. (default:
                        None)
  --compress            After processing, zip the whole output directory into
                        <output_directory>.zip alongside it. (default: False)
  --skip-large-files    Don't extract files from --zip larger than --max-file-
                        size-mb. (default: False)
  --max-file-size-mb MAX_FILE_SIZE_MB
                        Size threshold in MB used with --skip-large-files.
                        (default: 1024)
  --exclude-parser NAME
                        Skip a parser (comma-separated, or repeat the flag).
                        See --list-parsers. (defa
...[truncated; run the installed command with -h for full options]
```

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Triager\Triager.exe --version` (exit 0):

```text
Triager 0.0.3 by Cristian Souza (cristianmsbr@gmail.com)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `Triager.exe --help  (verified)`
- `Triager.exe -h / -V  (verified options)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN (CLI help shown)
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Elevation for protected hives

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\triager\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Triager" --tool-version "0.0.3" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\triager\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/cristianzsh/triager
- Download URL recorded: https://github.com/cristianzsh/triager/releases/download/0.0.3/Triager.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

