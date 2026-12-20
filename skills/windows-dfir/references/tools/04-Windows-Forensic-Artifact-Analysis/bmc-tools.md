# bmc-tools

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified (help via Python 3.11)  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/bmc-tools.md`

## Purpose and supported forensic artifacts

ANSSI RDP Bitmap Cache parser extracting cached bitmaps from BMCache files; help verified via Python 3.11.

- **Artifacts / inputs:** RDP Bitmap Cache (.bmc/.bin) files or directories.
- **Matrix supported inputs:** Chrome/Chromium cache (WebCache)

## Installed version and verified executable path

- **Inventory version:** `3.05 (script 2026-08-04)`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Python 3.11 (stdlib only; no extra packages required)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py` | source inspection | — | script source excerpt captured (first 6000 chars) |
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py" -h` | error | — | stdout ? / stderr ? chars |
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py" C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe bmc-tools.py -h` | ran | 0 | stdout 840 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\bmc-tools\bmc-tools.py C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe bmc-tools.py -h` (exit 0):

```text
usage: bmc-tools.py [-h] -s SRC -d DEST [-c COUNT] [-v] [-o] [-b] [-w WIDTH]
                    [-k]

RDP Bitmap Cache parser (v. 3.05, 2026/08/04)

options:
  -h, --help            show this help message and exit
  -s SRC, --src SRC     Specify the BMCache file or directory to process.
  -d DEST, --dest DEST  Specify the directory where to store the extracted
                        bitmaps.
  -c COUNT, --count COUNT
                        Only extract the given number of bitmaps.
  -v, --verbose         Determine the amount of information displayed.
  -o, --old             Extract the old bitmap data found in the BMCache file.
  -b, --bitmap          Provide a big bitmap aggregating all of the tiles.
  -w WIDTH, --width WIDTH
                        Specify the number of tiles per line of the aggregated
                        bitmap (default=64).
  -k, --kape            Use this option to split out the different inputs into
                        separate folders
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `python bmc-tools.py -h  (verified via Python 3.11)`
- `python bmc-tools.py -s <src> -d <dest>  (flags from verified help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json?
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Python 3 script

## Common errors and troubleshooting

- Probe `[]` returned `read_ok` (interactive/no output; see probe table).
- Probe `['-h']` returned `error`: [WinError 193] %1 is not a valid Win32 application

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\bmc-tools\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "bmc-tools" --tool-version "3.05 (script 2026-08-04)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\bmc-tools\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/ANSSI-FR/bmc-tools
- Download URL recorded: https://codeload.github.com/ANSSI-FR/bmc-tools/zip/refs/heads/master
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

