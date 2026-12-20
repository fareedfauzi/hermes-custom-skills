# ExifTool

**Category:** `14-Email-and-Document-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/14-Email-and-Document-Forensics/ExifTool.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Metadata extraction tool (ShareX-bundled exiftool.exe; version verified; synthetic file gave unknown file type as expected).

- **Artifacts / inputs:** Files/media metadata: EXIF, document properties, timestamps.
- **Matrix supported inputs:** files (images/docs/media)

## Installed version and verified executable path

- **Inventory version:** `bundled with ShareX`
- **Verified file/version output:** `1.6, 13.29, [System]        File Permissions                : -rw-rw-rw-`
- `C:\Program Files\ShareX\exiftool.exe` — verified exists (file); file_version=1.6; product_version=13.29

## Required dependencies and privileges

- **Dependencies:** Bundled with ShareX installation
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\ShareX\exiftool.exe" -ver` | ran | 0 | stdout 7 / stderr 0 chars |
| `"C:\Program Files\ShareX\exiftool.exe" -a -G1 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 1 | stdout 664 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\ShareX\exiftool.exe -a -G1 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 1):

```text
[ExifTool]      ExifTool Version Number         : 13.29
[ExifTool]      Error                           : Unknown file type
[System]        File Name                       : synthetic_small.bin
[System]        Directory                       : D:/DFIR-Cases/_validation/phase4c-20261215/synthetic_sources
[System]        File Size                       : 1045 bytes
[System]        File Modification Date/Time     : 2026:12:15 23:34:51+08:00
[System]        File Access Date/Time           : 2026:12:15 23:38:47+08:00
[System]        File Creation Date/Time         : 2026:12:15 23:34:51+08:00
[System]        File Permissions                : -rw-rw-rw-
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `exiftool.exe -ver  (verified; reports 13.29)`
- `exiftool.exe -a -G1 <file>  (syntax verified on synthetic .bin; unknown file type returned as expected)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,json,xml,csv
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Bundled with ShareX

## Common errors and troubleshooting

- Probe `['-a', '-G1', 'D:\\DFIR-Cases\\_validation\\phase4c-20261215\\synthetic_sources\\synthetic_small.bin']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\exiftool\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "ExifTool" --tool-version "bundled with ShareX" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\exiftool\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://exiftool.org/
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

