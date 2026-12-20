# PhotoRec

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/02-Disk-Forensics/PhotoRec.md`

## Purpose and supported forensic artifacts

File carving/recovery utility (help verified via /?; interactive).

- **Artifacts / inputs:** Disk images/devices: carved files by signature.
- **Matrix supported inputs:** disk images/devices

## Installed version and verified executable path

- **Inventory version:** `bundled (Autopsy 4.22.1)`
- **Verified file/version output:** `7.1`
- `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\photorec_win.exe` — verified exists (file); file_version=7.1

## Required dependencies and privileges

- **Dependencies:** Bundled with Autopsy
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\photorec_win.exe" /?` | ran | 0 | stdout 406 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\Autopsy-4.22.1\autopsy\photorec_exec\bin\photorec_win.exe /?` (exit 0):

```text
PhotoRec 7.1, Data Recovery Utility, July 2019
Christophe GRENIER <grenier@cgsecurity.org>
https://www.cgsecurity.org

Usage: photorec [/log] [/debug] [/d recup_dir] [file.dd|file.e01|device]
       photorec /version

/log          : create a photorec.log file
/debug        : add debug information

PhotoRec searches for various file formats (JPEG, Office...). It stores files
in the recup_dir directory.
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `photorec_win.exe /?  (verified; interactive recovery utility - no recovery run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** recovered files
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Disk path

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (device)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\photorec\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "PhotoRec" --tool-version "bundled (Autopsy 4.22.1)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\photorec\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://www.cgsecurity.org/wiki/PhotoRec
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

