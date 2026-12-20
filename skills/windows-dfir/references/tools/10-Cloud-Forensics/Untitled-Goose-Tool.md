# Untitled Goose Tool

**Category:** `10-Cloud-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/10-Cloud-Forensics/Untitled-Goose-Tool.md`

## Purpose and supported forensic artifacts

CLI/Python tool for Microsoft cloud forensic collection (goosey.exe; help verified).

- **Artifacts / inputs:** M365/Azure logs via authenticated cloud access.
- **Matrix supported inputs:** M365/Azure logs

## Installed version and verified executable path

- **Inventory version:** `2.0.4 (develop snapshot)`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\10-Cloud-Forensics\Untitled-Goose-Tool\.venv\Scripts\goosey.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Dedicated venv (Python 3.11); pinned deps except yanked fire==0.7.0 -> 0.7.1 and lazr.uri==1.0.6 -> 4.0.0; installed offline from wheelhouse
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\10-Cloud-Forensics\Untitled-Goose-Tool\.venv\Scripts\goosey.exe" --help` | ran | 0 | stdout 0 / stderr 627 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\10-Cloud-Forensics\Untitled-Goose-Tool\.venv\Scripts\goosey.exe --help` (exit 0):

```text
INFO: Showing help with the command 'goosey -- --help'.

NAME
    goosey

SYNOPSIS
    goosey COMMAND

COMMANDS
    COMMAND is one of the following:

     auth
       Untitled Goose Tool Authentication

     honk
       Untitled Goose Tool Information Gathering

     autohonk
       Untitled Goose Tool Information Gathering. With auto authentication! This will never stop until you tell it to.

     conf
       Generate Configuration Files for Goose

     d4iot
       Gather d4iot Information

     csv
       Create csv files mapping GUIDs to text

     --version
       Display the version
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `goosey.exe --help  (verified; help in stderr)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** json,csv
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Python venv; live auth

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes (offline outputs)
- **Live system analysis:** No (live cloud APIs)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\untitled-goose-tool\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Untitled Goose Tool" --tool-version "2.0.4 (develop snapshot)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\untitled-goose-tool\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/cisagov/untitledgoosetool
- Download URL recorded: https://codeload.github.com/cisagov/untitledgoosetool/zip/refs/heads/develop
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

