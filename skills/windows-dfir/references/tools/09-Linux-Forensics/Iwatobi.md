# Iwatobi

**Category:** `09-Linux-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/09-Linux-Forensics/Iwatobi.md`

## Purpose and supported forensic artifacts

Linux forensics collector CLI (help/version verified; Windows binary).

- **Artifacts / inputs:** Linux artifact collection/parsing; usage to verify for target.
- **Matrix supported inputs:** Linux filesystem root/artifacts

## Installed version and verified executable path

- **Inventory version:** `1.0.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled rules/config/art
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe" --version` | ran | 0 | stdout 34 / stderr 0 chars |
| `"D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe" --help` | ran | 0 | stdout 589 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe --help` (exit 0):

```text
[0m[38;2;0;255;0m
┏━━┳┓┏┓┏┳━━━┳━━━━┳━━━┳━━┓┏━━┓
┗┓┏┫┃┃┃┃┃┏━┓┃┏┓┏┓┃┏━┓┃┏┓┃┗┓┏┛
 ┃┃┃┃┃┃┃┃┃ ┃┣┛┃┃┗┫┃ ┃┃┗┛┗┓┃┃
 ┃┃┃┗┛┗┛┃┗━┛┃ ┃┃ ┃┃ ┃┃┏━┓┃┃┃
┏┛┗╋┓┏┓┏┫┏━┓┃ ┃┃ ┃┗━┛┃┗━┛┣┛┗┓
┗━━┛┗┛┗┛┗┛ ┗┛ ┗┛ ┗━━━┻━━━┻━━┛
   by Yamato Security 
[0m
Version: 1.0.0 (CODE BLUE Release)

Linux Log Threat Detection and Fast Forensics

Usage: iwatobi <COMMAND>

Commands:
  dfir-timeline  Creates a DFIR timeline from Linux logs
  list-profiles  Lists the output profiles
  help           Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

Captured from `D:\DFIR-Tools\09-Linux-Forensics\Iwatobi\iwatobi-1.0.0-win-x64.exe --version` (exit 0):

```text
iwatobi 1.0.0 (CODE BLUE Release)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `iwatobi-1.0.0-win-x64.exe --version  (verified)`
- `iwatobi-1.0.0-win-x64.exe --help  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN (help output only)
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Limited validation

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\iwatobi\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Iwatobi" --tool-version "1.0.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\iwatobi\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/iwatobi
- Download URL recorded: https://github.com/Yamato-Security/iwatobi/releases/download/v1.0.0/iwatobi-1.0.0-win-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

