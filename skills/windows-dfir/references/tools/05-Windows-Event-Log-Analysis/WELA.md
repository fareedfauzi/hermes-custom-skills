# WELA

> **PHASE 5C USER_EXCLUDED:** WELA is explicitly excluded from the active DFIR toolset. It is **not** a manual tool and must not be selected by automated discovery, routing, investigation profiles or execution. Its installation/config was backed up before this status change and was not physically deleted. This card is retained as a historical audit record only.

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 5C disposition:** `USER_EXCLUDED` (historical record retained)  
**Phase 4A readiness/status (historical):** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** source-inspected (script parameter block/help comment read; script not executed)  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/WELA.md`

## Purpose and supported forensic artifacts

Windows Event Log Analyzer PowerShell tool (source param block inspected; no execution in Phase 4D).

- **Artifacts / inputs:** EVTX/event log analysis and baseline/rule checks; configuration/action params.
- **Matrix supported inputs:** EVTX exports

## Installed version and verified executable path

- **Inventory version:** `3.1.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\WELA\WELA.ps1` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** config\ bundled JSON/CSV baselines
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\WELA\WELA.ps1` | source inspection | — | script source excerpt captured (first 6000 chars) |

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `powershell -ExecutionPolicy Bypass -File WELA.ps1 -Help  (script parameter -Help exists in inspected param block; not executed)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv/html reports
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** PowerShell script

## Common errors and troubleshooting

- Probe `[]` returned `read_ok` (interactive/no output; see probe table).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\wela\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "WELA" --tool-version "3.1.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\wela\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/WELA
- Download URL recorded: https://github.com/Yamato-Security/WELA/releases/download/v3.1.0/wela-3.1.0.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

