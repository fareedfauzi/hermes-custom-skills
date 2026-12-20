# YARA-X

**Category:** `08-Compromise-Assessment`  
**Phase 4A readiness/status:** `NEEDS_DEPENDENCY_RESOLUTION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified (Python package import/version probe only; no CLI entry verified)  
**Card path:** `references/tools/08-Compromise-Assessment/YARA-X.md`

## Purpose and supported forensic artifacts

YARA-X Python package present (import verified; version attr unavailable); no CLI entry verified.

- **Artifacts / inputs:** Next-gen YARA rules; Python API only currently.
- **Matrix supported inputs:** files/process memory

## Installed version and verified executable path

- **Inventory version:** `1.22.1`
- **Verified file/version output:** not available from metadata/probe
- `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\yara_x` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Python 3.11
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe" -c "import yara_x; print(getattr(yara_x,"__version__","unknown")); print(yara_x.__file__)"` | ran | 0 | stdout 99 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe -c import yara_x; print(getattr(yara_x,"__version__","unknown")); print(yara_x.__file__)` (exit 0):

```text
unknown
C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\yara_x\__init__.py
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `python -c \"import yara_x; yara_x.compile('<rules>')\"  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** matches
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Python package only; CLI entry not verified
- Library/package only unless a verified CLI entry is established; do not present Python import as a production CLI.

## Common errors and troubleshooting

- Python `yara_x` imports but `__version__` not exposed; no CLI entry verified; dependency flag remains.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\yara-x\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "YARA-X" --tool-version "1.22.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\yara-x\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/VirusTotal/yara-x
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

