# TLSH

**Category:** `15-File-Analysis-and-Data-Recovery`  
**Phase 4A readiness/status:** `NEEDS_DEPENDENCY_RESOLUTION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified (Python package import/version probe only; no CLI entry verified)  
**Card path:** `references/tools/15-File-Analysis-and-Data-Recovery/TLSH.md`

## Purpose and supported forensic artifacts

Trend Micro Locality Sensitive Hash Python package (import verified; no CLI found).

- **Artifacts / inputs:** Files via Python API; similarity hashing.
- **Matrix supported inputs:** UNKNOWN

## Installed version and verified executable path

- **Inventory version:** `py-tlsh 5.0.0`
- **Verified file/version output:** not available from metadata/probe
- `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\tlsh` — NOT FOUND on workstation at validation time

## Required dependencies and privileges

- **Dependencies:** Python 3.11
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe" -c "import tlsh; print(tlsh.__file__)"` | ran | 0 | stdout 96 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe -c import tlsh; print(tlsh.__file__)` (exit 0):

```text
C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\tlsh.cp311-win_amd64.pyd
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `python -c \"import tlsh; print(tlsh.hash(open('file','rb').read()))\"  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** See tool documentation
- Library/package only unless a verified CLI entry is established; do not present Python import as a production CLI.

## Common errors and troubleshooting

- `tlsh` Python extension imports; no `tlsh.exe` found; dependency flag remains.

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** UNKNOWN
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\tlsh\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "TLSH" --tool-version "py-tlsh 5.0.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\tlsh\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/trendmicro/tlsh
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

