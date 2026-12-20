# YARA

**Category:** `08-Compromise-Assessment`  
**Phase 4A readiness/status:** `NEEDS_DEPENDENCY_RESOLUTION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified (Python package import/version probe only; no CLI entry verified)  
**Card path:** `references/tools/08-Compromise-Assessment/YARA.md`

## Purpose and supported forensic artifacts

YARA pattern matching library (Python yara 4.5.4 verified) and yarac64.exe present; CLI yara.exe not confirmed.

- **Artifacts / inputs:** Rule compilation/matching over files/memory via Python or yarac.
- **Matrix supported inputs:** files/process memory

## Installed version and verified executable path

- **Inventory version:** `yara-python 4.5.4 / plyara 2.2.8 / yarac64.exe (Autopsy)`
- **Verified file/version output:** not available from metadata/probe
- `C:\Program Files\Autopsy-4.22.1\autopsy\yara\yarac64.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Python 3.11; bundled in Autopsy
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe" -c "import yara; print(getattr(yara,"__version__","unknown")); print(yara.__file__)"` | ran | 0 | stdout 103 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe -c import yara; print(getattr(yara,"__version__","unknown")); print(yara.__file__)` (exit 0):

```text
4.5.4
C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\yara.cp311-win_amd64.pyd
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `python -c \"import yara; yara.compile('<rules>')\"; yarac64.exe <rule> <out>  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** matches
- **Output formats (Phase 4A / help-derived):**  rule compile
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Only yara-python 4.5.4 + yarac64 verified; no yara.exe path validated
- Library/package only unless a verified CLI entry is established; do not present Python import as a production CLI.

## Common errors and troubleshooting

- Python `yara` 4.5.4 imports; `yarac64.exe` path recorded but `yara.exe` CLI not verified. Dependency flag remains in Phase 4A.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (if yara exe available)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\yara\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "YARA" --tool-version "yara-python 4.5.4 / plyara 2.2.8 / yarac64.exe (Autopsy)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\yara\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/VirusTotal/yara
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

