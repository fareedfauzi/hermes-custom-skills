# Dissect

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `UNKNOWN`  
**Interface:** `CMD/Python Library`  
**Verification level:** dependency-blocked / unverified (Python import probe ran but version attribute missing; no CLI found)  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/Dissect.md`

## Purpose and supported forensic artifacts

Python forensics framework (only dissect.cstruct Python package found; import probe raised AttributeError for __version__; no CLI found).

- **Artifacts / inputs:** Framework components for filesystems/artifacts; not operationally validated.
- **Matrix supported inputs:** UNKNOWN

## Installed version and verified executable path

- **Inventory version:** `dissect.cstruct 3.14`
- **Verified file/version output:** not available from metadata/probe
- `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Lib\site-packages\dissect` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Python 3.11
- **Privileges:** Administrator/elevated
- **SSH compatibility:** N/A

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe" -c "import dissect.cstruct; print(dissect.cstruct.__version__); print(dissect.cstruct.__file__)"` | ran | 1 | stdout 0 / stderr 149 chars |

## CLI syntax and supported parameters

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe -c import dissect.cstruct; print(dissect.cstruct.__version__); print(dissect.cstruct.__file__)` (exit 1):

```text
Traceback (most recent call last):
  File "<string>", line 1, in <module>
AttributeError: module 'dissect.cstruct' has no attribute '__version__'
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `python -c \"import dissect.cstruct\"  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** See tool documentation

## Common errors and troubleshooting

- Probe `['-c', 'import dissect.cstruct; print(dissect.cstruct.__version__); print(dissect.cstruct.__file__)']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).
- Python probe: `import dissect.cstruct` exists but `__version__` attribute absent (AttributeError); no `dissect` CLI found; status UNKNOWN/dependency unresolved.

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** UNKNOWN
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\dissect\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Dissect" --tool-version "dissect.cstruct 3.14" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\dissect\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/fox-it/dissect
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

