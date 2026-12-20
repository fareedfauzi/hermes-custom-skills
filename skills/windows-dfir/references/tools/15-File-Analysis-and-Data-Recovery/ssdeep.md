# ssdeep

**Category:** `15-File-Analysis-and-Data-Recovery`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** synthetic-processing-validated + invocation-verified  
**Card path:** `references/tools/15-File-Analysis-and-Data-Recovery/ssdeep.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Context-triggered piecewise hashing for similarity (synthetic processing verified).

- **Artifacts / inputs:** Files; fuzzy hash comparison.
- **Matrix supported inputs:** files

## Installed version and verified executable path

- **Inventory version:** `2.14.1`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled fuzzy.dll alongside exe
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe" -V` | ran | 0 | stdout 9 / stderr 0 chars |
| `"D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe" D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 0 | stdout 224 / stderr 75 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\15-File-Analysis-and-Data-Recovery\ssdeep\ssdeep.exe D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 0):

```text
ssdeep,1.1--blocksize:hash:hash,filename

12:H6dlv88Smj1MKbRiohf5Te9TogKbnnkZgtq/kuDcUlezO67Uc9wcYVfEWx89qalB:HcTyKbdhM98gKbnkKMDc9LwqQib,"D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin"


ssdeep: Did not process files large enough to produce meaningful results
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `ssdeep.exe -V  (verified)`
- `ssdeep.exe <synthetic_file>  (synthetic-processing verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\ssdeep\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "ssdeep" --tool-version "2.14.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\ssdeep\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/ssdeep-project/ssdeep
- Download URL recorded: https://github.com/ssdeep-project/ssdeep/releases/download/release-2.14.1/ssdeep-2.14.1-win32-binary.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

