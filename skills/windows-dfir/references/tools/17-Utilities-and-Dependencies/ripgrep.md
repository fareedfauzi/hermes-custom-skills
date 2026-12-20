# ripgrep

**Category:** `17-Utilities-and-Dependencies`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** synthetic-processing-validated + invocation-verified  
**Card path:** `references/tools/17-Utilities-and-Dependencies/ripgrep.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Fast recursive regex search CLI (synthetic search verified).

- **Artifacts / inputs:** Text/log/CSV/JSON output files; pattern searching.
- **Matrix supported inputs:** files

## Installed version and verified executable path

- **Inventory version:** `bundled (VS Code / Antigravity)`
- **Verified file/version output:** not available from metadata/probe
- `C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe` — verified exists (file)
- `C:\Users\<USER>\AppData\Local\Programs\Antigravity IDE\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled with VS Code / Antigravity
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe" --version` | ran | 0 | stdout 75 / stderr 0 chars |
| `"C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe" -n SYNTHETIC D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 0 | stdout 56 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe --version` (exit 0):

```text
ripgrep 13.0.0 (rev af6b6c543b)
-SIMD -AVX (compiled)
+SIMD +AVX (runtime)
```

Captured from `C:\Program Files\Microsoft VS Code\resources\app\node_modules\@vscode\ripgrep\bin\rg.exe -n SYNTHETIC D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 0):

```text
binary file matches (found "\0" byte around offset 243)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `rg.exe --version  (verified)`
- `rg.exe -n SYNTHETIC <synthetic_file>  (synthetic-processing verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,json
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Bundled in VS Code

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\ripgrep\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "ripgrep" --tool-version "bundled (VS Code / Antigravity)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\ripgrep\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/BurntSushi/ripgrep
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

