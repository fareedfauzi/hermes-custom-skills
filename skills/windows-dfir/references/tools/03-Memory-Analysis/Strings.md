# Strings

**Category:** `03-Memory-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** synthetic-processing-validated + invocation-verified  
**Card path:** `references/tools/03-Memory-Analysis/Strings.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Sysinternals strings utility extracting printable strings from files; synthetic processing verified.

- **Artifacts / inputs:** Binary files, memory images, carves; string extraction.
- **Matrix supported inputs:** binary files

## Installed version and verified executable path

- **Inventory version:** `Sysinternals (bundled); GNU binutils (msys64)`
- **Verified file/version output:** `2.54`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe` — verified exists (file); file_version=2.54
- `C:\msys64\mingw32\bin\strings.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Part of SysinternalsSuite / msys64
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe" -accepteula -n 6 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 0 | stdout 211 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\strings64.exe -accepteula -n 6 D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 0):

```text
Strings v2.54 - Search for ANSI and Unicode strings in binary images.
Copyright (C) 1999-2021 Mark Russinovich
Sysinternals - www.sysinternals.com

SYNTHETIC-SMALL-COPY-A
o4tBg]
$$L=?_
dcwL+C\
Ab9F9d
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `strings64.exe -accepteula -n 6 <file>  (synthetic-processing verified; EULA accepted non-interactively)`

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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\strings\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Strings" --tool-version "Sysinternals (bundled); GNU binutils (msys64)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\strings\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://learn.microsoft.com/sysinternals/downloads/strings
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

