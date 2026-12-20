# AppCompatProcessor

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `NEEDS_DEPENDENCY_RESOLUTION`  
**Interface:** `CMD`  
**Verification level:** dependency-blocked (no command verified; Phase 3 git/legacy dependency failure)  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/AppCompatProcessor.md`

## Purpose and supported forensic artifacts

Legacy Python tool for AppCompat/Shimcache processing; dependency resolution blocked (git unavailable; legacy Python requirements).

- **Artifacts / inputs:** SYSTEM hives/shimcache; currently not functional.
- **Matrix supported inputs:** UNKNOWN

## Installed version and verified executable path

- **Inventory version:** `master (2026-12-15)`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\AppCompatProcessor\AppCompatProcessor.py` — verified exists (file)
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\AppCompatProcessor` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** README states Windows platform support temporarily removed; requires Python 2.7+ era stack, libregf-python (needs libregf C lib build), git:// protocol dependency python-registry
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `.venv\Scripts\python.exe AppCompatProcessor.py (not functional - legacy deps)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** See tool documentation
- Dependency-blocked: do not claim results; use AppCompatCacheParser/RECmd as supported alternatives.

## Common errors and troubleshooting

- Dependency blocked: Phase 3 recorded `ERROR: Cannot find command 'git'` and legacy Python 2.7+/libregf requirements; do not treat as ready.

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** UNKNOWN
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\appcompatprocessor\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "AppCompatProcessor" --tool-version "master (2026-12-15)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\appcompatprocessor\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/mbevilacqua/appcompatprocessor
- Download URL recorded: https://codeload.github.com/mbevilacqua/appcompatprocessor/zip/refs/heads/master
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

