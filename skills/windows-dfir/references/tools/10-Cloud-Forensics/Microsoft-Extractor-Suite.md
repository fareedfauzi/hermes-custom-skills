# Microsoft-Extractor-Suite

**Category:** `10-Cloud-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `PowerShell`  
**Verification level:** module path-verified only (no cmdlet/cloud call run)  
**Card path:** `references/tools/10-Cloud-Forensics/Microsoft-Extractor-Suite.md`

## Purpose and supported forensic artifacts

PowerShell module for Microsoft 365/Azure log extraction (module dir verified; no cloud calls run).

- **Artifacts / inputs:** M365/Azure audit/sign-in logs via authenticated cloud access.
- **Matrix supported inputs:** M365/Azure/Entra logs

## Installed version and verified executable path

- **Inventory version:** `4.1.0`
- **Verified file/version output:** not available from metadata/probe
- `C:\Users\<USER>\Documents\WindowsPowerShell\Modules\Microsoft-Extractor-Suite\4.1.0` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** PowerShell 5.1; installed CurrentUser scope via PSGallery
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `Import-Module Microsoft-Extractor-Suite; module path C:\Users\<USER>\Documents\WindowsPowerShell\Modules\Microsoft-Extractor-Suite\4.1.0  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,json
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Requires cloud auth

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes (offline outputs)
- **Live system analysis:** No (uses live cloud APIs)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\microsoft-extractor-suite\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Microsoft-Extractor-Suite" --tool-version "4.1.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\microsoft-extractor-suite\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/invictus-ir/Microsoft-Extractor-Suite
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

