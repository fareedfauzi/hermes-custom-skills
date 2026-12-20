# Magnet RESPONSE

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `EXCLUDED_BY_USER`  
**Interface:** `CMD`  
**Verification level:** excluded — no executable/path or commands verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/Magnet-RESPONSE.md`

## Purpose and supported forensic artifacts

Excluded by user; not installed/path unknown.

- **Artifacts / inputs:** None (excluded).
- **Matrix supported inputs:** UNKNOWN

## Installed version and verified executable path

- **Inventory version:** `UNKNOWN`
- **Verified file/version output:** not available from metadata/probe
- No executable path recorded (UNKNOWN / excluded / deferred).

## Required dependencies and privileges

- **Dependencies:** UNKNOWN
- **Privileges:** UNKNOWN
- **SSH compatibility:** N/A

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

- No CLI examples: this tool is GUI/manual, excluded, deferred or dependency-blocked in the current inventory. Do not fabricate CLI invocations.

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** See tool documentation

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** UNKNOWN
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\magnet-response\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Magnet RESPONSE" --tool-version "UNKNOWN" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\magnet-response\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- No official URL recorded in `TOOL-INVENTORY.json`; consult the installed README/vendor documentation.
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

