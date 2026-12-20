# Volatility Workbench

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\Volatility Workbench` (original `D:\DFIR-Tools\03-Memory-Analysis\VolatilityWorkbench`); excluded from automated discovery/selection/execution.

**Category:** `03-Memory-Analysis`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `GUI`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/03-Memory-Analysis/Volatility-Workbench.md`

## Purpose and supported forensic artifacts

GUI front-end for Volatility 3.

- **Artifacts / inputs:** Memory images analyzed via Volatility plugins.
- **Matrix supported inputs:** UNKNOWN

## Installed version and verified executable path

- **Inventory version:** `3.0.1006.0`
- **Verified file/version output:** `3.0.1006.0`
- `D:\DFIR-Tools\03-Memory-Analysis\VolatilityWorkbench\VolatilityWorkbench.exe` — verified exists (file); file_version=3.0.1006.0
- `D:\DFIR-Tools\03-Memory-Analysis\VolatilityWorkbench` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled plugins/symbols (vol.exe)
- **Privileges:** Standard user
- **SSH compatibility:** NO interactive GUI over SSH (marks INSTALLED_NOT_GUI_TESTED when applicable)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `VolatilityWorkbench.exe (GUI) / vol.exe (CLI wrapper)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\volatility-workbench\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Volatility Workbench" --tool-version "3.0.1006.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\volatility-workbench\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI wrapper for Volatility; no verified GUI automation
- **Preferred validated CLI/programmatic alternatives:** Use Volatility 3 CLI adapter for offline memory plugins (windows.pslist/pstree/cmdline/netscan/malfind) when a memory dump is available.
- **Manual guidance (what to open, inspect, why):** Open an acquired memory image, run process/module/network/malfind plugins and inspect results. Use manual when plugin comparison in GUI is helpful; record plugin/version manually.
- **Automated runner behavior:** `dfir_exec.py run --tool volatility-workbench ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://www.osforensics.com/tools/volatility-workbench.html
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

