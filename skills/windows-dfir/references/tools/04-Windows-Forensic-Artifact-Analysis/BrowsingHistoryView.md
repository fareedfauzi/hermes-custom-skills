# BrowsingHistoryView

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\BrowsingHistoryView` (original `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\BrowsingHistoryView`); excluded from automated discovery/selection/execution.

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `CMD/GUI`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/BrowsingHistoryView.md`

## Purpose and supported forensic artifacts

NirSoft GUI browser history viewer for multiple browsers/profiles.

- **Artifacts / inputs:** Browser history databases/profiles (GUI).
- **Matrix supported inputs:** live/offline browser profile paths

## Installed version and verified executable path

- **Inventory version:** `2.62`
- **Verified file/version output:** `2.62`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\BrowsingHistoryView\BrowsingHistoryView.exe` — verified exists (file); file_version=2.62

## Required dependencies and privileges

- **Dependencies:** None (portable NirSoft exe)
- **Privileges:** Standard user
- **SSH compatibility:** NO interactive GUI over SSH (marks INSTALLED_NOT_GUI_TESTED when applicable)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `BrowsingHistoryView.exe (GUI)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** GUI, text/CSV
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** GUI

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\browsinghistoryview\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "BrowsingHistoryView" --tool-version "2.62" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\browsinghistoryview\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI browser-history viewer; no verified CLI processing capability
- **Preferred validated CLI/programmatic alternatives:** Use Hindsight adapter for Chrome/Chromium/Edge/Firefox profile data or SQLECmd where supported; use BrowsingHistoryView manual for multi-browser visual search.
- **Manual guidance (what to open, inspect, why):** Open copied browser profile directories/databases. Inspect URL, visit time, referrer, transition, download path; manual for cross-browser visual triage.
- **Automated runner behavior:** `dfir_exec.py run --tool browsinghistoryview ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://www.nirsoft.net/utils/browsing_history_view.html
- Download URL recorded: https://www.nirsoft.net/utils/browsinghistoryview-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

