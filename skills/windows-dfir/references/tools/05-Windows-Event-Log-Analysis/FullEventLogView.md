# FullEventLogView

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\FullEventLogView` (original `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\FullEventLogView`); excluded from automated discovery/selection/execution.

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `CMD/GUI`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/FullEventLogView.md`

## Purpose and supported forensic artifacts

NirSoft GUI event log viewer (live or .evtx files).

- **Artifacts / inputs:** Windows event logs (.evtx or live channels).
- **Matrix supported inputs:** live logs or .evtx files

## Installed version and verified executable path

- **Inventory version:** `1.81`
- **Verified file/version output:** `1.81`
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\FullEventLogView\FullEventLogView.exe` — verified exists (file); file_version=1.81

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
- `FullEventLogView.exe (GUI)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** GUI, CSV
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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\fulleventlogview\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "FullEventLogView" --tool-version "1.81" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\fulleventlogview\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI event viewer; no verified CLI processing capability
- **Preferred validated CLI/programmatic alternatives:** Use EvtxECmd, Hayabusa, Chainsaw, Takajo or APT-Hunter adapters for offline EVTX parsing/hunting; manual for visual filtering.
- **Manual guidance (what to open, inspect, why):** Open exported .evtx files or a folder. Inspect provider/EventID, timestamps, messages and filters; manual for interactive browsing.
- **Automated runner behavior:** `dfir_exec.py run --tool fulleventlogview ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://www.nirsoft.net/utils/full_event_log_view.html
- Download URL recorded: https://www.nirsoft.net/utils/fulleventlogview-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

