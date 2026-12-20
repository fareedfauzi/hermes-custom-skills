# WMI Explorer

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\WMI Explorer` (original `D:\DFIR-Tools\06-Persistence\WMI-Explorer`); excluded from automated discovery/selection/execution.

**Category:** `06-Persistence`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `GUI`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/06-Persistence/WMI-Explorer.md`

## Purpose and supported forensic artifacts

GUI WMI explorer for browsing WMI namespaces/classes/instances.

- **Artifacts / inputs:** Live WMI repository; persistence/WMI class inspection.
- **Matrix supported inputs:** local/remote WMI namespace

## Installed version and verified executable path

- **Inventory version:** `2.0.0.2`
- **Verified file/version output:** `2.0.0.2`
- `D:\DFIR-Tools\06-Persistence\WMI-Explorer\WmiExplorer.exe` — verified exists (file); file_version=2.0.0.2

## Required dependencies and privileges

- **Dependencies:** None (portable .NET/WPF exe)
- **Privileges:** Standard user
- **SSH compatibility:** NO interactive GUI over SSH (marks INSTALLED_NOT_GUI_TESTED when applicable)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `WmiExplorer.exe (GUI)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** GUI
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** GUI; remote needs creds

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** No
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\wmi-explorer\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "WMI Explorer" --tool-version "2.0.0.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\wmi-explorer\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI WMI browser; no verified CLI processing capability
- **Preferred validated CLI/programmatic alternatives:** Use offline WMI repository parsing tools/manual investigation; do not run live WMI queries without approval.
- **Manual guidance (what to open, inspect, why):** Open an offline WMI repository export or inspect WMI-Activity EVTX; manual to browse namespaces/classes and persistence subscriptions.
- **Automated runner behavior:** `dfir_exec.py run --tool wmi-explorer ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://github.com/vinaypamnani/wmie2
- Download URL recorded: https://github.com/vinaypamnani/wmie2/releases/download/v2.0.0.2/WmiExplorer_2.0.0.2.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

