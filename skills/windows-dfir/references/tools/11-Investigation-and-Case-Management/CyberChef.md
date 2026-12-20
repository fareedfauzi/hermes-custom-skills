# CyberChef

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\CyberChef` (original `D:\DFIR-Tools\11-Investigation-and-Case-Management\CyberChef`); excluded from automated discovery/selection/execution.

**Category:** `11-Investigation-and-Case-Management`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `WEB GUI/Offline`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/11-Investigation-and-Case-Management/CyberChef.md`

## Purpose and supported forensic artifacts

Offline browser-based data manipulation/decoding app (HTML file).

- **Artifacts / inputs:** Any data encoding/decoding/transformation.
- **Matrix supported inputs:** any data/files

## Installed version and verified executable path

- **Inventory version:** `11.7.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\11-Investigation-and-Case-Management\CyberChef\CyberChef_v11.7.0.html` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled worker files/licenses in folder
- **Privileges:** Standard user
- **SSH compatibility:** NO interactive GUI over SSH (marks INSTALLED_NOT_GUI_TESTED when applicable)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `Open CyberChef_v11.7.0.html locally in a browser (no web server)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** HTML app
- **Output formats (Phase 4A / help-derived):**  recipes output
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Offline HTML GUI

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\cyberchef\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "CyberChef" --tool-version "11.7.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\cyberchef\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI interactive data transformation; no verified CLI processing capability
- **Preferred validated CLI/programmatic alternatives:** Use hashdeep, ExifTool, TrID, Strings, 7-Zip, oletools/PDFiD adapters for deterministic file processing; manual CyberChef for ad-hoc decoding/transforms.
- **Manual guidance (what to open, inspect, why):** Paste/load copied data and apply decoding, parsing, hashing or regex recipes. Manual because operations are interactive and can transform data; record recipe and input hash.
- **Automated runner behavior:** `dfir_exec.py run --tool cyberchef ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://github.com/gchq/CyberChef
- Download URL recorded: https://github.com/gchq/CyberChef/releases/download/v11.7.0/CyberChef_2380912b8dc8bff57db7bee5826f03ce1ea9cbba.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

