# Autopsy

**Phase 5B migration:** preserved in place; manual shortcut `D:\DFIR-Tools\Manual Tools\Shortcuts\Autopsy.lnk` (target `C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe`); excluded from automated discovery/selection/execution.

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `NEEDS_MANUAL_GUI`  
**Interface:** `GUI`  
**Verification level:** path/version verified only (GUI; not launched)  
**Card path:** `references/tools/02-Disk-Forensics/Autopsy.md`

## Purpose and supported forensic artifacts

Graphical forensic platform/browser for disk images and parsed artifacts.

- **Artifacts / inputs:** Disk images, file systems, timelines, registry/event artifacts via modules.
- **Matrix supported inputs:** disk images, mobile, folders

## Installed version and verified executable path

- **Inventory version:** `4.22.1 (also 4.21.0 installed)`
- **Verified file/version output:** not available from metadata/probe
- `C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe` — verified exists (file)
- `C:\Program Files\Autopsy-4.22.1` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Java runtime, bundled Sleuth Kit 4.14.0 jars, bundled plaso (2018), ESEDatabaseView, PhotoRec/TestDisk, RegRipper, YARA (yarac64), Volatility 2.6
- **Privileges:** Standard user
- **SSH compatibility:** NO interactive GUI over SSH (marks INSTALLED_NOT_GUI_TESTED when applicable)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `C:\Program Files\Autopsy-4.22.1\bin\autopsy64.exe  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** case db, HTML, CSV
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** GUI; Java

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\autopsy\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Autopsy" --tool-version "4.22.1 (also 4.21.0 installed)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\autopsy\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI-only suite; no verified CLI processing capability
- **Preferred validated CLI/programmatic alternatives:** Use The Sleuth Kit, MFTECmd, Plaso, EvtxECmd, RECmd/RegRipper for automated offline parsing; Autopsy manual when GUI ingest/timeline pivoting is useful.
- **Manual guidance (what to open, inspect, why):** Open a disk image or case folder. Inspect filesystem tree, deleted files, keywords, timeline and ingest results; use Autopsy to visually triage and correlate, then confirm with raw artifacts/CLI outputs.
- **Automated runner behavior:** `dfir_exec.py run --tool autopsy ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://www.autopsy.com
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

