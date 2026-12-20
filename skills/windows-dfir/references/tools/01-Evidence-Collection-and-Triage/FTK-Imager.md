# FTK Imager

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\FTK Imager` (original `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\FTK Imager`); excluded from automated discovery/selection/execution.

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `NEEDS_COMMAND_DOCUMENTATION`  
**Interface:** `CMD/GUI`  
**Verification level:** path/version verified only (CLI command documentation missing; GUI not launched)  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/FTK-Imager.md`

## Purpose and supported forensic artifacts

Forensic imaging and evidence viewing (4.7.1.2 installed as GUI; CLI not verified).

- **Artifacts / inputs:** Disk images, memory capture, E01/raw mounting/export.
- **Matrix supported inputs:** disk/memory images, folders

## Installed version and verified executable path

- **Inventory version:** `4.7.1.2`
- **Verified file/version output:** `4.7.1.2`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\FTK Imager\FTK Imager.exe` — verified exists (file); file_version=4.7.1.2
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\FTK Imager` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled DLLs in tool folder; admin rights for image access
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `FTK Imager.exe (GUI only in 4.7.1.2)  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** E01,dd,aff
- **Output formats (Phase 4A / help-derived):**  CSV/XML listings
- **Batch processing:** UNKNOWN
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** GUI default; CLI needs documented switches; elevation
- Version 4.7.1.2 installed in this environment is GUI-only per inventory; do not assume an undocumented CLI.

## Common errors and troubleshooting

- Inventory/Phase 4A: 4.7.1.2 GUI; CLI command documentation missing. A GUI process must not be launched via blind SSH commands.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (live memory/disk)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\ftk-imager\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "FTK Imager" --tool-version "4.7.1.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\ftk-imager\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI imaging/mounting; CLI command documentation missing; mount/write capability requires approval
- **Preferred validated CLI/programmatic alternatives:** Use The Sleuth Kit read-only CLI, MFTECmd/RBCmd/OSFMount (mounting requires approval) for supported image parsing.
- **Manual guidance (what to open, inspect, why):** Open the disk image or its exported $MFT/$I/registry/EVTX files. Manually verify acquisition format/hash if imaging, browse filesystem and export artifacts; FTK is manual when GUI image mounting/browsing adds value.
- **Automated runner behavior:** `dfir_exec.py run --tool ftk-imager ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://www.exterro.com/ftk-imager
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

