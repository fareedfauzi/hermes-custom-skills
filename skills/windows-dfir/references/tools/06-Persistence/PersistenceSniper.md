# PersistenceSniper

**Category:** `06-Persistence`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `PowerShell`  
**Verification level:** source-inspected (script parameter block/help comment read; script not executed)  
**Card path:** `references/tools/06-Persistence/PersistenceSniper.md`

## Purpose and supported forensic artifacts

PowerShell module enumerating persistence techniques on live Windows systems (source inspected; not executed).

- **Artifacts / inputs:** Live system persistence locations; requires admin.
- **Matrix supported inputs:** live/mounted Windows hive paths? (live system focus)

## Installed version and verified executable path

- **Inventory version:** `1.17.1 (PowerShell module); folder copy PersistenceSniper-main`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\06-Persistence\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psm1` — verified exists (file)
- `D:\DFIR-Tools\06-Persistence\PersistenceSniper-main` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** PowerShell 5.1+; admin for some checks
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\06-Persistence\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psm1` | source inspection | — | script source excerpt captured (first 6000 chars) |

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `Import-Module "D:\DFIR-Tools\06-Persistence\PersistenceSniper-main\PersistenceSniper\PersistenceSniper.psm1"; Invoke-PersistenceSniper  (inventory baseline; live scan not run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,json,html
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin for many checks

## Common errors and troubleshooting

- Probe `[]` returned `read_ok` (interactive/no output; see probe table).

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\persistencesniper\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "PersistenceSniper" --tool-version "1.17.1 (PowerShell module); folder copy PersistenceSniper-main" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\persistencesniper\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/last-byte/PersistenceSniper
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

