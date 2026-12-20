# srum-dump

**Category:** `07-Forensic-Timeline-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/07-Forensic-Timeline-Analysis/srum-dump.md`

## Purpose and supported forensic artifacts

SRUM database extraction tool producing Excel output using templates.

- **Artifacts / inputs:** SRUDB.dat + optional SOFTWARE hive; XLSX output.
- **Matrix supported inputs:** SRUDB.dat + SOFTWARE hive/SID map

## Installed version and verified executable path

- **Inventory version:** `bundled script/exe`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump\srum_dump.exe` — verified exists (file)
- `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Python, bundled SRUM templates
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump\srum_dump.exe" -h` | ran | 0 | stdout 1171 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\07-Forensic-Timeline-Analysis\srum-dump\srum_dump.exe -h` (exit 0):

```text
usage: srum_dump.exe [-h] [--SRUM_INFILE SRUM_INFILE]
                     [--XLSX_OUTFILE XLSX_OUTFILE]
                     [--XLSX_TEMPLATE XLSX_TEMPLATE] [--REG_HIVE REGHIVE]
                     [--quiet]

Given an SRUM database it will create an XLS spreadsheet with analysis of the
data in the database.

optional arguments:
  -h, --help            show this help message and exit
  --SRUM_INFILE SRUM_INFILE, -i SRUM_INFILE
                        Specify the ESE (.dat) file to analyze. Provide a
                        valid path to the file.
  --XLSX_OUTFILE XLSX_OUTFILE, -o XLSX_OUTFILE
                        Full path to the XLS file that will be created.
  --XLSX_TEMPLATE XLSX_TEMPLATE, -t XLSX_TEMPLATE
                        The Excel Template that specifies what data to extract
                        from the srum database. You can create templates with
                        ese_template.py.
  --REG_HIVE REGHIVE, -r REGHIVE
                        If a registry hive is provided then the names of the
                        network profiles will be resolved.
  --quiet, -q           Supress unneeded output messages.
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `srum_dump.exe -h  (verified)`
- `srum_dump.exe -i <SRUDB.dat> -o output.xlsx -t <template>  (inventory baseline; -i/-o/-t verified in help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** xlsx,csv,html
- **Output formats (Phase 4A / help-derived):** help mentions: XLSX
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Needs SOFTWARE hive for mapping

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\srum-dump\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "srum-dump" --tool-version "bundled script/exe" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\srum-dump\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/MarkBaggett/srum-dump
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

