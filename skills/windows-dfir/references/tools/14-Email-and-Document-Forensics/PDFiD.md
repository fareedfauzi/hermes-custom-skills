# PDFiD

**Category:** `14-Email-and-Document-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/14-Email-and-Document-Forensics/PDFiD.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Didier Stevens PDF keyword scanner (help verified via venv Python).

- **Artifacts / inputs:** PDF files: suspicious keywords/objects/counts.
- **Matrix supported inputs:** PDF

## Installed version and verified executable path

- **Inventory version:** `0.2.10`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Dedicated venv (.venv)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py` | source inspection | — | script source excerpt captured (first 6000 chars) |
| `"D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\.venv\Scripts\python.exe" D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py -h` | ran | 0 | stdout 1740 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\.venv\Scripts\python.exe D:\DFIR-Tools\14-Email-and-Document-Forensics\PDFiD\pdfid.py -h` (exit 0):

```text
Usage: pdfid.py [options] [pdf-file|zip-file|url|@file] ...
Tool to test a PDF file

Arguments:
pdf-file and zip-file can be a single file, several files, and/or @file
@file: run PDFiD on each file listed in the text file specified
wildcards are supported

Source code put in the public domain by Didier Stevens, no Copyright
Use at your own risk
https://DidierStevens.com

Options:
  --version             show program's version number and exit
  -h, --help            show this help message and exit
  -s, --scan            scan the given directory
  -a, --all             display all the names
  -e, --extra           display extra data, like dates
  -f, --force           force the scan of the file, even without proper %PDF
                        header
  -d, --disarm          disable JavaScript and auto launch
  -p PLUGINS, --plugins=PLUGINS
                        plugins to load (separate plugins with a comma , ;
                        @file supported)
  -c, --csv             output csv data when using plugins
  -m MINIMUMSCORE, --minimumscore=MINIMUMSCORE
                        minimum score for plugin results output
  -v, --verbose         verbose (will also raise catched exceptions)
  -S SELECT, --select=SELECT
                        selection expression
  -n, --nozero          supress output for counts equal to zero
  -o OUTPUT, --output=OUTPUT
                        output to log file
  --pluginoptions=PLUGINOPTIONS
                        options for the plugin
  -l, --literalfilenames
                        take filenames literally, no wildcard matching
  --recursedir          Recurse directories (wildcards and here files (@...)
                        allowed)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `PDFiD\.venv\Scripts\python.exe pdfid.py -h  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text/stats
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Python script

## Common errors and troubleshooting

- Probe `[]` returned `read_ok` (interactive/no output; see probe table).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\pdfid\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "PDFiD" --tool-version "0.2.10" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\pdfid\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/DidierStevens/DidierStevensSuite
- Download URL recorded: https://codeload.github.com/DidierStevens/DidierStevensSuite/zip/refs/heads/master
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

