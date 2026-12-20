# oletools

**Category:** `14-Email-and-Document-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/14-Email-and-Document-Forensics/oletools.md`

## Purpose and supported forensic artifacts

oletools suite (olevba etc.) for OLE/VBA analysis; help verified for olevba.

- **Artifacts / inputs:** Office OLE files, VBA macros, RTF, MSI, etc.
- **Matrix supported inputs:** OLE/OOXML/Office files

## Installed version and verified executable path

- **Inventory version:** `0.60.2`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\14-Email-and-Document-Forensics\oletools\.venv\Scripts\olevba.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Dedicated venv (.venv) Python 3.11; oletools installed via pip
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\14-Email-and-Document-Forensics\oletools\.venv\Scripts\olevba.exe" --help` | ran | 0 | stdout 2422 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\14-Email-and-Document-Forensics\oletools\.venv\Scripts\olevba.exe --help` (exit 0):

```text
usage: usage: olevba [options] <filename> [filename2 ...]

positional arguments:
  filenames             Files to analyze

options:
  -h, --help            show this help message and exit
  -r                    find files recursively in subdirectories.
  -z ZIP_PASSWORD, --zip ZIP_PASSWORD
                        if the file is a zip archive, open all files from it,
                        using the provided password.
  -p PASSWORD, --password PASSWORD
                        if encrypted office files are encountered, try
                        decryption with this password. May be repeated.
  -f ZIP_FNAME, --zipfname ZIP_FNAME
                        if the file is a zip archive, file(s) to be opened
                        within the zip. Wildcards * and ? are supported.
                        (default: *)
  -a, --analysis        display only analysis results, not the macro source
                        code
  -c, --code            display only VBA source code, do not analyze it
  --decode              display all the obfuscated strings with their decoded
                        content (Hex, Base64, StrReverse, Dridex, VBA).
  --attr                display the attribute lines at the beginning of VBA
                        source code
  --reveal              display the macro source code after replacing all the
                        obfuscated strings by their decoded content.
  -l LOGLEVEL, --loglevel LOGLEVEL
                        logging level debug/info/warning/error/critical
                        (default=warning)
  --deobf               Attempt to deobfuscate VBA expressions (slow)
  --relaxed             Do not raise errors if opening of substream fails
                        (this option is now deprecated, enabled by default)
  --show-pcode          Show disassembled P-code (using pcodedmp)
  --no-pcode            Disable extraction and analysis of pcode
  --no-xlm              Do not extract XLM Excel macros. This may speed up
                        analysis of large files.

Output mode (mutually exclusive):
  -t, --triage          triage mode, display results as a summary table
                        (default for multiple files)
  -d, --detailed        detailed mode, display full results (default for
                        single file)
  -j, --json            json mode, detailed in json format (never default)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `olevba.exe --help  (verified; usage "olevba [options] <filename>")`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text, JSON,cleaned files
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Python venv

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\oletools\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "oletools" --tool-version "0.60.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\oletools\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/decalage2/oletools
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

