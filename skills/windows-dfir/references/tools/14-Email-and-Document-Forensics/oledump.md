# oledump

**Category:** `14-Email-and-Document-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/14-Email-and-Document-Forensics/oledump.md`

## Purpose and supported forensic artifacts

Didier Stevens OLE stream analyzer with plugins (help verified via venv Python).

- **Artifacts / inputs:** OLE compound files, Office docs; streams/macros/objects.
- **Matrix supported inputs:** OLE documents (doc,xls,ppt,msg)

## Installed version and verified executable path

- **Inventory version:** `0.0.85`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Dedicated venv (.venv) with olefile; plugin_*.py copied alongside
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py` | source inspection | — | script source excerpt captured (first 6000 chars) |
| `"D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\.venv\Scripts\python.exe" D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py -h` | ran | 0 | stdout 2873 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\.venv\Scripts\python.exe D:\DFIR-Tools\14-Email-and-Document-Forensics\oledump\oledump.py -h` (exit 0):

```text
Usage: oledump.py [options] [file]
Analyze OLE files (Compound Binary Files)

Options:
  --version             show program's version number and exit
  -h, --help            show this help message and exit
  -m, --man             Print manual
  -s SELECT, --select=SELECT
                        select item nr for dumping (a for all)
  -d, --dump            perform dump
  -x, --hexdump         perform hex dump
  -a, --asciidump       perform ascii dump
  -A, --asciidumprle    perform ascii dump with RLE
  -S, --strings         perform strings dump
  -T, --headtail        do head & tail
  -v, --vbadecompress   VBA decompression
  --vbadecompressskipattributes
                        VBA decompression, skipping initial attributes
  --vbadecompresscorrupt
                        VBA decompression, display beginning if corrupted
  -r, --raw             read raw file (use with options -v or -p
  -t TRANSLATE, --translate=TRANSLATE
                        string translation, like utf16 or .decode("utf8")
  -e, --extract         extract OLE embedded file
  -i, --info            print extra info for selected item
  -p PLUGINS, --plugins=PLUGINS
                        plugins to load (separate plugins with a comma , ;
                        @file supported)
  --pluginoptions=PLUGINOPTIONS
                        options for the plugin
  --plugindir=PLUGINDIR
                        directory for the plugin
  -q, --quiet           only print output from plugins
  -y YARA, --yara=YARA  YARA rule-file, @file, directory or #rule to check
                        streams (YARA search doesn't work with -s option)
  -D DECODERS, --decoders=DECODERS
                        decoders to load (separate decoders with a comma , ;
                        @file supported)
  --decoderoptions=DECODEROPTIONS
                        options for the decoder
  --decoderdir=DECODERDIR
                        directory for the decoder
  --yarastrings         Print YARA strings
  -M, --metadata        Print metadata
  -c, --calc            Add extra calculated data to output, like hashes
  --decompress          Search for compressed data in the stream and
                        decompress it
  -V, --verbose         verbose output with decoder errors and YARA rules
  -C CUT, --cut=CUT     cut data
  -E EXTRA, --extra=EXTRA
                        add extra info (environment variable: OLEDUMP_EXTRA)
  --storages            Include storages in report
  -f FIND, --find=FIND  Find D0CF11E0 MAGIC sequence (use l for listing,
                        number for selecting)
  -j, --jsonoutput      produce json output
  -u, --unuseddata      Include unused data after end of stream
  --password=PASSWORD   The ZIP password to be used (default infected)
  --trimnull            Trim starting at first null byte
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `oledump\.venv\Scripts\python.exe oledump.py -h  (verified)`
- `oledump.py -h  (requires its .venv Python)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text, streams
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL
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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\oledump\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "oledump" --tool-version "0.0.85" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\oledump\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/DidierStevens/DidierStevensSuite
- Download URL recorded: https://codeload.github.com/DidierStevens/DidierStevensSuite/zip/refs/heads/master
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

## Phase 5C.2 validation

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.2 against retained Windows benign fixture output).

- **Execution status:** `PROCESSING_VALIDATED`.
- **Adapter command:** `.venv\\Scripts\\python.exe oledump.py -j <OLE file>` (JSON stream inventory; raw output retained).
- **Benign fixture:** public benign OLE Word document `embedded-simple-2007.doc` (25,600 bytes, SHA256 `046d782f71172d119204f9d7be45eb478413da3afbe97af6b787aa5cf6fa25ad`, oletools test data) produced **10 stream records**; parser `oledump_json_v1` (`json_items` strategy) preserves stream id/name/content.
- **Adapter exit-code quirk:** oledump.py 0.0.85 returns exit code 1 for valid `-j` JSON output (OLESub initializes `returnCode=1`); adapter accepts `[0, 1]` and relies on JSON selector/parser validation, with invalid/empty output rejected by ingestion.
- **Profile:** `ole-comprehensive`.
- **Limitations:** stream content is retained as base64 attributes, not macro-decompressed or interpreted; use dedicated oletools scripts for content analysis.

