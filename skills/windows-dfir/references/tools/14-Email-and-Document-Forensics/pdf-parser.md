# pdf-parser

**Category:** `14-Email-and-Document-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/14-Email-and-Document-Forensics/pdf-parser.md`

## Purpose and supported forensic artifacts

Didier Stevens PDF object parser (help verified via venv Python).

- **Artifacts / inputs:** PDF files: objects, streams, searches, extraction.
- **Matrix supported inputs:** PDF

## Installed version and verified executable path

- **Inventory version:** `0.7.14`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Dedicated venv (.venv)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py` | source inspection | — | script source excerpt captured (first 6000 chars) |
| `"D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\.venv\Scripts\python.exe" D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py -h` | ran | 0 | stdout 2919 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\.venv\Scripts\python.exe D:\DFIR-Tools\14-Email-and-Document-Forensics\pdf-parser\pdf-parser.py -h` (exit 0):

```text
Usage: pdf-parser.py [options] pdf-file|zip-file|url
pdf-parser, use it to parse a PDF document

Options:
  --version             show program's version number and exit
  -h, --help            show this help message and exit
  -m, --man             Print manual
  -s SEARCH, --search=SEARCH
                        string to search in indirect objects (except streams)
  -f, --filter          pass stream object through filters (FlateDecode,
                        ASCIIHexDecode, ASCII85Decode, LZWDecode and
                        RunLengthDecode only)
  -o OBJECT, --object=OBJECT
                        id(s) of indirect object(s) to select, use comma (,)
                        to separate ids (version independent)
  -r REFERENCE, --reference=REFERENCE
                        id of indirect object being referenced (version
                        independent)
  -e ELEMENTS, --elements=ELEMENTS
                        type of elements to select (cxtsi)
  -w, --raw             raw output for data and filters
  -a, --stats           display stats for pdf document
  -t TYPE, --type=TYPE  type of indirect object to select
  -O, --objstm          parse stream of /ObjStm objects
  -v, --verbose         display malformed PDF elements
  -x EXTRACT, --extract=EXTRACT
                        filename to extract malformed content to
  -H, --hash            display hash of objects
  -n, --nocanonicalizedoutput
                        do not canonicalize the output
  -d DUMP, --dump=DUMP  filename to dump stream content to
  -D, --debug           display debug info
  -c, --content         display the content for objects without streams or
                        with streams without filters
  --searchstream=SEARCHSTREAM
                        string to search in streams
  --unfiltered          search in unfiltered streams
  --casesensitive       case sensitive search in streams
  --regex               use regex to search in streams
  --overridingfilters=OVERRIDINGFILTERS
                        override filters with given filters (use raw for the
                        raw stream content)
  -g, --generate        generate a Python program that creates the parsed PDF
                        file
  --generateembedded=GENERATEEMBEDDED
                        generate a Python program that embeds the selected
                        indirect object as a file
  -y YARA, --yara=YARA  YARA rule (or directory or @file) to check streams
                        (can be used with option --unfiltered)
  --yarastrings         Print YARA strings
  --decoders=DECODERS   decoders to load (separate decoders with a comma , ;
                        @file supported)
  --decoderoptions=DECODEROPTIONS
                        options for the decoder
  -k KEY, --key=KEY     key to search in dictionaries
  -j, --jsonoutput      produce json output
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `pdf-parser\.venv\Scripts\python.exe pdf-parser.py -h  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text, objects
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
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\pdf-parser\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "pdf-parser" --tool-version "0.7.14" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\pdf-parser\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/DidierStevens/DidierStevensSuite
- Download URL recorded: https://codeload.github.com/DidierStevens/DidierStevensSuite/zip/refs/heads/master
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

