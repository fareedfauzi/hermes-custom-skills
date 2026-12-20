# 7-Zip

**Category:** `17-Utilities-and-Dependencies`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/17-Utilities-and-Dependencies/7-Zip.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Archive/compression utility (help verified; GUI and 7z.exe CLI).

- **Artifacts / inputs:** Archives (zip/7z/etc.), extraction/listing/creation for evidence packaging.
- **Matrix supported inputs:** archives

## Installed version and verified executable path

- **Inventory version:** `25.01`
- **Verified file/version output:** `25.01`
- `C:\Program Files\7-Zip\7z.exe` — verified exists (file); file_version=25.01
- `C:\Program Files\7-Zip` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** None
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\7-Zip\7z.exe"` | ran | 0 | stdout 2916 / stderr 0 chars |
| `"C:\Program Files\7-Zip\7z.exe" l D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` | ran | 2 | stdout 252 / stderr 129 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\7-Zip\7z.exe ` (exit 0):

```text
7-Zip 25.01 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-08-03

Usage: 7z <command> [<switches>...] <archive_name> [<file_names>...] [@listfile]

<Commands>
  a : Add files to archive
  b : Benchmark
  d : Delete files from archive
  e : Extract files from archive (without using directory names)
  h : Calculate hash values for files
  i : Show information about supported formats
  l : List contents of archive
  rn : Rename files in archive
  t : Test integrity of archive
  u : Update files to archive
  x : eXtract files with full paths

<Switches>
  -- : Stop switches and @listfile parsing
  -ai[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : Include archives
  -ax[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : eXclude archives
  -ao{a|s|t|u} : set Overwrite mode
  -an : disable archive_name field
  -bb[0-3] : set output log level
  -bd : disable progress indicator
  -bs{o|e|p}{0|1|2} : set output stream for output/error/progress line
  -bt : show execution time statistics
  -i[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : Include filenames
  -m{Parameters} : set compression Method
    -mmt[N] : set number of CPU threads
    -mx[N] : set compression level: -mx1 (fastest) ... -mx9 (ultra)
  -o{Directory} : set Output directory
  -p{Password} : set Password
  -r[-|0] : Recurse subdirectories for name search
  -sa{a|e|s} : set Archive name mode
  -scc{UTF-8|WIN|DOS} : set charset for console input/output
  -scs{UTF-8|UTF-16LE|UTF-16BE|WIN|DOS|{id}} : set charset for list files
  -scrc[CRC32|CRC64|SHA256|SHA1|XXH64|*] : set hash function for x, e, h commands
  -sdel : delete files after compression
  -seml[.] : send archive by email
  -sfx[{name}] : Create SFX archive
  -si[{name}] : read data from stdin
  -slp : set Large Pages mode
  -slt : show technical information for l (List) command
  -snh : store hard links as links
  -snl : store symbolic links as links
  -sni : store NT security information
  -sns[-] : store NTFS alternate streams
  -so : write data to stdout
  -spd : disable wildcard matching for file names
  -spe : eliminate duplication of root folder for extract command
  -spf[2] : use fully qualified file paths
  -ssc[-] : set sensitive case mode
  -sse : stop archive creating, if it can't open some input file
  -ssp : do not change Last Access Time of source files while archiving
  -ssw : compress shared files
  -stl : set archive timestamp from the most recently modified file
  -stm{HexMask} : set CPU thread affinity mask (hexadecimal number)
  -stx{Type} : exclude archive type
  -t{Type} : Set type of archive
  -u[-][p#][q#][r#][x#][y#][z#][!newArchiveName] : Update options
  -v{Size}[b|k|m|g] : Create volumes
  -w[{path}] : assign Work directory. Empty path means a temporary directory
  -x[r[-|0]][m[-|2]][w[-]]{@listfile|!wildcard} : eXclude filenames
  -y : assume Yes on all queries
```

Captured from `C:\Program Files\7-Zip\7z.exe l D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin` (exit 2):

```text
7-Zip 25.01 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-08-03

Scanning the drive for archives:
1 file, 1045 bytes (2 KiB)

Listing archive: D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin


Errors: 1


ERROR: D:\DFIR-Cases\_validation\phase4c-20261215\synthetic_sources\synthetic_small.bin : Cannot open the file as archive
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `7z.exe  (no args; verified usage/help)`
- `7z.exe l <archive>  (syntax; synthetic non-archive test returned rc2 as expected)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** extracted files
- **Output formats (Phase 4A / help-derived):**  txt
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- Probe `['l', 'D:\\DFIR-Cases\\_validation\\phase4c-20261215\\synthetic_sources\\synthetic_small.bin']` exited `2`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\7-zip\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "7-Zip" --tool-version "25.01" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\7-zip\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://www.7-zip.org/
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

