# Volatility 3

**Category:** `03-Memory-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/03-Memory-Analysis/Volatility-3.md`

## Purpose and supported forensic artifacts

Python memory forensics framework with plugin architecture (vol.exe).

- **Artifacts / inputs:** Memory images: processes, command lines, network, modules, registry, files.
- **Matrix supported inputs:** memory dumps

## Installed version and verified executable path

- **Inventory version:** `2.26.2`
- **Verified file/version output:** not available from metadata/probe
- `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Python 3.11 env; volatility3 wheel also present in earlier Downloads; yara-python optional
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe" --help` | ran | 0 | stdout 27095 / stderr 0 chars |
| `"C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe" windows.pslist --help` | ran | 0 | stdout 471 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe --help` (exit 0):

```text
Volatility 3 Framework 2.26.2
usage: vol.exe [-h] [-c CONFIG] [--parallelism [{processes,threads,off}]]
               [-e EXTEND] [-p PLUGIN_DIRS] [-s SYMBOL_DIRS] [-v] [-l LOG]
               [-o OUTPUT_DIR] [-q] [-r RENDERER] [-f FILE] [--write-config]
               [--save-config SAVE_CONFIG] [--clear-cache]
               [--cache-path CACHE_PATH] [--offline | -u URL]
               [--filters FILTERS] [--hide-columns [HIDE_COLUMNS ...]]
               [--single-location SINGLE_LOCATION] [--stackers [STACKERS ...]]
               [--single-swap-locations [SINGLE_SWAP_LOCATIONS ...]]
               PLUGIN ...

An open-source memory forensics framework

options:
  -h, --help            Show this help message and exit, for specific plugin
                        options use 'vol.exe <pluginname> --help'
  -c CONFIG, --config CONFIG
                        Load the configuration from a json file
  --parallelism [{processes,threads,off}]
                        Enables parallelism (defaults to off if no argument
                        given)
  -e EXTEND, --extend EXTEND
                        Extend the configuration with a new (or changed)
                        setting
  -p PLUGIN_DIRS, --plugin-dirs PLUGIN_DIRS
                        Semi-colon separated list of paths to find plugins
  -s SYMBOL_DIRS, --symbol-dirs SYMBOL_DIRS
                        Semi-colon separated list of paths to find symbols
  -v, --verbosity       Increase output verbosity
  -l LOG, --log LOG     Log output to a file as well as the console
  -o OUTPUT_DIR, --output-dir OUTPUT_DIR
                        Directory in which to output any generated files
  -q, --quiet           Remove progress feedback
  -r RENDERER, --renderer RENDERER
                        Determines how to render the output (quick, none, csv,
                        pretty, json, jsonl)
  -f FILE, --file FILE  Shorthand for --single-location=file:// if single-
                        location is not defined
  --write-config        Write configuration JSON file out to config.json
  --save-config SAVE_CONFIG
                        Save configuration JSON file to a file
  --clear-cache         Clears out all short-term cached items
  --cache-path CACHE_PATH
                        Change the default path
                        (C:\Users\<USER>\AppData\Roaming\volatility3) used to
                        store the cache
  --offline             Do not search online for additional JSON files
  -u URL, --remote-isf-url URL
                        Search online for ISF json files
  --filters FILTERS     List of filters to apply to the output (in the form of
                        [+-]columname,pattern[!])
  --hide-columns [HIDE_COLUMNS ...]
                        Case-insensitive space separated list of prefixes to
                        determine which columns to hide in the output if
                        provided
  --single-location SINGLE_LOCATION
                        Specifies a base location on which to stack
  --stackers [STACKERS ...]
                        List of stackers
  --single-swap-locations [SINGLE_SWAP_LOCATIONS ...]
                        Specifies a list of swap layer U
...[truncated; run the installed command with -h for full options]
```

Captured from `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\Scripts\vol.exe windows.pslist --help` (exit 0):

```text
Volatility 3 Framework 2.26.2
usage: vol.exe windows.pslist.PsList [-h] [--physical] [--pid [PID ...]]
                                     [--dump]

Lists the processes present in a particular windows memory image.

options:
  -h, --help       show this help message and exit
  --physical       Display physical offsets instead of virtual
  --pid [PID ...]  Process ID to include (all other processes are excluded)
  --dump           Extract listed processes
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `vol.exe --help  (verified)`
- `vol.exe windows.pslist --help  (verified)`
- `vol.exe -f <memory_image> windows.pslist  (inventory baseline; plugin help verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,csv,json,jsonl
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Symbols required; Python 3.11 env

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No (live via plugins not configured)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\volatility-3\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Volatility 3" --tool-version "2.26.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\volatility-3\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/volatilityfoundation/volatility3
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

## Phase 5C.2 validation

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.2 against retained Windows benign fixture output).

- **Execution status:** `PROCESSING_VALIDATED` (adapter implemented/offline).
- **Offline symbols:** uses the existing ISF cache at `D:\DFIR-Tools\03-Memory-Analysis\symbols` via `-s`; offline `windows.info` resolves `CA8E2F01B822EDE6357898BFBF862997-1.json.xz` for PDB `ntkrnlmp.pdb` (build 15.19041) with no `OfflineException`.
- **Adapter:** `vol.exe --offline -q -f <image> -s <symbols> -r json <plugin>`; allowlisted plugins cover info, pslist, pstree, cmdline, dlllist, modules, netscan, handles, svclist, driverscan, malfind, vadinfo, registry.hivelist and registry.userassist; optional bounded `pid` applies only to malfind/vadinfo/handles.
- **Validated fixture (benign `memory_dump.mem`, SHA256 `3960da5652661743270c16be8d1153be181b9c6e5edf42a0bade71df492d71a7`):** plugin JSON counts in memory-comprehensive validation: pslist 151, pstree 6, cmdline 151, dlllist 6,783, modules 245, netscan 89, svclist 680, driverscan 206, handles 49,677, hivelist 20, info 20; bounded `malfind`/`vadinfo` with `pid=3156` also validated. Parser `volatility3_json_v1` preserves all plugin fields.
- **Profiles:** `memory-comprehensive` now runs MemProcFS and Volatility 3 independently; outputs are never merged/deduplicated away.
- **Limitations:** full all-process `malfind` exceeded a 240 s bounded probe on the 5 GiB sample and is available with explicit `pid` scoping; analyze-one-plugin-per-run rather than a single generic command. No live acquisition or live process scan was performed.
- **Large address handling:** Volatility `vadinfo` emits 64-bit unsigned `Offset`/`Parent` values (e.g. `18446685857683195904`) beyond SQLite signed-INTEGER range; `sqlite_store.insert_record` now records such `record_fields` values as `value_type=text`/`value_text` with exact `value_json` instead of failing publication. `attributes_json` always retained the exact value.


