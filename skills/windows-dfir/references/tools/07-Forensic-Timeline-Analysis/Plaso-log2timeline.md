# Plaso / log2timeline

**Category:** `07-Forensic-Timeline-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/07-Forensic-Timeline-Analysis/Plaso-log2timeline.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; psort JSONL derived output validated in Phase 5C.1 against retained Windows output; raw `.plaso` storage remains opaque).

## Purpose and supported forensic artifacts

Plaso super-timeline framework (bundled 2018 build): log2timeline creates storage, psort processes/exports.

- **Artifacts / inputs:** Disk/file system images, files, event logs, many artifacts -> timeline.
- **Matrix supported inputs:** disk images, files, mounted media

## Installed version and verified executable path

- **Inventory version:** `bundled 2018 build (plaso-20180818-amd64)`
- **Verified file/version output:** not available from metadata/probe
- `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe` — verified exists (file)
- `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled Python runtime in plaso folder; Python 2-era build
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe" -h` | ran | 1 | stdout 15091 / stderr 0 chars |
| `"C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\psort.exe" -h` | ran | 0 | stdout 6750 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe -h` (exit 1):

```text
usage: log2timeline.exe [-h] [-V] [--artifact_definitions PATH]
                        [--custom_artifact_definitions PATH] [--data PATH]
                        [--artifact_filters ARTIFACT_FILTERS]
                        [--artifact_filters_file PATH] [--preferred_year YEAR]
                        [--process_archives] [--skip_compressed_streams]
                        [-f FILE_FILTER] [--hasher_file_size_limit SIZE]
                        [--hashers HASHER_LIST] [--parsers PARSER_LIST]
                        [--yara_rules PATH] [--partitions PARTITIONS]
                        [--offset IMAGE_OFFSET] [--ob IMAGE_OFFSET_BYTES]
                        [--sector_size BYTES_PER_SECTOR] [-z TIMEZONE]
                        [--no_vss] [--vss_only] [--vss_stores VSS_STORES]
                        [--credential TYPE:DATA] [-d] [-q] [--info]
                        [--use_markdown] [--no_dependencies_check]
                        [--logfile FILENAME] [--status_view TYPE] [-t TEXT]
                        [--buffer_size BUFFER_SIZE] [--queue_size QUEUE_SIZE]
                        [--single_process] [--temporary_directory DIRECTORY]
                        [--worker_memory_limit SIZE] [--workers WORKERS]
                        [--disable_zeromq] [--sigsegv_handler]
                        [--profilers PROFILERS_LIST]
                        [--profiling_directory DIRECTORY]
                        [--profiling_sample_rate SAMPLE_RATE]
                        [--storage_format FORMAT]
                        [STORAGE_FILE] [SOURCE]

log2timeline is a command line tool to extract events from individual 
files, recursing a directory (e.g. mount point) or storage media 
image or device.

More information can be gathered from here:
    https://github.com/log2timeline/plaso/wiki/Using-log2timeline

positional arguments:
  STORAGE_FILE          Path to a storage file.
  SOURCE                Path to a source device, file or directory. If the
                        source is a supported storage media device or image
                        file, archive file or a directory, the files within
                        are processed recursively.

optional arguments:
  -h, --help            Show this help message and exit.
  -V, --version         Show the version information.

data location arguments:
  --artifact_definitions PATH, --artifact-definitions PATH
                        Path to a directory containing artifact definitions,
                        which are .yaml files. Artifact definitions can be
                        used to describe and quickly collect data of interest,
                        such as specific files or Windows Registry keys.
  --custom_artifact_definitions PATH, --custom-artifact-definitions PATH
                        Path to a file containing custom artifact definitions,
                        which are .yaml files. Artifact definitions can be
                        used to describe and quickly collect data of interest,
                        such as specific files or Windows Registry keys.
  --data PATH           Path to a directory containing the data files.

extraction arguments:
  --artifact_filters ARTIFACT_F
...[truncated; run the installed command with -h for full options]
```

Captured from `C:\Program Files\Autopsy-4.22.1\autopsy\plaso\plaso-20180818-amd64\psort.exe -h` (exit 0):

```text
usage: psort.exe [-h] [-V] [--analysis PLUGIN_LIST]
                 [--temporary_directory DIRECTORY] [--disable_zeromq]
                 [--worker-memory-limit SIZE] [--logfile FILENAME] [-d] [-q]
                 [--status_view TYPE] [--slice DATE] [--slice_size SLICE_SIZE]
                 [--slicer] [--data PATH] [-a] [--language LANGUAGE]
                 [-z TIMEZONE] [-o FORMAT] [-w OUTPUT_FILE] [--fields FIELDS]
                 [--additional_fields ADDITIONAL_FIELDS]
                 [--profilers PROFILERS_LIST]
                 [--profiling_directory DIRECTORY]
                 [--profiling_sample_rate SAMPLE_RATE]
                 [STORAGE_FILE] [FILTER]

Application to read, filter and process output from a plaso storage file.

positional arguments:
  STORAGE_FILE          Path to a storage file.

optional arguments:
  -h, --help            Show this help message and exit.
  -V, --version         Show the version information.

Analysis Arguments:
  --analysis PLUGIN_LIST
                        A comma separated list of analysis plugin names to be
                        loaded or "--analysis list" to see a list of available
                        plugins.

Processing:
  --temporary_directory DIRECTORY, --temporary-directory DIRECTORY
                        Path to the directory that should be used to store
                        temporary files created during processing.
  --disable_zeromq, --disable-zeromq
                        Disable queueing using ZeroMQ. A Multiprocessing queue
                        will be used instead.
  --worker-memory-limit SIZE, --worker_memory_limit SIZE
                        Maximum amount of memory (data segment and shared
                        memory) a worker process is allowed to consume in
                        bytes, where 0 represents no limit. The default limit
                        is 2147483648 (2 GiB). If a worker process exceeds
                        this limit is is killed by the main (foreman) process.

Informational Arguments:
  --logfile FILENAME, --log_file FILENAME, --log-file FILENAME
                        If defined all log messages will be redirected to this
                        file instead the default STDERR.
  -d, --debug           Enable debug output.
  -q, --quiet           Disable informational output.
  --status_view TYPE, --status-view TYPE
                        The processing status view mode: "linear", "none" or
                        "window".

Filter Arguments:
  --slice DATE          Create a time slice around a certain date. This
                        parameter, if defined will display all events that
                        happened X minutes before and after the defined date.
                        X is controlled by the parameter --slice_size but
                        defaults to 5 minutes.
  --slice_size SLICE_SIZE, --slice-size SLICE_SIZE
                        Defines the slice size. In the case of a regular time
                        slice it defines the number of minutes the slice size
                        should be. In the case of the --slicer it determines
                        the number of events before and after a f
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `log2timeline.exe -h  (verified)`
- `psort.exe -h  (verified)`
- `log2timeline.exe <out.plaso> <source> then psort.exe -o <format> <out.plaso>  (inventory baseline; positional syntax confirmed in verified help)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** plaso storage -> csv, json, timeline
- **Output formats (Phase 4A / help-derived):** help mentions: Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Bundled 2018 build; old parser coverage
- Bundled build is 2018-era; newer artifact parsers/format support may be missing; validate output against current documentation.

## Common errors and troubleshooting

- Probe `['-h']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\plaso-log2timeline\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Plaso / log2timeline" --tool-version "bundled 2018 build (plaso-20180818-amd64)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\plaso-log2timeline\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Phase 5C.1 derived output automation

- Adapter option `stage=psort` runs sibling `psort.exe --status_view none -q -o json_line -w <run>\psort_events.jsonl <timeline.plaso>`; default `stage=timeline` retains existing log2timeline behavior.
- Parser `plaso_psort_jsonl_v1` is fixture-validated on 7 retained benign events (14,489 bytes), preserving `event_identifier` and microsecond timestamp precision (`2013-10-23T16:22:39.973500Z`). Raw `.plaso` storage remains opaque and direct ingestion fails closed.

## Official documentation and source references

- Official repository/download recorded: https://github.com/log2timeline/plaso
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

