# Velociraptor

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/WEB GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/Velociraptor.md`

## Purpose and supported forensic artifacts

Velociraptor agent/CLI: endpoint inspection, artifact collection and offline/dead-disk analysis; no live collection was run in Phase 4D.

- **Artifacts / inputs:** Endpoint artifacts, event logs, registry, filesystem and memory via artifacts; offline remapping.
- **Matrix supported inputs:** hunts/queries against endpoints or collections

## Installed version and verified executable path

- **Inventory version:** `0.77.4`
- **Verified file/version output:** `0.77.4.0`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe` — verified exists (file); file_version=0.77.4.0

## Required dependencies and privileges

- **Dependencies:** None (static Go binary, portable)
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe" version` | ran | 0 | stdout 143 / stderr 0 chars |
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe" --help` | ran | 0 | stdout 0 / stderr 3705 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe --help` (exit 0):

```text
usage: velociraptor [<flags>] <command> [<args> ...]

An advanced incident response and monitoring agent.

Flags:
  -h, --[no-]help                Show context-sensitive help (also try
                                 --help-long and --help-man).
      --remap=REMAP              A remapping configuration file for dead disk
                                 analysis.
      --[no-]nobanner            Suppress the Velociraptor banner
      --org=ORG                  Org ID to show
      --[no-]debug               Enables debug and profile server.
      --debug_port=6060          Port for the debug server.
  -c, --config=CONFIG            The configuration file.
      --embedded_config=EMBEDDED_CONFIG  
                                 Extract the embedded configuration from this
                                 file.
  -a, --api_config=API_CONFIG    The API configuration file.
      --runas=RUNAS              Run as this username's ACLs
  -D, --definitions=DEFINITIONS  A directory containing artifact definitions
      --[no-]nocolor             Disable color output
  -v, --[no-]verbose             Enabled verbose logging.
      --profile=PROFILE          Write profiling information to this file.
      --profile_duration=PROFILE_DURATION  
                                 Generate a profile file for each period in
                                 seconds.
      --trace=TRACE              Write trace information to this file.
      --[no-]trace_vql           Enable VQL tracing.
      --logfile=LOGFILE          Write to this file as well
      --tempdir=TEMPDIR          Write all temp files to this directory
      --mutant=MUTANT            When specified we use this mutant to ensure
                                 only one copy of the client is allowed to run.
      --[no-]prompt              Present a prompt before exit
      --max_wait=10              Maximum time to queue results.
      --timezone=TIMEZONE        Default encoding timezone (e.g.
                                 Australia/Brisbane). If not set we use UTC
  -r, --run=RUN                  Run an artifact as a CLI tool.

Commands:
  help [<command>...]
  artifacts
    list [<flags>] [<regex>]
    show <name>
    collect [<flags>] <artifact_name>...
    minion [<flags>] <artifact_name>...
    fetch --flow_id=FLOW_ID --output=OUTPUT [<flags>]
    reformat [<flags>] <paths>...
    verify [<flags>] <paths>...
  client [<flags>]
  config
    show [<flags>]
    client
    api_client --name=NAME [<flags>] <output>
    generate [<flags>]
    rotate_keys [<flags>]
    reissue_certs [<flags>]
    frontend
    repack [<flags>] <config_file> <output>
  csv [<flags>] <files>...
  deaddisk [<flags>] <output>
  debian [<flags>]
    server [<flags>]
    client [<flags>]
  frontend [<flags>]
  fs [<flags>]
    ls [<path>]
    cp <path> <dumpdir>
    cat <path>
    zcat <chunk_path> <file_path>
    rm <path>
  golden [<flags>] <directory>
  acl
    show [<flags>] <principal>
    grant [<flags>] <principal> [<policy>]
  gui [<flags>]
  hunts
    reconstruct
  service [<flags>]
    install
    remove
    start
    stop
    pause
    continue
  lsp [<flags>]
  collector [<flags>] [<spec_file>]
  decrypt
...[truncated; run the installed command with -h for full options]
```

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Velociraptor\velociraptor.exe version` (exit 0):

```text
name: velociraptor
version: 0.77.4
commit: f48c1eb21
build_time: "2026-11-23T00:39:32Z"
compiler: go1.27.2
system: windows
architecture: amd64
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `velociraptor.exe version  (verified)`
- `velociraptor.exe --help  (verified; help printed to stderr)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** json,zip
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Server/agent or offline collector; CLI validated

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes (collection analysis via notebooks/artifacts)
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\velociraptor\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Velociraptor" --tool-version "0.77.4" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\velociraptor\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Velocidex/velociraptor
- Download URL recorded: https://github.com/Velocidex/velociraptor/releases/download/v0.77.4/velociraptor-v0.77.4-windows-amd64.exe.gz
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

