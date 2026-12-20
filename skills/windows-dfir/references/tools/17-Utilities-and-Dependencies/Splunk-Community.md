# Splunk Community

**Category:** `17-Utilities-and-Dependencies`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `GUI/CLI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/17-Utilities-and-Dependencies/Splunk-Community.md`

## Purpose and supported forensic artifacts

Splunk Enterprise local instance/CLI (version/help verified; no service started in 4D).

- **Artifacts / inputs:** Log ingestion/index/search (log analysis platform).
- **Matrix supported inputs:** logs/EVTX/JSON via ingest

## Installed version and verified executable path

- **Inventory version:** `Splunk Enterprise 10.4.0.0`
- **Verified file/version output:** `10.4.0`
- `C:\Program Files\Splunk\bin\splunk.exe` — verified exists (file); file_version=10.4.0; product_version=10.4.0 (Build f798d4d49089)
- `C:\Program Files\Splunk` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Java/ bundled Python; service
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\Splunk\bin\splunk.exe" --version` | ran | 0 | stdout 36 / stderr 0 chars |
| `"C:\Program Files\Splunk\bin\splunk.exe" help` | ran | 0 | stdout 2817 / stderr 130 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\Splunk\bin\splunk.exe help` (exit 0):

```text
Welcome to Splunk's Command Line Interface (CLI).



    Type these commands for more help:



        help [command]             type a command name to access its help page

        help [object]              type an object name to access its help page

        help [topic]               type a topic keyword to get help on a topic

        help commands              display a full list of CLI commands

        help clustering            commands that can be used to configure the clustering setup

        help shclustering          commands that can be used to configure the Search Head Cluster setup

        help control, controls     tools to start, stop, manage Splunk processes

        help datastore             manage Splunk's local filesystem use

        help distributed           manage distributed configurations such as

                                   data cloning, routing, and distributed search

        help forwarding            manage deployments

        help input, inputs         manage data inputs

        help licensing             manage licenses for your Splunk server

        help settings              manage settings for your Splunk server

        help simple, cheatsheet    display a list of common commands with syntax

        help tools                 tools to help your Splunk server

        help search                help with Splunk searches



    Universal Parameters:



        The following parameters are usable by any command. For more details on each parameter, type "help [parameter]".

                
Syntax:

	[command] [object] [-parameter <value> | <value>]... [-uri][-auth]



      app        specify the app or namespace to run the command; for search, defaults to

                 the Search app



      auth       specify login credentials to execute commands that require you to be logged in



      owner      specify the owner/user context associated with an object; if not specified,

                 defaults to the currently logged in user



      uri        execute a command on any specified Splunk server. Use the

                 format: <ip>:<port>



      Note: Both IPv4 and IPv6 formats are supported for specifying an IP address, for example:

      127.0.0.1:80 or "[2001:db8::1]:80". By default, splunkd listens on IPv4 only. To enable

      IPv6 support, refer to the instructions in:

      http://docs.splunk.com/Documentation/Splunk/latest/Admin/ConfigureSplunkforIPv6 

                

Objects:

	None

Required Parameters:

	None

Optional Parameters:

	None

Examples:

	None

Type "help [command]" to get help with parameters for a specific command.

Complete documentation is available online at: http://docs.splunk.com/Documentation


WARNING: Server Certificate Hostname Validation is disabled. Please see server.conf/[sslConfig]/cliVerifyServerName for details.
```

Captured from `C:\Program Files\Splunk\bin\splunk.exe --version` (exit 0):

```text
Splunk 10.4.0 (build f798d4d49089)
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `splunk.exe --version  (verified; 10.4.0)`
- `splunk.exe help  (verified; common command syntax)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** indexed search, export
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Service; license/community limits

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (local install)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\splunk-community\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Splunk Community" --tool-version "Splunk Enterprise 10.4.0.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\splunk-community\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://docs.splunk.com/Documentation/Splunk
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

