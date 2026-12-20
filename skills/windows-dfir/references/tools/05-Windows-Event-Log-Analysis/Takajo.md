# Takajo

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/Takajo.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

> **Phase 5C:** Takajo 2.17.0 is a Hayabusa post-processor and is no longer invoked as an independent raw-EVTX scanner. `evtx-comprehensive` runs it only after a successful Hayabusa `json-timeline` run, consuming `hayabusa.jsonl`; upstream failure or missing artifact yields `dependency_blocked`. Its CSV/TXT outputs are preserved separately from Hayabusa detections.

Yamato Security post-processing/analysis tool for Hayabusa timelines and event logs (command list verified).

- **Artifacts / inputs:** Hayabusa JSONL/CSV timelines, EVTX-derived outputs.
- **Matrix supported inputs:** Hayabusa CSV results

## Installed version and verified executable path

- **Inventory version:** `2.17.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled duckdb.dll/pcre64.dll/sqlite3_64.dll; conf/ and templates/ included
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe" -h` | ran | 0 | stdout 7674 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Takajo\takajo-2.17.0-win-x64.exe -h` (exit 0):

```text
Version: 2.17.0 - Momoji Release
Usage: takajo.exe <COMMAND>

Commands:
  help                           print comprehensive or per-cmd help
  automagic                      automatically executes as many commands as
                                 possible and output results to a new folder
  convert-flatten-json           convert a Hayabusa JSONL timeline to a
                                 flattened JSONL timeline
  extract-credentials            extract plaintext credentials from the
                                 command-line auditing
  extract-scriptblocks           extract and reassemble PowerShell EID 4104
                                 script block logs
  html-report                    create static HTML summary reports for rules
                                 and computers with detections
  html-server                    create a dynamic web server to view the HTML
                                 summary reports
  list-domains                   create a list of unique domains to be used with
                                 vt-domain-lookup
  list-hashes                    create a list of process hashes to be used with
                                 vt-hash-lookup
  list-ip-addresses              create a list of unique target and/or source IP
                                 addresses to be used with vt-ip-lookup
  list-undetected-evtx           create a list of undetected evtx files
  list-unused-rules              create a list of unused sigma rules
  split-csv-timeline             split up a large CSV file into smaller ones
                                 based on the computer name
  metrics-computers              extract out metrics of events, uptime,
                                 timezone, etc... from computers
  metrics-users                  extract out metrics of logon events, target,
                                 sid, source, etc... from users
  split-json-timeline            split up a large JSONL timeline into smaller
                                 ones based on the computer name
  stack-cmdlines                 stack executed command lines
  stack-computers                stack computers
  stack-dns                      stack DNS queries and responses
  stack-ip-addresses             stack the target IP addresses (TgtIP field) or
                                 source IP addresses (SrcIP field)
  stack-logons                   stack logons by target user, target computer,
                                 source IP address and source computer
  stack-processes                stack executed processes
  stack-services                 stack service names and paths from System 7040
                                 and Security 4697 events
  stack-tasks                    stack new scheduled tasks from Security 4698
                                 events and parse out XML task content
  stack-users                    stack target users (TgtUser field) or source
                                 users (SrcUser field)
  sysmon-process-tree            output the process tree of a certain process
  timeline-logon                 create a CSV timeline of logon events
  timeline-partition-diagnostic  create a
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `takajo-2.17.0-win-x64.exe -h  (verified; command list)`
- `takajo-2.17.0-win-x64.exe help <command>  (verified help syntax)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,html
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, JSON/JSONL, XML, Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Works on Hayabusa output

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\takajo\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Takajo" --tool-version "2.17.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\takajo\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/takajo
- Download URL recorded: https://github.com/Yamato-Security/takajo/releases/download/v2.17.0/takajo-2.17.0-win-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

