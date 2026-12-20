# Autorunsc

**Category:** `06-Persistence`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/06-Persistence/Autorunsc.md`

## Purpose and supported forensic artifacts

Sysinternals CLI autostart enumerator (help verified via -?; live scan not run).

- **Artifacts / inputs:** Autostart entries across registry/filesystem; CSV/XML output options.
- **Matrix supported inputs:** live system

## Installed version and verified executable path

- **Inventory version:** `Sysinternals (bundled)`
- **Verified file/version output:** `14.09`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\autorunsc64.exe` — verified exists (file); file_version=14.09

## Required dependencies and privileges

- **Dependencies:** Part of SysinternalsSuite
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\autorunsc64.exe" -accepteula -?` | ran | 4294967295 | stdout 282 / stderr 2261 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\SysinternalsSuite\autorunsc64.exe -accepteula -?` (exit 4294967295):

```text

Sysinternals Autoruns v14.09 - Autostart program viewer
Copyright (C) 2002-2022 Mark Russinovich
Sysinternals - www.sysinternals.com


Autorunsc shows programs configured to autostart during boot.

Usage: autorunsc [-a <*|bdeghiklmoprsw>] [-c|-ct] [-h] [-m] [-s] [-u] [-vt] [-o <output file>] [[-z <systemroot> <userprofile>] | [user]]]
  -a   Autostart entry selection:
     *    All.
     b    Boot execute.
     c    Codecs.
     d    Appinit DLLs.
     e    Explorer addons.
     g    Sidebar gadgets (Vista and higher)
     h    Image hijacks.
     i    Internet Explorer addons.
     k    Known DLLs.
     l    Logon startups (this is the default).
     m    WMI entries.
     n    Winsock protocol and network providers.
     o    Office addins.
     p    Printer monitor DLLs.
     r    LSA security providers.
     s    Autostart services and non-disabled drivers.
     t    Scheduled tasks.
     w    Winlogon entries.
  -c     Print output as CSV.
  -ct    Print output as tab-delimited values.
  -h     Show file hashes.
  -m     Hide Microsoft entries (signed entries if used with -s).
  -o     Write output to the specified file.
  -s     Verify digital signatures.
  -t     Show timestamps in normalized UTC (YYYYMMDD-hhmmss).
  -u     If VirusTotal check is enabled, show files that are unknown
         by VirusTotal or have non-zero detection, otherwise show only
         unsigned files.
  -x     Print output as XML.
  -v[rs] Query VirusTotal (www.virustotal.com) for malware based on file hash.
         Add 'r' to open reports for files with non-zero detection. Files
         reported as not previously scanned will be uploaded to VirusTotal
         if the 's' option is specified. Note scan results may not be
         available for five or more minutes.
  -vt    Before using VirusTotal features, you must accept
         VirusTotal terms of service. See:

              https://www.virustotal.com/en/about/terms-of-service/

         If you haven't accepted the terms and you omit this
         option, you will be interactively prompted.
  -z     Specifies the offline Windows system to scan.
  user   Specifies the name of the user account for which
         autorun items will be shown. Specify '*' to scan
         all user profiles.
  -nobanner
         Do not display the startup banner and copyright message.
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `autorunsc64.exe -accepteula -?  (verified help; no live collection run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** csv,xml,json
- **Output formats (Phase 4A / help-derived):** help mentions: CSV, XML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin for all

## Common errors and troubleshooting

- Probe `['-accepteula', '-?']` exited `4294967295`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Partial
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\autorunsc\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Autorunsc" --tool-version "Sysinternals (bundled)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\autorunsc\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://learn.microsoft.com/sysinternals/downloads/autoruns
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

