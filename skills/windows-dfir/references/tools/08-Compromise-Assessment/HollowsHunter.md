# HollowsHunter

**Category:** `08-Compromise-Assessment`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/08-Compromise-Assessment/HollowsHunter.md`

## Purpose and supported forensic artifacts

Process scanner built on PE-sieve for in-memory implants across processes (help verified).

- **Artifacts / inputs:** Live process memory; implants, hooks, patches, shellcode.
- **Matrix supported inputs:** processes (live) or dump files

## Installed version and verified executable path

- **Inventory version:** `0.4.1.1`
- **Verified file/version output:** `0.4.1.1`
- `D:\DFIR-Tools\08-Compromise-Assessment\HollowsHunter\hollows_hunter.exe` — verified exists (file); file_version=0.4.1.1

## Required dependencies and privileges

- **Dependencies:** Standalone exe (x64)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\08-Compromise-Assessment\HollowsHunter\hollows_hunter.exe" /help` | ran | 0 | stdout 6718 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\08-Compromise-Assessment\HollowsHunter\hollows_hunter.exe /help` (exit 0):

```text
@@@  @@@  @@@@@@  @@@      @@@       @@@@@@  @@@  @@@  @@@  @@@@@@
@@!  @@@ @@!  @@@ @@!      @@!      @@!  @@@ @@!  @@!  @@! !@@    
@!@!@!@! @!@  !@! @!!      @!!      @!@  !@! @!!  !!@  @!@  !@@!! 
!!:  !!! !!:  !!! !!:      !!:      !!:  !!!  !:  !!:  !!      !:!
 :   : :  : :. :  : ::.: : : ::.: :  : :. :    ::.:  :::   ::.: : 
       @@@  @@@ @@@  @@@ @@@  @@@ @@@@@@@ @@@@@@@@ @@@@@@@        
       @@!  @@@ @@!  @@@ @@!@!@@@   @!!   @@!      @@!  @@@       
       @!@!@!@! @!@  !@! @!@@!!@!   @!!   @!!!:!   @!@!!@!        
       !!:  !!! !!:  !!! !!:  !!!   !!:   !!:      !!: :!!        
        :   : :  :.:: :  ::    :     :    : :: ::   :   : :       

HollowsHunter v.0.4.1.1 (x64)
Built on: Sep 13 2025

using: PE-sieve v.0.4.1.1

Scans running processes. Recognizes and dumps a variety of in-memory implants:
replaced/implanted PEs, shellcodes, hooks, patches, etc.
URL: https://github.com/hasherezade/hollows_hunter
---

Optional:

---1. scan targets---
/pid <list: dec or hex, separated by ';'>
	 : Scan only processes with given PIDs
	   Example: 5367;0xa90
/pname <list: separated by ';'>
	 : Scan only processes with given names.
	   Example: iexplore.exe;firefox.exe
/ptimes <integer: dec>
	 : Scan only processes created N seconds before HH, or later.

---2. scanner settings---
/cache <*cache_mode>
	 : Use modules caching. This can speed up the scan (on the cost of memory consumption).

*cache_mode:
	0 (D) - cache always disabled
	1 (A) - automatically enable cache in continuous scanning mode (default)
	2 (E) - cache always enabled
/loop
	 : Enable continuous scanning.
/quiet
	 : Print only the summary. Do not log on stdout during the scan.
/refl
	 : Make a process reflection before scan.
	   This allows i.e. to force-read inaccessible pages.

---3. scan exclusions---
/dnet <*dotnet_policy>
	 : Set the policy for scanning managed processes (.NET).
*dotnet_policy:
	0 - none: treat managed processes same as native
	1 - skip mapping mismatch (in .NET modules only)
	2 - skip shellcodes (in all modules within the managed process)
	3 - skip hooked modules (in all modules within the managed process)
	4 - skip all the above (mapping, shellcodes, hooks)
/mignore <list: separated by ';'>
	 : Do not scan module/s with given name/s.
	   Example: kernel32.dll;user32.dll
/pignore <list: separated by ';'>
	 : Do not scan process/es with given name/s.
	   Example: explorer.exe;conhost.exe

---4. scan options---
/data <*data_scan_mode>
	 : Set if non-executable pages should be scanned.
*data_scan_mode:
	0 - none: do not scan non-executable pages
	1 - .NET: scan non-executable in .NET applications
	2 - if no DEP: scan non-exec if DEP is disabled (or if is .NET)
	3 - always: scan non-executable pages unconditionally
	4 - include inaccessible: scan non-executable pages unconditionally;
	    in reflection mode (/refl): scan also inaccessible pages
	5 - scan inaccessible pages, but exclude other non-executable;
	    works in reflection mode (/refl) only
/etw
	 : Use ETW (requires Administrator privilege).
/hooks
	 : Detect inline hooks and in-memory patches.
/iat <*iat_scan_mode>
	 : Scan for IAT hooks.
*iat_scan_mode:
	0 - none: do not scan for IAT Hooks 
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `hollows_hunter.exe /help  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** json, reports, dumped modules
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin/SeDebug for all processes

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes (dump files)
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\hollowshunter\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "HollowsHunter" --tool-version "0.4.1.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\hollowshunter\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/hasherezade/hollows_hunter
- Download URL recorded: https://github.com/hasherezade/hollows_hunter/releases/download/v0.4.1.1/hollows_hunter64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

