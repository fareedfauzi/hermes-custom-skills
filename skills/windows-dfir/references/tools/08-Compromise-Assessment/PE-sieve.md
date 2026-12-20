# PE-sieve

**Category:** `08-Compromise-Assessment`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/08-Compromise-Assessment/PE-sieve.md`

## Purpose and supported forensic artifacts

Scans a specific process for implanted PEs/hooks/patches and dumps findings (help verified).

- **Artifacts / inputs:** Live process memory by PID; implant detection.
- **Matrix supported inputs:** live processes or dumps

## Installed version and verified executable path

- **Inventory version:** `0.4.1.1`
- **Verified file/version output:** `0.4.1.1`
- `D:\DFIR-Tools\08-Compromise-Assessment\PE-sieve\pe-sieve.exe` — verified exists (file); file_version=0.4.1.1

## Required dependencies and privileges

- **Dependencies:** Standalone exe (x64)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\08-Compromise-Assessment\PE-sieve\pe-sieve.exe" /help` | ran | 0 | stdout 5529 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\08-Compromise-Assessment\PE-sieve\pe-sieve.exe /help` (exit 0):

```text
.______    _______           _______. __   ___________    ____  _______ 
|   _  \  |   ____|         /       ||  | |   ____\   \  /   / |   ____|
|  |_)  | |  |__    ______ |   (----`|  | |  |__   \   \/   /  |  |__   
|   ___/  |   __|  |______| \   \    |  | |   __|   \      /   |   __|  
|  |      |  |____      .----)   |   |  | |  |____   \    /    |  |____ 
| _|      |_______|     |_______/    |__| |_______|   \__/     |_______|
  _        _______       _______      __   _______     __       _______ 
________________________________________________________________________

Version:  0.4.1.1 (x64)
Built on: Sep 13 2025

~ from hasherezade with love ~
Scans a given process, recognizes and dumps a variety of in-memory implants:
replaced/injected PEs, shellcodes, inline hooks, patches etc.
URL: https://github.com/hasherezade/pe-sieve
---

Required:
/pid <integer: decimal, or hexadecimal with '0x' prefix>
	 : Set the PID of the target process.

Optional:

---1. scanner settings---
/quiet
	 : Print only the summary. Do not log on stdout during the scan.
/refl
	 : Make a process reflection before scan.
	   This allows i.e. to force-read inaccessible pages.

---2. scan exclusions---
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

---3. scan options---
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
/iat <*iat_scan_mode>
	 : Scan for IAT hooks.
*iat_scan_mode:
	0 - none: do not scan for IAT Hooks (default)
	1 - scan IAT, filter hooks that lead to unpatched system module
	2 - scan IAT, filter hooks that lead to ANY system module
	3 - unfiltered: scan for IAT Hooks, report all
/obfusc <*obfusc_mode>
	 : Detect encrypted content, and possible obfuscated shellcodes.
*obfusc_mode:
	0 (N) - none: do not detect obfuscated areas
	1 (S) - detect areas possibly encrypted with strong encryption
	2 (W) - detect areas possibly encrypted with weak encryption (lower entropy, possible XOR patterns)
	3 (A) - detect any: possible strong or weak encryption
/pattern <string>
	 : Set additional shellcode patterns (file in the SIG format).
/shellc <*shellc_mode>
	 : Detect shellcode implants (by patterns or statistics). 
*shellc_mode:
	0 (N) - none: do not detect shellcodes
	1 (P) - detect shellcodes by patterns
	2 (S) - detect shellco
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `pe-sieve.exe /help  (verified)`
- `pe-sieve.exe /pid <PID>  (required option from verified help; no live scan run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** json, dumped modules
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin for some processes

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes (dump dir)
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\pe-sieve\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "PE-sieve" --tool-version "0.4.1.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\pe-sieve\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/hasherezade/pe-sieve
- Download URL recorded: https://github.com/hasherezade/pe-sieve/releases/download/v0.4.1.1/pe-sieve64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

