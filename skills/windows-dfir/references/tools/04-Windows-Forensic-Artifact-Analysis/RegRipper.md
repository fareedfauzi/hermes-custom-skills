# RegRipper

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/RegRipper.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Perl/CLI registry parser using plugins/profiles; rip.exe CLI help verified; rr.exe help probe timed out.

- **Artifacts / inputs:** Registry hives; plugin-based artifact extraction.
- **Matrix supported inputs:** registry hives/transaction logs

## Installed version and verified executable path

- **Inventory version:** `3.0 (master, 2024 build)`
- **Verified file/version output:** `1.0.0.0`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rr.exe` — verified exists (file); file_version=1.0.0.0
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Perl (core plugins), bundled p2x5124.dll
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rr.exe" -h` | timeout | — | timed out after 20.04s (no output captured) |
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rip.exe" -h` | ran | 0 | stdout 1427 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\RegRipper3.0-master\rip.exe -h` (exit 0):

```text
Rip v.3.0 - CLI RegRipper tool	
Rip [-r Reg hive file] [-f profile] [-p plugin] [options]
Parse Windows Registry files, using either a single module, or a profile.

NOTE: This tool does NOT automatically process Registry transaction logs! The tool 
does check to see if the hive is dirty, but does not automatically process the
transaction logs.  If you need to incorporate transaction logs, please consider 
using yarp + registryFlush.py, or rla.exe from Eric Zimmerman.

  -r [hive] .........Registry hive file to parse
  -d ................Check to see if the hive is dirty 
  -g ................Guess the hive file type 
  -a ................Automatically run hive-specific plugins 
  -aT ...............Automatically run hive-specific TLN plugins 
  -f [profile].......use the profile 
  -p [plugin]........use the plugin
  -l ................list all plugins
  -c ................Output plugin list in CSV format (use with -l)
  -s systemname......system name (TLN support)
  -u username........User name (TLN support)
  -uP ...............Update default profiles
  -h.................Help (print this information)
  
Ex: C:\>rip -r c:\case\system -f system
    C:\>rip -r c:\case\ntuser.dat -p userassist
    C:\>rip -r c:\case\ntuser.dat -a
    C:\>rip -l -c

All output goes to STDOUT; use redirection (ie, > or >>) to output to a file.
  
copyright 2020 Quantum Analytics Research, LLC
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `rip.exe -h  (verified)`
- `rip.exe -r "<hive>" -f system  (from verified help example)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,json? (plugins vary)
- **Output formats (Phase 4A / help-derived):** help mentions: CSV
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Plugin coverage varies

## Common errors and troubleshooting

- Probe `['-h']` returned `timeout` (interactive/no output; see probe table).
- `rr.exe -h` timed out in probe (interactive/GUI-like behavior); use `rip.exe` CLI whose help was verified.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\regripper\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "RegRipper" --tool-version "3.0 (master, 2024 build)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\regripper\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/keydet89/RegRipper3.0
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

