# WinPmem

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/WinPmem.md`

## Purpose and supported forensic artifacts

Windows physical memory acquisition driver/CLI (help shows usage and options).

- **Artifacts / inputs:** Physical memory images; live acquisition requires elevation/approval.
- **Matrix supported inputs:** live memory

## Installed version and verified executable path

- **Inventory version:** `1.6.2`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled in Inquisitor; driver component; admin rights
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe" --help` | ran | 4294967295 | stdout 1192 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe --help` (exit 4294967295):

```text
Winpmem - A memory imager for windows.
Copyright Michael Cohen (scudette@gmail.com) 2012-2014.

Version 1.6.2 Oct 23 2014
Usage:
  D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe [option] [output path]

Option:
  -l    Load the driver and exit.
  -u    Unload the driver and exit.
  -d [filename]
        Extract driver to this file (Default use random name).
  -h    Display this help.
  -w    Turn on write mode.
  -0    Use MmMapIoSpace method.
  -1    Use \\Device\PhysicalMemory method (Default for 32bit OS).
  -2    Use PTE remapping (AMD64 only - Default for 64bit OS).
  -3    Use PTE remapping with PCI instrospection (AMD64 Only).
  -e    Produce an ELF core dump.
  -p    Also acquire the pagefile. 
        This flag may be followed by the pagefile path.

NOTE: an output filename of - will write the image to STDOUT.

Examples:
D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe physmem.raw
Writes an image to physmem.raw

D:\DFIR-Tools\01-Evidence-Collection-and-Triage\Inquisitor\bin\winpmem_1.6.2.exe -e - | nc 192.168.1.1 80
Writes an elf coredump to netcat for network transport.
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `winpmem_1.6.2.exe --help  (verified; usage output)`
- `winpmem_1.6.2.exe physmem.raw  (from installed help example; live acquisition not run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** raw memory image
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin

## Common errors and troubleshooting

- Probe `['--help']` exited `4294967295`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** No
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\winpmem\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "WinPmem" --tool-version "1.6.2" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\winpmem\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Velocidex/WinPmem
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

