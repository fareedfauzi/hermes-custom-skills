# MemProcFS

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.1 against retained Windows benign fixture output).

**Category:** `03-Memory-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/Virtual Filesystem`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/03-Memory-Analysis/MemProcFS.md`

## Purpose and supported forensic artifacts

Memory forensic virtual filesystem/CLI by Ulf Frisk; maps memory dump structures to files.

- **Artifacts / inputs:** Memory dumps: processes, modules, handles, network, registry, strings via virtual files.
- **Matrix supported inputs:** memory dumps (raw, crash, VMware)

## Installed version and verified executable path

- **Inventory version:** `5.18.1.240`
- **Verified file/version output:** `5.18.1.240`
- `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe` — verified exists (file); file_version=5.18.1.240
- `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled DLLs, python bindings, symbols; LeechCore; winpmem_x64.sys
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe" -h` | ran | 1 | stdout 7472 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\03-Memory-Analysis\MemProcFS\MemProcFS.exe -h` (exit 1):

```text
MemProcFS v5.18.1 COMMAND LINE REFERENCE:                                   
 MemProcFS may be used in stand-alone mode with support for memory dump files, 
 local memory via winpmem driver or together with PCILeech DMA devices.        
 -----                                                                         
 MemProcFS Copyright (c) Ulf Frisk 2018-2026
 License: GNU Affero General Public License v3.0                               
 Contact information: pcileech@frizk.net                                       
 MemProcFS:    https://github.com/ufrisk/MemProcFS                             
 LeechCore:    https://github.com/ufrisk/LeechCore                             
 PCILeech:     https://github.com/ufrisk/pcileech                              
 Licensed To:  GNU Affero General Public License v3.0 - OPEN SOURCE USER.
 -----                                                                         
 The recommended way to use MemProcFS is to specify a memory acquisition device
 in the -device option. Options -f and -z equals -device.                      
 Example 1: MemProcFS.exe -f c:\temp\memdump-win10x64.raw                    
 Example 2: MemProcFS.exe -device c:\temp\memdump-win10x64.dmp -forensic 1   
 Example 3: MemProcFS.exe -device FPGA                                         
 Example 4: MemProcFS.exe -device PMEM://c:\temp\winpmem_x64.sys             
 -----                                                                         
 Valid options:                                                                
   -device : select memory acquisition device or memory dump file to use.      
          Valid options: <any device supported by the leechcore library>       
          such as, but not limited to: <memory_dump_file>, PMEM, FPGA          
          ---                                                                  
          Options -f and -z equals -device.                                    
          Please see https://github.com/ufrisk/LeechCore for additional info.  
   -remote : connect to a remote host running the LeechAgent. Please see the   
          LeechCore documentation for more information.                        
   -remotefs : connect to a remote LeechAgent hosting a remote MemProcFS.      
   -v   : verbose option. Additional information is displayed in the output.   
          Option has no value. Example: -v                                     
   -vv  : extra verbose option. More detailed additional information is shown  
          in output. Option has no value. Example: -vv                         
   -vvv : super verbose option. Show all data transferred such as PCIe TLPs.   
          Option has no value. Example: -vvv                                   
   -version : display version.                                                 
   -logfile : specify an optional log file.                                    
   -loglevel : specify the log verbosity level as a comma-separated list.      
          Please consult https://github.com/ufrisk/MemProcFS/wiki for details. 
          example: -loglevel 4,f:5,f:VMM:6                                     
   -max : memory max address, valid range: 0x0 .. 
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `MemProcFS.exe -h  (verified; examples captured)`
- `MemProcFS.exe -f <memory_dump>  (example from verified help; not executed)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** virtual FS, text, CSV, HTML
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin for live device

## Common errors and troubleshooting

- Probe `['-h']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (with live FFPipe/device)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\memprocfs\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "MemProcFS" --tool-version "5.18.1.240" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\memprocfs\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Phase 5C.1 offline automation

- Adapter `memprocfs` runs `MemProcFS.exe -device <memory-image> -forensic 1 -disable-symbolserver -pythonexec <memprocfs_export.py>` with the isolated run directory passed as `MEMPROCFS_OUT`; no live acquisition or live process inspection.
- Helper exports forensic CSVs (`process.csv`, `net.csv`, `services.csv`, `drivers.csv`, `findevil.csv`, `timeline_process.csv`, `modules.csv`, `handles.csv`, plus large raw `timeline_all.csv`/`timeline_registry.csv`/`files.csv` companions retained raw/opaque).
- Fixture validation: bundled benign/training `memory_dump.mem`, 5,368,709,120 bytes, SHA256 `3960da5652661743270c16be8d1153be181b9c6e5edf42a0bade71df492d71a7`; produced 147 processes, 58,980 normalized records in ~77 s. Profiles: `memory-comprehensive`. Volatility 3 offline plugins are also processing-validated in Phase 5C.2 using the existing symbol cache; `memory-comprehensive` runs both frameworks independently.

## Official documentation and source references

- Official repository/download recorded: https://github.com/ufrisk/MemProcFS
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

