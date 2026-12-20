# The Sleuth Kit

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/02-Disk-Forensics/The-Sleuth-Kit.md`

## Purpose and supported forensic artifacts

Command-line file system forensic toolkit (mmls, fls, fsstat, icat, img_stat, etc.).

- **Artifacts / inputs:** Disk images/volumes: partition tables, file listing, inode metadata, file extraction.
- **Matrix supported inputs:** disk images (dd,E01,vhd,vmdk)

## Installed version and verified executable path

- **Inventory version:** `4.15.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Bundled DLLs in bin; pytsk3==20250312 in Python 3.11
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe" -V` | ran | 0 | stdout 27 / stderr 0 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe"` | ran | 1 | stdout 0 / stderr 848 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\fls.exe" -V` | ran | 0 | stdout 27 / stderr 0 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\fsstat.exe" -V` | ran | 0 | stdout 27 / stderr 0 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\icat.exe" -V` | ran | 0 | stdout 27 / stderr 0 chars |
| `"D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\img_stat.exe" -V` | ran | 0 | stdout 27 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe ` (exit 1):

```text
Missing image name
usage: D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe [-i imgtype] [-b dev_sector_size] [-o imgoffset] [-BrvV] [-aAmM] [-t vstype] image [images]
	-t vstype: The type of volume system (use '-t list' for list of supported types)
	-i imgtype: The format of the image file (use '-i list' for list supported types)
	-b dev_sector_size: The size (in bytes) of the device sectors
	-o imgoffset: Offset to the start of the volume that contains the partition system (in sectors)
	-B: print the rounded length in bytes
	-r: recurse and look for other partition tables in partitions (DOS Only)
	-v: verbose output
	-V: print the version
Unless any of these are specified, all volume types are shown
	-a: Show allocated volumes
	-A: Show unallocated volumes
	-m: Show metadata volumes
	-M: Hide metadata volumes
```

Captured from `D:\DFIR-Tools\02-Disk-Forensics\The-Sleuth-Kit\bin\mmls.exe -V` (exit 0):

```text
The Sleuth Kit ver 4.15.0
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `mmls.exe -V  (verified)`
- `mmls.exe <image>  (usage pattern captured from mmls with no args; not run on evidence)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,csv,body file,timeline
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** None

## Common errors and troubleshooting

- Probe `[]` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\the-sleuth-kit\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "The Sleuth Kit" --tool-version "4.15.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\the-sleuth-kit\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/sleuthkit/sleuthkit
- Download URL recorded: https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0-win32.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

