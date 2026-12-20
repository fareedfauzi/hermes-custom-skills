# OSFMount

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/02-Disk-Forensics/OSFMount.md`

## Purpose and supported forensic artifacts

PassMark virtual disk mounting tool (GUI + OSFMount.com CLI) for images and memory dumps.

- **Artifacts / inputs:** Raw/forensic disk images, split images, memory dumps; mount as read-only drive.
- **Matrix supported inputs:** disk images

## Installed version and verified executable path

- **Inventory version:** `3.3.1000.0`
- **Verified file/version output:** `3.3.1000.0`
- `C:\Program Files\OSFMount\OSFMount.exe` — verified exists (file); file_version=3.3.1000.0
- `C:\Program Files\OSFMount\OSFMount.com` — verified exists (file)
- `C:\Program Files\OSFMount` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Windows driver installed by official Inno Setup installer (elevated; admin context); no images mounted during validation
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\OSFMount\OSFMount.com" -h` | ran | 4294967295 | stdout 0 / stderr 5910 chars |
| `"C:\Program Files\OSFMount\OSFMount.com" --version` | ran | 0 | stdout 2205 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\OSFMount\OSFMount.com -h` (exit 4294967295):

```text
PassMark OSFMount Command Line Interface.

For copyrights and credits, type osfmount --version


Syntax:

osfmount -a -t type -m mountpoint [-n] [-o opt1[,opt2 ...]] [-f|-F file]

       [-s size] [-b offset] [-v partition]

osfmount -d|-D [-m mountpoint]

osfmount -l [-m mountpoint]


-a      Mount a virtual disk.


-d      Dismount a virtual disk.

-D      Force dismount a virtual disk.


-t type

        Select the backingstore for the virtual disk.


   vm      Virtual disk is backed by virtual memory (ie. RAM disk).

           If -f is specified, that file is pre-loaded into the virtual memory.


   file    Virtual disk is backed by the file specified with -f file


   file+wc Virtual disk is backed by the file and an existing write cache file (.osfdelta)

           specified with -f file

           LIMITATIONS: The disk must be mounted using physical emulation.


-f file or -F file

        File to use as for virtual disk.


-l      List configured devices. If given with -m, display details about

        that particular device.



-s size

        Size of the virtual disk. Size is number of bytes unless suffixed with

          'b'    number of 512-byte blocks

          'K'    kilobytes

          'M'    megabytes

          'G'    gigabytes

          'T'    terabytes

          'k'    thousand (1,000) bytes

          'm'    million (1,000,000) bytes

          'g'    billion (1,000,000,000) bytes

          't'    trillion (1,000,000,000,000) bytes

        The suffix can also be % to indicate percentage of free physical memory which

        could be useful when creating vm type virtual disks.


        It is optional to specify a size unless the file to use for a file type virtual disk

        does not already exist or when a vm type virtual disk is created without

        specifying an initialization image file using the -f or -F.


        The size can be a negative value to indicate the size of free physical

        memory minus this size. If you e.g. type -400M the size of the virtual

        disk will be the amount of free physical memory minus 400 MB.


-b offset

        Specifies an offset in an image file where the virtual disk begins.

        If not specified, the offset shall be automatically calculated.


-v partition

        Specifies which partition (1-based) to mount when mounting a raw hard disk image

        file containing a MBR or GPT partition table.


        You can specify '#' to automatically select the first detected partition.

        You can specify 'all' to automatically mount all detected partitions.


        If this option is not specified, the entire image shall be mounted using physical emulation.


-o option[,option2,...]

        Set or reset options.


   ro      Creates a read-only virtual disk.

           This is enabled by default if -f is specified.


   rw      Specifies that the virtual disk should be read/writable in direct write mode.

           This is enabled by default if vm type virtual disk is created.


   wc      Specifies that the virtual disk should be read/writable in write cache mode.

           This preserves the data of the original image file.

           A w
...[truncated; run the installed command with -h for full options]
```

Captured from `C:\Program Files\OSFMount\OSFMount.com --version` (exit 0):

```text
PassMark OSFMount Command Line Interface.
Version V3.3 (Build 1000) - (Compiled Aug 11 2026)

Copyright (C) 2010-2019 PassMark Software.


The initial version was based on ImDisk Virtual Disk Driver, by Olof Lagerkvist(http://www.ltr-data.se).

Copyright (C) 2004-2010 Olof Lagerkvist.


http://www.ltr-data.se     olof@ltr-data.se


Permission is hereby granted, free of charge, to any person

obtaining a copy of this software and associated documentation

files (the "Software"), to deal in the Software without

restriction, including without limitation the rights to use,

copy, modify, merge, publish, distribute, sublicense, and/or

sell copies of the Software, and to permit persons to whom the

Software is furnished to do so, subject to the following

conditions:



The above copyright notice and this permission notice shall be

included in all copies or substantial portions of the Software.



THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,

EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES

OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND

NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT

HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,

WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING

FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR

OTHER DEALINGS IN THE SOFTWARE.



This program contains some GNU GPL licensed code:

- Parts related to floppy emulation based on VFD by Ken Kato.

  http://chitchat.at.infoseek.co.jp/vmware/vfd.html

Copyright (C) Free Software Foundation, Inc.

Read gpl.txt for the full GNU GPL license.



This software contains some GNU LGPLv3 licensed code:

- Parts related to EnCase/SMART images by Joachim Metz.

http://sourceforge.net/projects/libewf

Copyright (C) Free Software Foundation, Inc.

Read http://www.gnu.org/copyleft/lesser.html for the full GNU LGPLv3 license.



This program may contain BSD licensed code:

- Some code ported to NT from the FreeBSD md driver by Olof Lagerkvist.

  http://www.ltr-data.se

Copyright (C) The FreeBSD Project.

Copyright (C) The Regents of the University of California.
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `OSFMount.com -h  (verified; syntax captured)`
- `OSFMount.com --version  (verified)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** mounted volume
- **Output formats (Phase 4A / help-derived):** help mentions: Markdown/HTML
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin driver; CLI usage validated

## Common errors and troubleshooting

- Probe `['-h']` exited `4294967295`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\osfmount\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "OSFMount" --tool-version "3.3.1000.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\osfmount\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://www.osforensics.com/tools/mount-disk-images.html
- Download URL recorded: https://www.osforensics.com/downloads/osfmount.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

