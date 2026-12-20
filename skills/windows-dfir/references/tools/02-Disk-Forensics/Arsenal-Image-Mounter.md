# Arsenal Image Mounter

**Phase 5B migration:** moved with intact contents to `D:\DFIR-Tools\Manual Tools\Arsenal Image Mounter` (original `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter`); excluded from automated discovery/selection/execution.

**Category:** `02-Disk-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD/GUI`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/02-Disk-Forensics/Arsenal-Image-Mounter.md`

## Purpose and supported forensic artifacts

Virtual SCSI disk mounter (GUI and aim_cli) for mounting forensic images read-only/writable with overlays.

- **Artifacts / inputs:** Raw/E01/AFF4/QCOW images; mount and inspect filesystem.
- **Matrix supported inputs:** disk images

## Installed version and verified executable path

- **Inventory version:** `3.10.257`
- **Verified file/version output:** `3.10.257`
- `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter\ArsenalImageMounter.exe` — verified exists (file); file_version=3.10.257; product_version=3.10
- `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Bundled .NET runtimes/DLLs; Dokan driver (DokanSetup installed previously)
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter\aim_cli.exe" --help` | ran | 1 | stdout 2559 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\02-Disk-Forensics\Arsenal-Image-Mounter\aim_cli.exe --help` (exit 1):

```text
aim_cli

Arsenal Image Mounter CLI (AIM CLI) - an integrated command line interface to
    the Arsenal Image Mounter virtual SCSI miniport driver.

Before using AIM CLI, please see readme_cli.txt and "Arsenal Recon - End User
    License Agreement.txt" for detailed usage and license information.

Please note: AIM CLI should be run with administrative privileges. If you would
    like to use AIM CLI to interact with EnCase (E01 and Ex01), AFF4 forensic
    disk images or QEMU Qcow images, you must make the Libewf (libewf.dll),
    LibAFF4 (libaff4.dll) and Libqcow (libqcow.dll) libraries available in the
    expected (/lib/x64) or same folder as aim_cli.exe. AIM CLI now mounts disk
    images in read-only mode by default.

Syntax to mount a raw/forensic/virtual machine disk image as a "real" disk:
aim_cli --mount[=removable|cdrom] [--buffersize=bytes] [--readonly|--writable]
    [--fakesig] [--fakembr] --filename=imagefilename
    [--provider=None|DiscUtils|LibAFF4|MultiPartRaw|LibQcow|LibEwf]
    [--writeoverlay=differencingimagefile [--autodelete]] [--background]

Syntax to start shared memory service mode, for mounting from other
    applications:
aim_cli --name=objectname [--buffersize=bytes] [--readonly|--writable]
    [--fakembr] --filename=imagefilename
    [--provider=None|DiscUtils|LibAFF4|MultiPartRaw|LibQcow|LibEwf]
    [--background]

Syntax to start TCP/IP service mode, for mounting from other computers:
aim_cli [--ipaddress=listenaddress] --port=tcpport [--readonly|--writable]
    [--fakembr] --filename=imagefilename
    [--provider=None|DiscUtils|LibAFF4|MultiPartRaw|LibQcow|LibEwf]
    [--background]

Syntax to convert a disk image without mounting:
aim_cli --filename=imagefilename [--fakembr]
    [--provider=None|DiscUtils|LibAFF4|MultiPartRaw|LibQcow|LibEwf]
    --convert=outputimagefilename [--variant=fixed|dynamic] [--background]
aim_cli --filename=imagefilename [--fakembr]
    [--provider=None|DiscUtils|LibAFF4|MultiPartRaw|LibQcow|LibEwf]
    --convert=\\?\PhysicalDriveN [--background]

Syntax to save as a new disk image after mounting:
aim_cli --device=devicenumber --saveas=outputimagefilename
    [--variant=fixed|dynamic] [--background]

Syntax to save a physical disk as an image file:
aim_cli --device=\\?\PhysicalDriveN --convert=outputimagefilename
    [--variant=fixed|dynamic] [--background]

Syntax to dismount a mounted device:
aim_cli --dismount[=devicenumber] [--force]

Syntax to display a list of mounted devices:
aim_cli --list
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `aim_cli.exe --help  (verified; syntax list captured)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** mounted volume
- **Output formats (Phase 4A / help-derived):**  aim_cli
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin driver for mounting

## Common errors and troubleshooting

- Probe `['--help']` exited `1`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\arsenal-image-mounter\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Arsenal Image Mounter" --tool-version "3.10.257" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\arsenal-image-mounter\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Execution routing (Phase 4F.1 — MANUAL_ONLY)

**Classification:** MANUAL_ONLY — excluded from automated execution. Retain this card, inventory entry and artifact mappings. A manual recommendation is not completed analysis.

- **Why manual-only:** GUI disk-image mounting; automation would mount volumes/drivers and is not allowed in standard runner
- **Preferred validated CLI/programmatic alternatives:** Read images read-only with The Sleuth Kit (no mount) for filesystem extraction; use OSFMount only with explicit approval.
- **Manual guidance (what to open, inspect, why):** Open the disk image only when a mounted volume view is needed. Inspect VSS/custom disk layout, partition mapping and file content; mounting changes system state and is a manual, approval-gated action.
- **Automated runner behavior:** `dfir_exec.py run --tool arsenal-image-mounter ...` rejects with `MANUAL_ONLY`; no GUI automation is implemented.
- **Reference:** `../../manual-only-tools.md` (or appropriate relative path).

## Official documentation and source references

- Official repository/download recorded: https://arsenalrecon.com/downloads
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

