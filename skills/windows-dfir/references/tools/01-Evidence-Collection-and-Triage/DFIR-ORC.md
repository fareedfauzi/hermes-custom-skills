# DFIR ORC

**Category:** `01-Evidence-Collection-and-Triage`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/01-Evidence-Collection-and-Triage/DFIR-ORC.md`

## Purpose and supported forensic artifacts

DFIR-ORC orchestrator with embedded tools for collection and parsing of Windows forensic artifacts.

- **Artifacts / inputs:** Event logs, registry, MFT/NTFS/USN, boot sectors, samples via GetThis/USNInfo/NTFSInfo/etc.
- **Matrix supported inputs:** live Windows system

## Installed version and verified executable path

- **Inventory version:** `v10.4.1`
- **Verified file/version output:** `v10.4.1-x64-xp`
- `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\DFIR-ORC\DFIR-ORC_x64.exe` — verified exists (file); file_version=v10.4.1-x64-xp

## Required dependencies and privileges

- **Dependencies:** Bundled binaries and PDB files; configs per DFIR-ORC docs
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\01-Evidence-Collection-and-Triage\DFIR-ORC\DFIR-ORC_x64.exe" /?` | ran | 4294967295 | stdout 1061 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\01-Evidence-Collection-and-Triage\DFIR-ORC\DFIR-ORC_x64.exe /?` (exit 4294967295):

```text
DFIR-ORC.exe v10.4.1-x64-xp

Usage: DFIR-ORC.exe <ToolName> <Tool Arguments>

    
Available tools are:

        GetThis:                          Sample collection
        NTFSInfo:                         NTFS File system enumeration
        USNInfo:                          USN Journal enumeration
        WolfLauncher:                     DFIR-ORC command scheduler
        FastFind:                         IOC Finder
        ObjInfo:                          Collect meta-data information about NT named objects
        GetSamples:                       Automate low hanging fruit sample collection
        GetSectors:                       Boot sectors, slack space collection
        FatInfo:                          FAT file system meta data dump
        ToolEmbed:                        Embed/Extract configuration data and tools
        NTFSUtil:                         Various NTFS related utilities
        RegInfo:                          Registry related data enumeration

Display help on a specific tool with: 'DFIR-ORC.exe <ToolName> /?'
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `DFIR-ORC_x64.exe /?  (verified; lists embedded tools)`
- `DFIR-ORC_x64.exe GetThis /?  (help pattern from verified output; no collection run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** xml,csv,json,zip
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin

## Common errors and troubleshooting

- Probe `['/?']` exited `4294967295`; captured output is included above as usage/help (nonzero does not necessarily mean invalid; confirm flags).

## Offline vs live analysis

- **Offline analysis:** Yes (offline catalog tools)
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\dfir-orc\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "DFIR ORC" --tool-version "v10.4.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\dfir-orc\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/DFIR-ORC/dfir-orc
- Download URL recorded: https://github.com/DFIR-ORC/dfir-orc/releases/download/v10.4.1/DFIR-ORC-binaries.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

