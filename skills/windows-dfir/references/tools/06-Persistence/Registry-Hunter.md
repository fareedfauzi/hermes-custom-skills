# Registry Hunter

**Category:** `06-Persistence`  
**Phase 4A readiness/status:** `STAGED_ONLY`  
**Interface:** `CMD (standalone) / Velociraptor artifact (expected)`  
**Verification level:** invocation-verified (help only; STAGED_ONLY not operationally validated)  
**Card path:** `references/tools/06-Persistence/Registry-Hunter.md`

## Purpose and supported forensic artifacts

Registry hunting tool with explicit/all hunt modes (help verified; STAGED_ONLY, no Velociraptor YAML).

- **Artifacts / inputs:** Live registry hives; persistence and suspicious registry values.
- **Matrix supported inputs:** live Windows registry (CLI)

## Installed version and verified executable path

- **Inventory version:** `v0.7.5 (exe); repo main 2026-12-15`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\06-Persistence\Registry-Hunter\reg_hunter.exe` — verified exists (file)
- `D:\DFIR-Tools\06-Persistence\Registry-Hunter` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Standalone Rust binary; no Velociraptor YAML artifacts present in repository (repo contains Rust source only); compatible with Velociraptor deployment via executable artifact/attachment
- **Privileges:** Administrator/elevated
- **SSH compatibility:** YES CLI help validated

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\06-Persistence\Registry-Hunter\reg_hunter.exe" --help` | ran | 0 | stdout 6903 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\06-Persistence\Registry-Hunter\reg_hunter.exe --help` (exit 0):

```text
Reg Hunter
    Author: Brian Kellogg
    License: MIT
    Many thanks: @Hexacorn and @SBousseaden
    Disclaimer: 
        This tool comes with no warranty or support. 
        If anyone chooses to use it, you accept all responsibility and liability.

Usage:
    reg_hunter --help
    reg_hunter [options]
    reg_hunter --explicit -f -n [--ip <ip> --port <port>]
    reg_hunter --all [-bcefimnorsuwyz] [--ip <ip> --port <port>] [--limit]
    reg_hunter --all [-bcefimnorsuwyz] [--outfile <file>] [--limit]
    reg_hunter -a --regex <regex> --path --name --value
    reg_hunter -a -y [--start <start_time> --end <end_time>]

Options:
    Registry context (one required):
        -a, --all                   Examine all the registry; HKLM and HKU
        -x, --explicit              Examine only more often forensically interesting keys and values
                                        This option will always report out all 
                                        value names and values unless values are empty/null
        -k, --key <path>            Only examine a specified reg path. [default: NONE]
                                        All sub keys will be examined as well.
                                        Searches both HKLM and HKU hives
                                        format: SOFTWARE\Microsoft\Windows\CurrentVersion

    Hunts:
        -b, --binary                Find possible MZ headers in REG_BINARY values
                                        and possible Base64 encoded MZ headers - e.g. 'TVq'
                                        Tag: MzHeader
        -c, --shell                 Find command shells (cmd.exe, powershell.exe, ...)
                                        Tag: Shell
        -e, --encoding              Find possibly encoded values
                                        Tag: Encoding
        -f, --file                  Find files referenced in registry values 
                                        and collect lnk/file metadata. If a lnk file is found, 
                                        metadata on both the lnk and file it points to will be 
                                        reported.
                                        Tag: File
        -g, --link                  Hunt for registry symbolic links
                                        WORK IN PROGRESS
        -i, --ip                    Search for IPv4 addresses
                                        Tag: IPv4
        -l, --rightleft             Hunt for RightToLeft override
                                        Tag: RightToLeft
        -m, --email                 Find email addresses
                                        Tag: Email
        -n, --null                  Hunt for null prefixed value names
                                        Tag: NullPrefixedName
        -o, --obfuscation           Find possibly obfuscated values
                                        Tag: Obfuscation
        -r, --script                Find script files
                                        Tag: Script
        -s, --shellcode             Find possible shellcode
                                        Tag: Shellcode
        -u, --unc                   F
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `reg_hunter.exe --help  (verified; STAGED_ONLY - no operational scan run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN (usage shown)
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** UNKNOWN
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Admin; no Velociraptor YAML in repo

## Common errors and troubleshooting

- STAGED_ONLY: missing Velociraptor YAML artifact integration; help invocation verified but operational scan not validated.

## Offline vs live analysis

- **Offline analysis:** No
- **Live system analysis:** Yes
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\registry-hunter\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Registry Hunter" --tool-version "v0.7.5 (exe); repo main 2026-12-15" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\registry-hunter\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/theflakes/reg_hunter
- Download URL recorded: https://github.com/theflakes/reg_hunter/releases/download/v0.7.5/reg_hunter.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

