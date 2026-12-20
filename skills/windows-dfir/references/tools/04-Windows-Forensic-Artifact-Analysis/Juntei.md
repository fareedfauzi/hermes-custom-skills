# Juntei

**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 5C.1 against retained Windows benign fixture output).

**Category:** `04-Windows-Forensic-Artifact-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/04-Windows-Forensic-Artifact-Analysis/Juntei.md`

## Purpose and supported forensic artifacts

Eric Zimmerman utility for USN Journal ($UsnJrnl) parsing/analysis (help verified; usage limited in help output).

- **Artifacts / inputs:** NTFS $UsnJrnl:$J files.
- **Matrix supported inputs:** UNKNOWN (help validated)

## Installed version and verified executable path

- **Inventory version:** `1.3.1`
- **Verified file/version output:** `1.3.1`
- `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe` — verified exists (file); file_version=1.3.1

## Required dependencies and privileges

- **Dependencies:** Bundled rules/config in single exe
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe" -h` | ran | 0 | stdout 1040 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\04-Windows-Forensic-Artifact-Analysis\Juntei\juntei-1.3.1-win-x64.exe -h` (exit 0):

```text
[0m[38;2;0;255;0m
  ┏┳┓ ┏┳━┓ ┏┳━━━━┳━━━┳━━┓
  ┃┃┃ ┃┃ ┗┓┃┃┏┓┏┓┃┏━━┻┓┏┛
  ┃┃┃ ┃┃┏┓┗┛┣┛┃┃┗┫┗━━┓┃┃
┏┓┃┃┃ ┃┃┃┗┓ ┃ ┃┃ ┃┏━━┛┃┃
┃┗┛┃┗━┛┃┃ ┃ ┃ ┃┃ ┃┗━━┳┛┗┓
┗━━┻━━━┻┛ ┗━┛ ┗┛ ┗━━━┻━━┛
   by Yamato Security

[0mVersion: 1.3.1 (IIS Armageddon Release)

Usage: juntei <COMMAND>

Commands:
  auto-parse          Discover and parse Windows evidence
  carve-evtx          Carve event-log chunks from disk images and memory
  help                Print this message or the help of the given subcommand(s)
  mount               Mount a VHDX or E01 disk image read-only (FUSE)
  parse-ese           Parse ESE databases
  parse-file          Parse file artifacts
  parse-ntfs          Parse NTFS artifacts
  parse-registry      Parse registry hives
  parse-sqlite        Parse SQLite databases
  persistence-hunter  Hunt offline Windows persistence
  super-timeline      Build a forensic timeline (optionally sorted)
  yara-scan           Scan collected files with local or YARA Forge rules

Options:
  -h, --help     Print help
  -V, --version  Print version
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `juntei-1.3.1-win-x64.exe -h  (verified; command list only)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** UNKNOWN
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Windows artifact tool; verify usage from --help

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\juntei\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Juntei" --tool-version "1.3.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\juntei\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Phase 5C.1 offline automation

- Adapter `juntei` supports offline single-file modes: `browser` (`parse-sqlite browser`), `prefetch` (`parse-file prefetch`), `persistence` (`parse-registry persistence`), `system_info` (`parse-registry system-info`). Output is `juntei.jsonl` (`-t jsonl -q -K -C`).
- Fixture validation: 48 browser, 1 prefetch, 152 persistence, 1 system-info normalized records from benign Windows fixtures; parser `juntei_jsonl_v1` preserves JSON fields and timestamps.
- Profiles: `browser-comprehensive`, `prefetch-comprehensive`, `registry-comprehensive`; workspace routing updated. `auto-parse` directory mode is not advertised.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/juntei
- Download URL recorded: https://github.com/Yamato-Security/juntei/releases/download/v1.3.1/juntei-1.3.1-win-x64.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

