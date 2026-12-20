# Chainsaw

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/Chainsaw.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

WithSecure rapid forensic artifact hunting tool using Sigma/Chainsaw rules and mappings.

- **Artifacts / inputs:** EVTX and other forensic artifacts; Sigma/rule hunting, searching, dumping.
- **Matrix supported inputs:** EVTX, JSON/XML logs

## Installed version and verified executable path

- **Inventory version:** `2.18.1`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** mappings bundled; Sigma rules from SigmaHQ/sigma master copied to rules\sigma
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe" --help` | ran | 0 | stdout 1341 / stderr 0 chars |
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe" --version` | ran | 0 | stdout 16 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\Chainsaw\chainsaw.exe --help` (exit 0):

```text
Rapidly work with Forensic Artefacts

Usage: chainsaw.exe [OPTIONS] <COMMAND>

Commands:
  dump     Dump artefacts into a different format
  hunt     Hunt through artefacts using detection rules for threat detection
  lint     Lint provided rules to ensure that they load correctly
  search   Search through forensic artefacts for keywords or patterns
  analyse  Perform various analyses on artefacts
  help     Print this message or the help of the given subcommand(s)

Options:
      --no-banner                  Hide Chainsaw's banner
      --num-threads <NUM_THREADS>  Limit the thread number (default: num of CPUs)
  -v...                            Print verbose output
  -h, --help                       Print help
  -V, --version                    Print version

Examples:

    Hunt with Sigma and Chainsaw Rules:
        ./chainsaw hunt evtx_attack_samples/ -s sigma/ --mapping mappings/sigma-event-logs-all.yml -r rules/

    Hunt with Sigma rules and output in JSON:
        ./chainsaw hunt evtx_attack_samples/ -s sigma/ --mapping mappings/sigma-event-logs-all.yml --json

    Search for the case-insensitive word 'mimikatz':
        ./chainsaw search mimikatz -i evtx_attack_samples/

    Search for Powershell Script Block Events (EventID 4014):
        ./chainsaw search -t 'Event.System.EventID: =4104' evtx_attack_samples/
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `chainsaw.exe --help  (verified)`
- `chainsaw.exe --version  (verified)`
- `chainsaw.exe search mimikatz -i <dir>  (from verified help example; not run)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,json,csv
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Sigma rules bundled

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\chainsaw\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Chainsaw" --tool-version "2.18.1" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\chainsaw\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/WithSecureLabs/chainsaw
- Download URL recorded: https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.18.1/chainsaw_x86_64-pc-windows-msvc.zip
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

