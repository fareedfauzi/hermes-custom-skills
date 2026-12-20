# APT-Hunter

**Category:** `05-Windows-Event-Log-Analysis`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/05-Windows-Event-Log-Analysis/APT-Hunter.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

Event log hunting tool with built-in detection rules and timeline/HTML reporting.

- **Artifacts / inputs:** Windows event logs directory; APT hunt outputs.
- **Matrix supported inputs:** EVTX files

## Installed version and verified executable path

- **Inventory version:** `V4.0`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe` — verified exists (file)

## Required dependencies and privileges

- **Dependencies:** Standalone compiled exe (no Python venv needed)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe" -h` | ran | 0 | stdout 6181 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `D:\DFIR-Tools\05-Windows-Event-Log-Analysis\APT-Hunter\APT-Hunter.exe -h` (exit 0):

```text
/$$$$$$  /$$$$$$$  /$$$$$$$$         /$$   /$$                       /$$
 /$$__  $$| $$__  $$|__  $$__/        | $$  | $$                      | $$
| $$  \ $$| $$  \ $$   | $$           | $$  | $$ /$$   /$$ /$$$$$$$  /$$$$$$    /$$$$$$   /$$$$$$
| $$$$$$$$| $$$$$$$/   | $$    /$$$$$$| $$$$$$$$| $$  | $$| $$__  $$|_  $$_/   /$$__  $$ /$$__  $$
| $$__  $$| $$____/    | $$   |______/| $$__  $$| $$  | $$| $$  \ $$  | $$    | $$$$$$$$| $$  \__/
| $$  | $$| $$         | $$           | $$  | $$| $$  | $$| $$  | $$  | $$ /$$| $$_____/| $$
| $$  | $$| $$         | $$           | $$  | $$|  $$$$$$/| $$  | $$  |  $$$$/|  $$$$$$$| $$
|__/  |__/|__/         |__/           |__/  |__/ \______/ |__/  |__/   \___/   \_______/|__/

                                                                By : Ahmed Khlief , @ahmed_khlief
                                                                Version : 3.3
                                                                                                  
usage: APT-Hunter.exe [-h] [-p PATH] [-o OUT] [-tz TIMEZONE] [-o365hunt]
                      [-o365rules O365RULES] [-o365raw] [-hunt HUNT]
                      [-huntfile HUNTFILE] [-eid EID] [-start START]
                      [-end END] [-procexec] [-logon] [-objaccess]
                      [-allreport] [-sigma] [-rules RULES] [-cores CORES]
                      [-web] [-webview WEBVIEW] [-webhost WEBHOST]
                      [-webport WEBPORT] [-llm]
                      [-llm-provider {ollama,llmstudio,llama.cpp}]
                      [-llm-url LLM_URL] [-llm-model LLM_MODEL]
                      [-llm-severity {Informational,Low,Medium,High,Critical}]
                      [-llm-key LLM_KEY] [-llm-batch LLM_BATCH]
                      [-llm-context LLM_CONTEXT]

options:
  -h, --help            show this help message and exit
  -p, --path PATH       path to folder containing windows event logs , APT-
                        Hunter will detect each log type automatically
  -o, --out OUT         output file name
  -tz, --timezone TIMEZONE
                        default Timezone is Local timezone , you can enter (
                        'local' : for local timzone , <Country time zone> :
                        like (Asia/Dubai) )
  -o365hunt, --o365hunt
                        office365 audit log hunting
  -o365rules, --o365rules O365RULES
                        detection rules for office365 hunt , if not provided
                        default rules will be used
  -o365raw, --o365raw   include office365 flattened raw data
  -hunt, --hunt HUNT    String or regex to be searched in evtx log path
  -huntfile, --huntfile HUNTFILE
                        file contain Strings or regex to be searched in evtx
                        log path ( strings should be new line separated )
  -eid, --eid EID       Event ID to search if you chosed the hunt module
  -start, --start START
                        Start time for timeline ( use ISO format
                        Ex:2022-04-03T20:56+04:00 )
  -end, --end END       End time for timeline ( use ISO format Ex:
                        2022-04-03T20:56+04:00 or 2022-04-03T20:56 or
                        2
...[truncated; run the installed command with -h for full options]
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `APT-Hunter.exe -h  (verified)`
- `APT-Hunter.exe -p <evtx_dir> -o <out>  (flags from verified usage)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** xlsx reports? text
- **Output formats (Phase 4A / help-derived):** help mentions: JSON/JSONL, XLSX
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Windows EVTX focus

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\apt-hunter\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "APT-Hunter" --tool-version "V4.0" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\apt-hunter\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/ahmedkhlief/APT-Hunter
- Download URL recorded: https://github.com/ahmedkhlief/APT-Hunter/releases/download/V4.0/APT-Hunter.exe
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

