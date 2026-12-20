# Senrigan

**Category:** `10-Cloud-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `WEB GUI/Docker`  
**Verification level:** documented-only (Phase 3 container status; not re-run in 4D)  
**Card path:** `references/tools/10-Cloud-Forensics/Senrigan.md`

## Purpose and supported forensic artifacts

Docker-based cloud forensics/visualization stack (Phase 3 built images; agent/dashboard healthy, config-viz unhealthy).

- **Artifacts / inputs:** Cloud logs/evidence visualization dashboards.
- **Matrix supported inputs:** AWS CloudTrail/CloudWatch logs

## Installed version and verified executable path

- **Inventory version:** `v1.1.0 repo main (images built locally)`
- **Verified file/version output:** not available from metadata/probe
- `D:\DFIR-Tools\10-Cloud-Forensics\Senrigan\docker\docker-compose.yml` — verified exists (file)
- `D:\DFIR-Tools\10-Cloud-Forensics\Senrigan` — verified exists (directory)

## Required dependencies and privileges

- **Dependencies:** Docker Desktop 29.9.3 (WSL2 backend), Docker Compose v5.7.0; images senrigan-dashboard, docker-agent, docker-config-viz built locally; .env with generated SUPERSET_SECRET_KEY; persistent storage docker\data\db and docker superset_home volume threat-hunting-superset-home
- **Privileges:** Standard user
- **SSH compatibility:** YES HTTP endpoints checked from workstation; Docker over SSH

## Command verification (help/version probes)

- No probe executed for this tool (GUI/excluded/deferred/dependency-only or not safe to invoke in 4D). Status and paths above come from file/metadata verification only.

## CLI syntax and supported parameters

No installed help/CLI capture was performed or available. Do **not** infer CLI syntax for this tool; use GUI/vendor documentation or verify safely with the vendor's documented help switch before any use.

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `cd "D:\DFIR-Tools\10-Cloud-Forensics\Senrigan\docker"; docker compose up -d  (from `TOOL-INVENTORY.json`; not verified in Phase 4D — check help/card before use)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** Superset dashboards, DuckDB
- **Output formats (Phase 4A / help-derived):** UNKNOWN
- **Batch processing:** Yes
- **Machine-readable output:** UNKNOWN

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** Docker Desktop must be running; config-viz needs data

## Common errors and troubleshooting

- Phase 3: agent/dashboard healthy on 8501/8088; config-viz on 8502 returned HTTP 500 with empty DuckDB data. Docker Desktop starts only via scheduled task in interactive session.

## Offline vs live analysis

- **Offline analysis:** Yes (Docker)
- **Live system analysis:** No
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\senrigan\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "Senrigan" --tool-version "v1.1.0 repo main (images built locally)" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\senrigan\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://github.com/Yamato-Security/senrigan
- Download URL recorded: https://codeload.github.com/Yamato-Security/senrigan/zip/refs/heads/main
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

