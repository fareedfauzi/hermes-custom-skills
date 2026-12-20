# Safe Tool Execution Framework (Phase 4F + 4F.1/4F.2 expansion)

`scripts/execution/dfir_exec.py` is a standard-library Python runner that executes only allowlisted forensic tool adapters. It does **not** expose an arbitrary shell, executable path, free-form argv or caller-selected output directory. Evidence and outputs stay on the Windows workstation; Hermes invokes the runner through `dfir_remote.py` over the `dfir-pc` SSH transport.

## Components

- `scripts/execution/dfir_exec.py` — engine: selection, preflight, isolated run dirs, shell-free subprocess execution, timeouts/cancellation, slots/parallel batch, recovery/retry, isolated single-file staging for directory/profile tools, output hashing, manual-only rejection and Phase 4C evidence/provenance registration.
- `scripts/execution/adapters.py` — **35 allowlisted adapters, all 35 processing-validated**: 31 baseline through Phase 5C.1 plus Volatility 3, SrumECmd, WxTCmd and OLEDump validated in Phase 5C.2. All are offline/read-only with no risk flags; no arbitrary shell; typed options only.
- `scripts/execution/manual_only_tools.json` — 27 `MANUAL_ONLY` tools with reasons, CLI/programmatic alternatives, Phase 5B migration status/paths and evidence/manual guidance.
- `scripts/execution/manual_tools.py`, `manual_tools_manifest.json`, `manual_tools_rollback.json` — Phase 5B Manual Tools path exclusion helper, migration manifest and rollback metadata; remote manifest lives at `D:\DFIR-Tools\Manual Tools\MANIFEST.json`. See `manual-only-tools.md` and `../references/workspace-engine.md`.
- `scripts/workspace/` — Phase 5B workspace/evidence preparation/comprehensive profile CLI and modules (see `../references/workspace-engine.md`); additive schema migration `scripts/normalization/migrations/002_workspace.sql`.
- **Phase 5C extensions:** `scripts/execution/dependencies.py` (DAG validation, cycle detection, dependency blockers); `dfir_exec.py` supports `--upstream-run-id` + `--upstream-artifact` restricted to same-case completed runs with upstream SHA256 verification and `input_provenance`; `comprehensive.py` supports dependent tasks, `dependency_blocked`, configurable concurrency 1..8, resume recovery and independent failure isolation. WELA catalog record is `USER_EXCLUDED` (not manual; inactive); `dfir_exec tools` filters all 8 user-excluded records, `select` reports `user_excluded`, `run` returns `USER_EXCLUDED`; no profile selects WELA. Zircolite 4.11.0 direct EVTX adapter + fixture-validated CSV detection parser; Takajo 2.17.0 remains post-processing only, chained to Hayabusa 3.10.0 `json-timeline` JSONL via `input_from`. **Phase 5C.2 inventory reconciliation (validated):** 108 historical records; 8 user-excluded (WELA + 7 legacy `EXCLUDED`, marked `user_excluded`/`active=false`); **100 active/selectable records** (prior "107" incorrectly included the 7 legacy exclusions); 35 unique adapters, all 35 processing-validated, 27 manual-only, 30 NOT_IMPLEMENTED, 4 dependency-blocked, 1 each UNKNOWN/STAGED/DUPLICATE/DEFERRED; 35 parser registrations (34 fixture-validated from retained outputs, 1 opaque RLA). Phase 5C.1 added MemProcFS offline pythonexec CSV processing, SQLECmd with Maps_Clean, Juntei browser/prefetch/persistence/system-info, and Plaso psort JSONL stage. Phase 5C.2 implementation adds Volatility 3 offline plugin JSON processing with the existing `D:\DFIR-Tools\03-Memory-Analysis\symbols` cache (memory-comprehensive now 1 MemProcFS + 11 Volatility plugin tasks), SrumECmd/WxTCmd/OLEDump adapters and parsers, srum/wxt/ole comprehensive profiles, and TSK partition-offset extraction fixes for RAW/E01/segmented E01/VHD/VHDX/VMDK. Phase 5C.2 completed post-fix Windows validation at 87/87 PASS.
- `scripts/execution/tool_catalog.json` — 108 tools and 137 artifact IDs from Phase 4D/4E, updated with adapter/manual-only/execution-status metadata.
- `scripts/execution/dfir_remote.py` — Hermes-side SSH transport/deploy wrapper. Deploys canonical files on request, base64-encodes arguments into a fixed remote `_dispatch` call, classifies SSH failures, never reads or embeds key contents.
- `schemas/execution-job.schema.json`, `schemas/execution-result.schema.json`.
- Phase 4G consumer: finished runs feed `scripts/parsers/` and `scripts/normalization/` (see `references/normalization.md`); execution processing validation is distinct from parser fixture validation (35 parser registrations: 34 retained-output `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque` RLA; this does not imply the tool's runner adapter is validated).
- `tests/execution-selftest.py` (Phase 4F core, 41 checks), `tests/execution-expansion-selftest.py` (Phase 4F.1/4F.2 expansion, 41 checks).
- **Phase 5F extensions (reporting/orchestration):** playbooks carry `phase5f` metadata in `playbooks/catalog.json`; `scripts/investigation/orchestration.py` plans/executes existing validated workflow steps across quick_triage/standard/comprehensive/targeted profiles with explicit omitted/manual/blocked visibility; `scripts/reporting/unified.py` + `verify.py` and `scripts/reporting/dfir_phase5f.py` provide canonical evidence-linked reports. No new adapters or tool installations were added in Phase 5F; processing-validated adapter baseline remains 35 tools.
- References: `manual-only-tools.md`, this document. Validation fixtures/provenance: `/root/dfir-audit/phase4f2-fixtures-manifest.json`.

## Invocation (from Hermes)

Deploy canonical scripts once after changes; avoid transfers when nothing changed.

```bash
cd /root/.hermes/skills/windows-dfir
python3 scripts/execution/dfir_remote.py --deploy --deploy-only
python3 scripts/execution/dfir_remote.py tools --supported-only
python3 scripts/execution/dfir_remote.py manual-only
python3 scripts/execution/dfir_remote.py select --artifact-id ART-ORIG-001
python3 scripts/execution/dfir_remote.py select --tool-id hashdeep

# Plan (no execution)
python3 scripts/execution/dfir_remote.py --remote-root 'D:\DFIR-Cases' plan \
  --case-id CASE --evidence-id E-001 --tool hashdeep

# Foreground processing
python3 scripts/execution/dfir_remote.py --remote-root 'D:\DFIR-Cases' run \
  --case-id CASE --evidence-id E-001 --tool hayabusa --option format=jsonl

# Background, monitor, cancel, recover, retry
... run --case-id CASE --evidence-id E-001 --tool hashdeep --background
... status --case-id CASE --run-id R-...
... logs --case-id CASE --run-id R-... --tail 8192
... cancel --case-id CASE --run-id R-...
... recover --case-id CASE --stale-seconds 60
... retry --case-id CASE --run-id R-... --background
... list --case-id CASE
... batch --case-id CASE --spec batch.json --max-parallel 2
```

Global options (`--root`, `--actor`, `--case-script`) precede the subcommand; `dfir_remote.py` supplies remote paths/root/actor. On Windows the canonical script can be run directly with `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe C:\Users\<USER>\p4f\scripts\execution\dfir_exec.py ...`.

## Manual-only routing (Phase 4F.1)

- 27 tools are `MANUAL_ONLY`: all 25 previously `NEEDS_MANUAL_GUI` plus `FTK Imager` and `Arsenal Image Mounter`.
- `run`/`plan` reject these with `MANUAL_ONLY` (exit 2) before any execution. Inventory entries, cards and artifact mappings are preserved.
- Prefer validated CLI/programmatic alternatives listed in `manual-only-tools.md`; use GUI manually only when it adds distinct value. Manual recommendations are not completed analysis; no GUI automation exists.
- Automation candidates recalculated: 67 → **66** (after Arsenal moved to manual-only); manual-only 27; dependency-blocked 4; excluded 7; 1 each staged/unknown/duplicate/deferred.

## Job lifecycle and result files

`queued → running (preflight → building_command → running → verifying_evidence → collecting_outputs → registering_provenance → finished) → succeeded|failed|timed_out|cancelled; interrupted` is set by `recover` when a worker is lost or heartbeat is stale. The terminal status is not considered final by the runner until `phase=finished`, which occurs after provenance registration.

Per case:
- `execution/runs/<run_id>/job.json` — structured record validated by `execution-job.schema.json`; includes request, argv, PIDs, timestamps, evidence hashes before/after, input staging metadata, exit code, error, outputs and `case_job_id`.
- `execution/runs/<run_id>/worker.log`, `worker.json`, `cancel.flag`; `staging/` for directory/profile adapters (`input/` or `profiles/Default/<filename>`), copied read-only from evidence with hash verification.
- `execution/slots/` — controlled parallel slot locks and per-case capacity (`capacity.json`, minimum requested cap, default 2, max 8).
- `output/<tool_id>/<run_id>/` — isolated output directory; `_execution_stdout.log` and `_execution_stderr.log` plus tool outputs; recursively discovered and SHA256-hashed; symlink/escape rejected. Adapters that declare file output fail with `NO_OUTPUT_PRODUCED` if a tool exits 0 without creating a non-log output file.

Successful/failed runs register through `dfir_case.py processing-record` (`J-###`) with custody/history events; pre/post `evidence-verify` detects evidence mutation (`EVIDENCE_CHANGED_DURING_RUN`/`EVIDENCE_INTEGRITY_FAILED`).

## Input staging for directory/profile adapters

Some prioritized tools require a directory: APT-Hunter (`-p folder`), SBECmd (`-d hives-dir`), Hindsight (`-i profile-dir`). For adapters declaring `input_mode` `directory` or `profile`, the runner:
1. refuses evidence larger than 512 MB;
2. copies only the single registered evidence file into the run control dir (`staging/input/<filename>` or `staging/profiles/Default/<filename>`) and verifies its SHA256;
3. passes the isolated staging directory to the tool; original evidence remains untouched and output/provenance stay in the case.
This is not general directory evidence support; Phase 4C remains single-file evidence.

## Safety controls

- **Allowlisted adapters/options:** unknown tools/options and arbitrary `--exe`/free-form argv are rejected; typed option validation; no shell (`shell=False`, argv lists).
- **Manual-only deny list:** manual-only tools are refused regardless of arguments.
- **Path protection:** absolute Windows path validation rejects `..`, control chars, ADS/colons, trailing dot/space, reserved device names; case/run IDs regex-constrained; output symlink/escape rejected; case isolation checks prevent cross-case evidence/run access.
- **Read-only defaults:** all 35 adapters are offline and read-only against evidence. Registry tools add `--nl` only to ignore transaction-log warning and parse the supplied offline hive; RLA writes a derived hive copy into the run output dir. No adapter exposes live capture, mounting, elevation, destructive or security-config changes.
- **Preflight:** executable/dependency existence, timeout range 1–3600s, disk-space floor (`--min-free-mb`, default 256), case/evidence existence/integrity.
- **Approval gates:** `live_collection`, `elevation`, `destructive`, `security_configuration_change` risk flags require both `--approval-ref` and `--approved-by`; no standard adapter currently carries a risk flag and the gate is tested with a synthetic risk-flag policy call.
- **Lifecycle:** timeout/cancel kill the process tree; `recover` marks dead/stale workers interrupted and releases slots; `retry` requires original evidence hash to still match and creates a new run/output dir. `NO_OUTPUT_PRODUCED` catches silent output failures.
- **SSH:** `dfir_remote.py` uses `BatchMode=yes`, `IdentitiesOnly=yes`, connect timeout and key path only; errors classify as `WORKSTATION_UNAVAILABLE`, `SSH_KEY_MISSING`, `SSH_AUTH_FAILED`, `SSH_HOST_KEY_FAILED`, `SSH_HOST_UNRESOLVED`, `SSH_TIMEOUT`, `SSH_ERROR`.

## Exit codes

`0` success; `2` validation/policy/manual-only; `3` evidence integrity; `4` dependency/tool/path; `5` tool nonzero/no-output failure; `6` timeout; `7` cancelled; `8` interrupted/SSH/recovery conflict; `1` unexpected. Commands print a JSON envelope (`ok`, `job`/`error.code`).

## Adapter coverage (35: all processing-validated)

**Processing-validated in Phase 4F (9):** `hashdeep`, `ssdeep`, `trid`, `exiftool`, `7-zip`, `strings`, `pdfid`, `ripgrep`, `tshark`.

**Processing-validated in Phase 4F.2 (18):** `evtxecmd`, `hayabusa` (csv + jsonl), `chainsaw`, `takajo` (on Hayabusa JSONL), `apt-hunter`, `recmd`, `regripper`, `rla`, `mftecmd`, `rbcmd`, `pecmd`, `amcacheparser`, `appcompatcacheparser`, `jlecmd`, `lecmd`, `sbecmd`, `hindsight`, `plaso-log2timeline`.

**Processing-validated in Phase 5C/5C.1 (4):** `zircolite` (direct EVTX), `memprocfs`, `sqlecmd`, `juntei`. `plaso-log2timeline` keeps its Phase 4F.2 status and gains a fixture-validated `stage=psort` JSONL path; raw `.plaso` storage remains opaque.

**Processing-validated in Phase 5C.2 (4 previously adapter-defined):** `volatility-3` (offline plugin JSON via existing symbol cache at `D:\DFIR-Tools\03-Memory-Analysis\symbols`; 11 plugin tasks plus bounded `malfind`/`vadinfo` validated), `srumecmd` (6,811 normalized rows from benign SRUDB.dat), `wxtcmd` (62 Activity + 169 PackageIDs rows), `oledump` (10 OLE stream rows; adapter accepts the upstream `-j` exit-code-1 quirk and parser validates its JSON). Post-fix Windows validation: **87/87 PASS** on the same case; initial 84/87 primary preserved.

**Manual-only (27):** see `manual-only-tools.md`; all 27 reviewed in Phase 5C.1 and retained manual (FTK GUI limited CLI switches/legacy CLI unavailable; live-only and GUI-only tools; NirSoft CLI-capable tools remain under the Manual Tools exclusion contract). **Active non-manual remaining records:** 30 NOT_IMPLEMENTED + 4 dependency-blocked + 1 each UNKNOWN/STAGED/DUPLICATE/DEFERRED; remaining blockers are recorded in `/root/dfir-audit/windows-dfir-phase5c2-report.md`.

## Fixtures and validation

Public non-sensitive test fixtures were used for Phase 4F.2 (`phase4f2-fixtures-manifest.json`): Yamato Security hayabusa-sample-evtx, Eric Zimmerman MFT/Prefetch/RBCmd/JumpList test files, ys-registry-parser/regipy registry/Amcache hives, Hindsight public History fixture; synthetic LNK was generated via Windows WScript.Shell. No customer/personal/real host evidence was processed.

- Phase 4F regression `tests/execution-selftest.py`: **41/41 passed**.
- Phase 4F.1/4F.2 expansion `tests/execution-expansion-selftest.py`: **41/41 passed** (18 processing jobs/variants, manual-only rejection, staging, integrity).
- Job records schema validation and static/transport checks are recorded in `/root/dfir-audit/windows-dfir-execution-validation.json`.

## Limitations

- **Phase 5C.2 complete and validated:** post-fix Windows validation **87/87 PASS** on case `20261217-p5c2-085746` after fixing OLEDump's `-j` exit-code-1 quirk and SQLite out-of-range VAD integer publication. Initial run was 84/87 (preserved as primary). Full all-process Volatility `malfind` exceeded a bounded 240 s probe and requires `pid` scoping; live-only tools, cloud/Office-specific tooling, additional dependency/install decisions, and non-fixture backlog remain.
- RLA on a clean `NTUSER.DAT` fixture printed an internal IndexOutOfRangeException while exiting 0; the runner now fails on missing outputs, but this tool's clean-hive path is a known limitation. RLA was processing-validated on `SYSTEM`.
- Hindsight input staging accepts a single browser profile database file staged under a profile dir; full multi-file browser profiles are not supported by single-file evidence. SBECmd/APT-Hunter similarly see only the single staged file.
- Phase 4G adds parser definitions and per-case SQLite normalization (see `references/normalization.md`): 34 retained-output `fixture_validated`, 0 `parser_defined`, 1 `unsupported_opaque` (RLA); parser fixture validation is independent of runner validation status. RLA recovered hives are handled as derived artifacts with explicit `derived_from` provenance and Plaso storage requires a psort export before normalization. Phase 4H/4I provide playbooks/workflow, timeline/correlation, findings and the 14-section report generator; Phase 4J adds blind benchmark/security/scale validation (see `references/playbook-index.md`, `references/correlation.md`, `references/reporting.md`, `references/benchmarking.md`). Not all automation candidates have adapters; remaining blockers are in the execution matrix.

## Windows implementation lessons

- **Poll for `phase=finished`, not just terminal status:** the worker sets a terminal status before provenance registration; the parent/batch must wait for `phase == "finished"` or `case_job_id` can be missed in the returned job.
- **Atomic job writes need retries:** concurrent status/log reads can transiently hold `job.json` open; retry `os.replace`/read on `PermissionError` and use unique temp names.
- **`status == running` is not `child started`:** tests that mutate evidence during a run or cancel a background job must poll for `phase == "running"` plus `child_pid`/start marker.
- **Literal search adapters:** pass user patterns to `rg` with `--fixed-strings --`; otherwise regex metacharacters make `rg` exit 2 and look like a tool failure.
- **Required output verification:** adapters declaring file outputs must fail when a tool exits 0 but produces no non-log output; this caught RLA silently failing on a clean NTUSER fixture.
- **Remote transport:** serialize argv to base64 JSON for a fixed `_dispatch` call; never interpolate user values into a remote cmd string; redeploy runner/adapters after edits.
- **Case-manager lock contention:** the Phase 4C CLI serializes per-case registry updates with a lock; retry `case_cli` calls when stderr reports `locked` instead of failing a run whose evidence/provenance write lost the race.
- **Adapter working directories:** Hayabusa, Takajo and Chainsaw expect their own tool directory as cwd so bundled rules/config resolve (Takajo run from elsewhere reports "does not exist in the current directory"); APT-Hunter writes outputs relative to cwd, so keep its `-o` base name and cwd in the run output dir.
- **Coverage changes are cross-file:** after adding/removing adapters or manual-only entries, update `tool_catalog.json`, the execution matrix, `references/manual-only-tools.md` pointers/cards and the hardcoded count assertions in `tests/execution_static_validation.py` together; stale counts fail the final validation gate. Parser additions additionally require the registry schema const/min/max, the `parser-registry.schema.json` count, the card `**Phase 4G parser status:**` line, and docs/tests counts to move together.
- **Investigate a deferred tool’s real failure before accepting the blocker:** distinguish malformed bundled data from missing capability. SQLECmd’s bundled `Maps/` contains 26 tab-indented `.smap` files that trigger load errors; create a non-destructive `Maps_Clean/` copy of valid maps and point `--maps` there rather than editing originals. Its `History` fixture also needs every table/column required by `IdentifyQuery` and the query (`typed_url_sync_metadata`, `visits.visit_duration`, `downloads_url_chains`); an under-specified synthetic schema yields exit 0 with no CSV and is a fixture gap, not a tool failure. Before declaring a fixture blocker, also search the installed tool directory and prior validation cases for packaged benign samples — a bundled sample may unblock validation without a download or install.
- **MemProcFS offline export pattern:** `MemProcFS.exe -device <memory> -forensic 1 -disable-symbolserver -pythonexec <helper>` runs offline forensic mode without mounting a live device. The helper accesses `vmm.vfs.list('/forensic/csv/')` and `vmm.vfs.read(...)`, writes to the runner-provided output env (`MEMPROCFS_OUT`), and ends with `os._exit(0)` so the process exits cleanly. Register the helper in `dfir_remote.py` `LOCAL_FILES`, let adapters declare `env: {"MEMPROCFS_OUT": "{output_dir}"}` in the runner, parse key CSVs (process/net/services/drivers/findevil/timeline_process/modules/handles), and mark huge `timeline_all.csv`, `timeline_registry.csv` and `files.csv` selectors opaque while retaining them raw.
- **Plaso derived output:** older bundled `psort.exe` needs `-w <file>` with `-o json`; use `-o json_line -w psort_events.jsonl` for streaming JSONL. Map its numeric `timestamp` as Unix microseconds and keep raw `.plaso` storage opaque; `psort` stage is a separately validated derived-output path, not a direct storage parser.
- **Volatility 3 offline symbols:** the blocker was a missing `-s` argument, not a missing symbol. The existing cache at `D:\DFIR-Tools\03-Memory-Analysis\symbols\windows\ntkrnlmp.pdb\CA8E2F01B822EDE6357898BFBF862997-1.json.xz` resolves the fixture; `vol.exe --offline -q -f <image> -s <symbols> -r json <plugin>` succeeds. Pass the symbol directory in the adapter and include it in adapter dependencies so provenance hashes it. `windows.info` is a JSON array (not object); use the generic JSON reader. All-process `malfind` is expensive (~>240 s on the 5 GiB fixture); allow `--pid` for malfind/vadinfo/handles and validate with a bounded PID. Prefer one plugin per run/task so failures isolate and raw stdout remains per-plugin; use `task_key` in comprehensive profiles to keep duplicate tool IDs distinct.
- **TSK partition offset parsing:** `mmls` slot tokens include a trailing colon (`002:`) and Start/End are decimal, not hex; skip Meta/Primary Table/Unallocated rows. Fixing this is required for E01/VHD/VHDX/VMDK extraction, because TSK auto-reads the container but `fsstat`/`fls`/`icat` still need `-o 2048` for partitioned images. Verify with actual TSK `img_stat`/`mmls`/`fsstat`/`fls`/`icat` on generated fixtures, not only RAW whole-volume images.
- **Disk fixture generation:** `ewfacquire` 20140813 from one prebuilt repository was compiled without zlib and could not write E01; `alpine-sec` ewf-tools 20230405 worked. `qemu-img` `-O vpc`/`vhdx`/`vmdk` creates valid formats TSK reads as `vhdi`/`vmdk`. Build synthetic MBR wrappers only for fixtures; never modify evidence, and preserve source hashes after extraction.
- **WxTCmd/OLEDump/SrumECmd adapter switches:** SrumECmd `--csv` is a directory (no `--csvf`); OLEDump `-j` emits `{"items":[...]}` (add a `json_items` strategy); WxTCmd outputs timestamped Activity/PackageIDs CSVs (selectors must use `*_Activity.csv`/`*_Activity_PackageIDs.csv`). SrumECmd may report a missing PushNotifications table as a nonfatal warning while producing CSVs; classify zero-row outputs as zero records, not parser failure.
- **Direct CLI success does not validate an adapter:** run the tool through `dfir_exec` and inspect the completed job plus parser ingestion. If direct CLI succeeds but the runner returns `TOOL_EXIT_NONZERO`, read the recorded `argv`, `cwd`, stdout, stderr and the tool's exit-code semantics: fix a real invocation mismatch, or allowlist only a documented nonzero exit code that still writes valid structured output (OLEDump `-j` exits 1 with valid JSON) after parser validation. Never allow arbitrary nonzero exits or promote an adapter while ingestion fails.
- **Deduplicated ingestion return shape:** `ingest-run` may return `{"ok": true, "deduplicated": true, "ingestion": {...}}` with no top-level `record_count`. Comprehensive task reuse must read `record_count` from the top level or `ingestion.record_count`; otherwise a successfully reused run is misreported as zero findings.
- **Deliverables before stopping:** after validation JSON exists, immediately generate the phase report/matrices/manifest/blockers and verify every required path exists; an iteration cap can otherwise leave validated code but incomplete deliverables.
