# Phase 5B/5C Workspace, Evidence Preparation and Comprehensive Processing

Implemented in Phase 5B and extended in Phase 5C on top of the Phase 4C–4J substrate. Large evidence, extracted artifacts, raw outputs and SQLite remain on the Windows DFIR PC; Hermes queries them through bounded JSON commands over SSH (`DFIR-PC` transport and approvals still apply).

## Phase 5D addendum

Phase 5D adds an additive case-local intelligence sidecar (`cases/<case_id>/intelligence/intelligence.sqlite3`, built by `scripts/intelligence/`) over the read-only normalized database. Phase 5B workspace schema (`DB_SCHEMA_VERSION=2`) and `parsed/case.sqlite3` tables are unchanged. Intelligence indexing, search, timeline, entity, correlation and investigation-state behavior is documented in `references/phase5d-intelligence.md`.

## New components

- `scripts/workspace/dfir_workspace.py` — CLI (`_dispatch --b64` supports remote base64 argv). Commands: `discover`, `extract`, `evidence-verify`, `workspace-build`, `status`, `evidence-list`, `artifacts-list`, `coverage`, `compare`, `query`, `record-show`, `runs`, `comprehensive-run`, `resume`, `manual-reference`.
- `scripts/workspace/evidence.py` — Evidence/Extraction Engine: recursive discovery, magic/extension/structure classification (including new `srum`, `wxt`, `ole` kinds and `.mem` memory classification), multi-host attribution (directory hint, recorded as hint), compound E01/Ex01/L01 segments, directory manifest collections (KAPE/Velociraptor/browser profile), ZIP/7z nested archive extraction with traversal/ratio/entry/byte/symlink safety, TSK read-only RAW/E01/segmented E01/VHD/VHDX/VMDK extraction (partition offset from decimal `mmls` parsing, skipping Meta/Unallocated), derived evidence registration + extraction manifests, integrity verification.
- `scripts/workspace/workspace.py` — Workspace Engine: additive SQLite tables in `parsed/case.sqlite3` (migration `002_workspace.sql`) plus JSONL exports under `workspace/`; per-case and per-host indexes; tool-run provenance projection; detection rows; cross-tool comparison groups; coverage/gaps; workspace manifest; bounded queries with response text truncation.
- `scripts/workspace/comprehensive.py` — Comprehensive Processing Engine: profile planner (`evtx-comprehensive`, `registry-comprehensive`, `prefetch-comprehensive`, `browser-comprehensive`, `memory-comprehensive`, `mft-comprehensive`, `pcap-comprehensive`, `archive-comprehensive`, `srum-comprehensive`, `wxt-comprehensive`, `ole-comprehensive`), sequential/resource-policy execution of all applicable validated tools, independent failure isolation, raw output/ingestion preservation, task statuses and result classes, resumable job manifests under `workspace/jobs/`. Supports `task_key` for multiple independent tasks of the same tool (Volatility plugins) with unique task IDs and per-task options.
- `scripts/execution/manual_tools.py` — Manual Tools path exclusion helper plus administrative reference loader.
- `scripts/normalization/migrations/002_workspace.sql` — additive Phase 5B tables/indexes; `DB_SCHEMA_VERSION=2`. Existing normalized tables/triggers and ``v_latest_records`` semantics are unchanged.

## Commands (example on Windows Python 3.11)

```text
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes discover --case-id CASE --input D:\Artifacts
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes workspace-build --case-id CASE
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes extract --case-id CASE --evidence-id E-001 --include "C/Users/*"
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes evidence-verify --case-id CASE
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes comprehensive-run --case-id CASE --evidence-id E-001 --profile evtx-comprehensive
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes coverage --case-id CASE --evidence-class evtx
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes compare --case-id CASE --limit 50
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes query --case-id CASE --view latest --limit 5 --host HOSTA
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes record-show --case-id CASE --record-id UUID --excerpt --max-chars 2048
python dfir_workspace.py --root D:\DFIR-Cases --actor hermes resume --case-id CASE --job-id P5B-...
```

Remote invocation: base64-encode the JSON argv and call `dfir_workspace.py _dispatch --b64 <token>` through the `dfir-pc` SSH command. Outputs are JSON envelopes; `query` rows are capped (1..1000; default 100), string fields truncated at 1024 characters; `record-show` excerpts are 1..8192 characters; no arbitrary SQL is accepted.

## Workspace tables and files

SQLite tables: `workspace_evidence`, `workspace_evidence_members`, `workspace_artifacts`, `workspace_tool_runs`, `workspace_detections`, `workspace_tool_comparison`, `workspace_coverage`, `workspace_jobs`, `workspace_queries`, `workspace_meta`.

Per-case exports: `workspace/workspace.json` (compact manifest: counts, hosts, evidence classes, tool status/result-class counts, data hashes, limitations), `evidence.jsonl`, `artifacts.jsonl`, `tool-runs.jsonl`, `detections.jsonl`, `comparisons.jsonl`, `coverage.jsonl`, `jobs/*.json`. Extracted files and manifests stay under `artifacts/extraction-<run>/`; artifacts get `A-...` IDs and derived evidence gets `E-###` with `derived_from` parent/run/sha provenance.

## Comprehensive execution semantics (Phase 5C)

- `evtx-comprehensive` plans all validated EVTX tools: independent raw scanners `evtxecmd`, `hayabusa` (`format=jsonl`), `chainsaw`, `apt-hunter`, `zircolite`; dependent `takajo` consumes `hayabusa.jsonl` from the completed Hayabusa run (`depends_on`/`input_from`). WELA is USER_EXCLUDED and never planned.
- Additional profiles (Phase 5C/5C.1/5C.2): `registry-comprehensive` (recmd/regripper/rla/amcacheparser/appcompatcacheparser + Juntei persistence), `prefetch-comprehensive` (pecmd + Juntei prefetch), `browser-comprehensive` (sqlecmd + Juntei browser + hindsight), `memory-comprehensive` (memprocfs + 11 independent Volatility 3 plugin tasks), `mft-comprehensive` (mftecmd), `pcap-comprehensive` (tshark), `archive-comprehensive` (7-zip), `srum-comprehensive` (srumecmd), `wxt-comprehensive` (wxtcmd), `ole-comprehensive` (oledump).
- Dependency validation uses `scripts/execution/dependencies.py`: duplicate/unknown/self/cyclic dependencies rejected; a failed upstream marks dependent Takajo `dependency_blocked` with `blocked_by` while unrelated tools continue. `dfir_exec.py` accepts only same-case completed upstream runs and verifies the upstream artifact SHA256 before and after execution (`input_provenance`).
- Scheduler supports configurable concurrency (`--max-parallel` 1..8; validated real Windows run with max-parallel=2), sequential mode, resume of pending/running tasks, dependency-chain recovery with `--retry-failed`, legacy successful-run reuse, and independent failure isolation. Workspace manifests preserve dependency-blocked status.
- Each tool gets its own run/raw output/ingestion; `workspace_tool_runs` records executable/version/rules-config snapshot, options, raw output list, duration, errors, normalized ingestion id and result class.
- Result classes distinguish `succeeded_with_records`, `succeeded_zero_findings`, `succeeded_raw_only`, `partial`, `failed`, `dependency_blocked`, `skipped_unsupported`, `manual_required`, `skipped_missing_evidence`. A failed tool does not stop later/unrelated tools; the job can be `partial`.
- Analytical comparison groups detections by deterministic event tuple keys; it never deletes raw outputs or individual detection rows and marks same-evidence tool agreement as non-independent.

## Validated in Phase 5C (synthetic/benign only)

- Local `tests/phase5c-selftest.py`: **26/26** checks covering WELA exclusion/catalog counts, Zircolite parser fixture fields, dependency graph cycle/unknown validation, blockers, and active tools filtering.
- Windows validation `phase5c-20261217-055847` (`--max-parallel 2`): **29/29** checks. All six EVTX comprehensive tasks completed: evtxecmd 4 records (1.594s), hayabusa 3 (4.156s), chainsaw 2 (2.11s), apt-hunter 4 (7.907s), zircolite 2 (1.11s), takajo 2 (1.86s); job status `succeeded`. Takajo `input_provenance` matched Hayabusa run ID and `hayabusa.jsonl` SHA256; original EVTX SHA256 unchanged. Zircolite zero-finding run at `min_level=critical`: succeeded with 0 normalized records and raw CSV retained. Workspace queries/caps remained working.
- WELA exclusion verified on Windows: `dfir_exec select --tool-id wela` reports `user_excluded=true, manual_only=false`; automated `run --tool wela` returns `USER_EXCLUDED`; no profile selects WELA.
- Phase 4F/4F.2 Windows regressions with Phase 5C scripts: **41/41** and **41/41**; all local regression suites passed. Phase 5B selftest updated to **47/47** (Zircolite now independent; dependent Takajo blocked when Hayabusa fails; chain resumes when Hayabusa retried with JSONL artifact).

### Phase 5C.1 and 5C.2 additions

- **Phase 5C.2 complete and validated on the same case after fixing two defects** (initial 84/87, post-fix 87/87). OLEDump `-j` exit code 1 is accepted by the adapter with JSON parser validation; SQLite out-of-range VAD integers are preserved as text fields.
- Phase 5C.2 resolves the practical technical blockers:
  - **Volatility 3:** existing offline symbol cache at `D:\DFIR-Tools\03-Memory-Analysis\symbols` (`CA8E2F01B822EDE6357898BFBF862997-1.json.xz`) is passed via `-s`; offline plugins completed against `memory_dump.mem` in bounded checks. `memory-comprehensive` runs MemProcFS and Volatility 3 independently with separate outputs/provenance; core plugins cover info, pslist, pstree, cmdline, dlllist, modules, netscan, svclist, driverscan, handles, and registry hivelist; bounded `malfind`/`vadinfo` (with `pid`) also validated.
  - **Disk extraction:** Windows checks passed for TSK 4.15.0 on RAW, E01, segmented E01, VHD, VHDX and VMDK small benign FAT12/NTFS fixtures; fixed `mmls` decimal/colon partition parsing so partitioned images extract `TEST.TXT`/`file1.txt` with matching SHA256 across formats; source hashes unchanged; corrupted E01 fails gracefully with limitations. No writable mounts.
  - **Artifact fixtures:** SrumECmd 6,811 rows from public benign SRUDB.dat and WxTCmd 62 Activity + 169 PackageIDs rows from public benign ActivitiesCache.db; OLEDump 10 OLE stream rows from benign `.doc` passed after fixing the adapter to accept the upstream `-j` exit-code-1 quirk. SQLite out-of-range VAD integer publication also fixed. Dedicated parsers and comprehensive profiles added; counts reconciled to 108 historical / 100 active / 8 user-excluded (WELA + 7 legacy).
  - **Validation:** local `tests/phase5c2-selftest.py` **51/51**; updated `tests/phase5c1-selftest.py` **36/36**; Windows Phase 5C.2 initial run **84/87** exposed two defects (OLEDump `-j` exit code 1; SQLite out-of-range VAD integers), both fixed and revalidated to **87/87 PASS** on the same case. Exact final checks/case are in `windows-dfir-phase5c2-validation-matrix.json`.
- Reused comprehensive runs read `record_count` from the deduplicated ingestion record (`_ingest_record_count`) so `completed_reused` does not falsely become `succeeded_zero_findings`. Workspace schema v2 remains unchanged.

## Validated in Phase 5B (synthetic/benign only)

- Local `tests/phase5b-selftest.py`: **47/47** checks after the Phase 5C update (46 baseline checks plus Zircolite-independent/dependent-Takajo assertions) covering classification, E01 grouping, multi-host discovery, ZIP/nested/traversal/bomb, KAPE targeted extraction, unsupported memory fail-closed, additive migration, workspace queries/caps, derived-evidence integrity/tamper, detection/comparison building, comprehensive independent failure/partial/zero-findings/dependency-blocked/resume semantics.
- Windows validation `phase5b-20261217-052344`: **34/34** checks using benign public EVTX fixture + synthetic files; actual EVTX execution: `evtxecmd` 4 records, `hayabusa` 3, `chainsaw` 2, `apt-hunter` 4; `takajo` failed independently (raw EVTX input; chained Hayabusa-JSONL workflow deferred); `zircolite` skipped unsupported.
- Raw FAT12 image extraction validated with TSK 4.15.0 (`fls`/`icat`); ZIP/7z/nested extraction validated with stdlib zipfile and installed 7-Zip 25.01. E01/VHD/VMDK code paths were implemented but **not fixture-validated** in Phase 5B; **Phase 5C.2 extended fixture validation to RAW, E01, segmented E01, VHD, VHDX and VMDK (FAT12/NTFS)** and fixed TSK `mmls` offset parsing. Memory extraction remains explicitly unsupported (classification/registration only).
- Phase 4 core local regression passed (skill structural, execution static, parser/normalization, playbooks, workflow, Phase 4I, Phase 4J security/static, tool knowledge after self-contained fixture fix). Phase 4F and Phase 4F.2 Windows selftests were rerun with the Phase 5B deployed scripts and both passed **41/41** (total 82/82) on synthetic/public fixtures. See Phase 5B report for exact results and deferred items.

## Implementation pitfalls

- **Post-fix validation on the same case reuses completed heavy runs.** Expect `completed_reused` for unchanged MemProcFS/Volatility/artifact tasks; verify each repaired check has a new passing run, preserve the initial failure JSON, and report reused tasks honestly instead of claiming full reprocessing.
- **Do not assume class-based routing for bare fixtures.** A browser `History` database without profile structure, a `.plaso` file, or a raw memory image with a zero/unknown header can be registered as `other` evidence even when the adapter can process it. Phase 5C.2 now classifies `.mem` images as memory and adds `srum`/`wxt`/`ole`, but always verify `evidence_kind` after `discover` and pass the explicit comprehensive profile (or direct tool run) for unusual fixtures; otherwise automatic class-to-profile planning can silently skip the tool.
- **Inventory updates must key on exact tool name.** `TOOL-INVENTORY.json` entries do not share a `tool_id` field with `manual_only_tools.json`; join on exact normalized name and assert every migrated tool's inventory `path` starts with the new root. Matching by path or assuming an id field silently leaves most records stale after a move.
- **Windows path exclusion needs `ntpath`, not `pathlib`.** On Linux, backslashes are ordinary filename characters, so `PurePosixPath`/`as_posix()` exclusion checks miss `D:\DFIR-Tools\Manual Tools\...`. Normalize with `ntpath.normpath` + `ntpath.normcase`/`casefold` (and handle `\\?\`/UNC prefixes) before comparing.
- **Ancestor collections swallow descendants.** Sort directory candidates before walking and track accepted collection roots; skip any later path whose ancestor was already registered. `rglob` ordering is filesystem-dependent, so without this a KAPE/Velociraptor/browser-profile child can be registered as a duplicate collection of its own.
- **New runner imports must reach `dfir_remote.py`.** After adding an import to `dfir_exec.py` (e.g. `manual_tools.py`) or a new manifest file, add it to `LOCAL_FILES` in `dfir_remote.py`; otherwise `--deploy` leaves a runner that fails at import before any command runs.
- **Rerun doc-sensitive tests after editing SKILL.md.** `tests/execution_static_validation.py` asserts specific catalog/status text (including the `Phase 4F` token), and `tests/validate_skill.py` enforces size/reference limits; a documentation rewrite can pass review yet fail these gates. Run both immediately after doc edits.
- **Keep test fixtures self-contained.** Tests that read `/root/dfir-audit/TOOL-INVENTORY.json` become non-portable and fail outside the authoring host. Prefer fixtures under `tests/fixtures/` with an optional env override; do not bypass assertions.
- **Do not use `Path.resolve()` inside concurrent run-directory checks.** On Windows, independent tool workers creating sibling `output\<tool>\<run>` directories can race `Path.resolve()` and spuriously raise `CASE_ISOLATION_VIOLATION` ("Run path escapes case"). Validate `tool_id`/`run_id` components first, then check case-insensitive lexical containment with `ntpath.normcase(ntpath.abspath(...))` + `ntpath.commonpath`; reserve `resolve()` for existing paths. Validate with a real `--max-parallel 2` run, not only sequential tests.
- **Parser/adapter count changes ripple through exact assertions.** After adding or removing a parser/tool registration, grep tests, schemas and docs for the old totals/status constants (registry count, fixture_validated/support counts, card status-line totals, schema `const`/`minItems`/`maxItems`) and update every exact assertion in the same change. Do not weaken assertions or conflate historical and current denominators; run the full local regression after the count sweep.
- **Takajo is a post-processor and requires `cwd=tool_dir`.** It refuses raw EVTX input and fails with "executable does not exist in the current directory" if launched from another cwd. Keep `cwd_mode: tool_dir` on its adapter; run it only against a completed Hayabusa `json-timeline` `hayabusa.jsonl` artifact and record the upstream run ID/SHA256.

## Limits / deferred to Phase 5C–5E

- **Disk extraction fixture-validated in Phase 5C.2** for RAW/E01/segmented E01/VHD/VHDX/VMDK (FAT12/NTFS; `TEST.TXT`/`file1.txt` hashes matched across formats; sources unchanged; corrupt E01 handled gracefully). Phase 5C.2 post-fix Windows validation passed **87/87** on the same case; no writable mounts; no full disk-image artifact parsing; no KAPE module execution; no encrypted collection decryption.
- Volatility 3 offline plugins are processing-validated; full all-process `malfind`/`vadinfo` remain expensive and need `pid` scoping. Live-only/cloud/Office-specific tooling and additional install decisions remain deferred/approval-gated; Phase 5C.2 is complete and Phase 5D has not started.
- Workspace engine is per-case and bounded; no cross-case joins, no FTS, no vector/LLM indexing. Existing correlation/timeline scale limits (100K pass, 500K OOM) remain unchanged.
- Reports/playbooks/skill seven-engine redesign is Phase 5D; only workspace/evidence/processing foundations were added here.


## Phase 5E addendum

Case-local intelligence remains `cases/<case_id>/intelligence/intelligence.sqlite3` (schema `5E.1`; DB_SCHEMA_VERSION of `parsed/case.sqlite3` unchanged at 2). New Phase 5E sidecar tables are additive: `finding_groups`, `attack_stages`, `cross_host_relationships`, `host_identities`, `correlation_refs`, `phase5e_rules_cache`, plus composite indexes on `indexed_records`. `IntelligenceAPI.correlate()` now runs the SQL streaming engine and supports incremental affected-host refresh; Phase 5D bounded query/record-show behavior is unchanged. No original evidence, raw outputs or normalized records are modified by these derived layers.
