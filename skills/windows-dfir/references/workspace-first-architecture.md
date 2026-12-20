# Workspace-First Architecture and Audit Route (Phase 5)

Use this reference for read-only architecture/automation audits or when implementing the Phase 5 workspace-first platform. Phase 5A design is implemented in bounded Phase 5B (workspace/evidence/extraction/comprehensive foundation — see `workspace-engine.md`); Phase 5C–5E remain future work. Do not treat design targets as implemented unless listed in `workspace-engine.md`/`implementation-status.md`.

## Read-only audit workflow

1. **Verify baseline first.** Hash the previous phase's deliverables and run the existing structural/static validation suites with `PYTHONDONTWRITEBYTECODE=1`. Keep selected-test output and note any portability failure instead of hiding it. Do not run scale/resource benchmarks during a read-only audit.
2. **Freeze scope.** Do not install, move, patch or delete tools; do not edit the skill tree or shared Hermes configuration; do not restart the gateway or disturb concurrent jobs. Save all audit artifacts under the project audit directory (for this workspace, `/root/dfir-audit/`) and a file manifest.
3. **Read actual source and installed state.** For remote Windows claims, verify `D:\DFIR-Tools\TOOL-INVENTORY.json`, installed paths, file versions, PE subsystem, bundled help PDF/EULA and source where available (e.g., Electron `app.asar`) read-only. Distinguish `VERIFIED` (source/installed/help checked), `DOCUMENTED` and `PROPOSED`; never turn an official-doc feature into an installed capability claim.
4. **Audit all inventory rows.** Recompute counts from `tool_catalog.json`, `adapters.py`, `parsers/registry.py`, `manual_only_tools.json` and the inventory; do not copy prose counts from reports. Record every tool's adapter/parser status, readiness, installed path, migration disposition and open issue in the automation matrix.
5. **Produce the seven Phase 5A deliverables:** audit report, target architecture, tool automation matrix JSON, manual-tool migration plan, IRFlow/FTK feasibility, workspace design and consolidated 5B–5E roadmap. Stop at the approval gate before implementation.

## Audit pitfalls found in the existing implementation

- `adapters.py` validation status is enforced at runtime in the runner: direct execution of `ADAPTER_DEFINED`/`NOT_IMPLEMENTED` non-test adapters is blocked unless explicitly validation-gated; Phase 5C added `USER_EXCLUDED` rejection for WELA and dependency-aware upstream inputs; Phase 5C.1 added MemProcFS/SQLECmd/Juntei; **Phase 5C.2 makes all 35 adapters processing-validated (35 unique tools; 0 adapter-defined-only)** and reconciles active inventory to 100 (excluding all 8 user-excluded records).
- Some tests hard-code `/root/dfir-audit` paths and fixed counts; `tool_knowledge_validation.py` expects `/root/dfir-audit/TOOL-INVENTORY.json`, and `phase4j-routing-all.py`/`reasoning_validation.py` rewrite audit-adjacent results. Treat failures as test-portability debt and do not weaken assertions.
- The skill tree contains generated `.pyc` files and a leaked synthetic fixture directory with a literal Windows path; check for both during hygiene audits before adding new tests.
- `report-verify` currently checks manifest/timeline consistency, not raw-file re-hash; label the assurance level accurately. Some report prose hard-codes parser status counts.
- Correlation skips `detection_result` records from relationship building, skips entities above the occurrence threshold, and has silent caps; treat relationship counts as conservative lower bounds. Timeline/correlation load the full record set, which drives the 100K→500K scale wall.
- Do not edit the working skill to fix these during a read-only audit. Record them with exact file references and proposed phase.

## Manual-tool isolation rules

Migrate only after explicit approval. Target layout is `D:\DFIR-Tools\Manual Tools\` with a `MANIFEST.json` marker; exclude the directory by resolved path and exclude manual IDs by policy in discovery, reference loading, tool selection and execution. Keep the existing runner `MANUAL_ONLY` denial as a second control.

Disposition all 27 manual tools per tool, not by blanket directory move:
- **Portable folders:** move intact (includes bundled DLLs/runtime/resources).
- **Single portable executable:** move into its own subfolder.
- **Installed applications:** keep in `Program Files`; create/repoint shortcuts only.
- **Shared-suite binaries:** never split a suite used by automated tools — Zimmerman (`RegistryExplorer`, `ShellBagsExplorer`, `TimelineExplorer` with CLI tools/net6), SysinternalsSuite (`Autoruns`, Process Explorer, Procmon, TCPView with CLIs), Autopsy (Plaso/TestDisk/PhotoRec/YARA/Java + ESEDatabaseView), Inquisitor, Wireshark/TShark/Npcap. Exclude manual GUI entries by ID/shortcut.
- **Broken shortcut:** a stale `.lnk` whose target does not exist is not a movable tool; flag for repair/reinstall and keep out of selection.

Before moving, verify shortcuts resolve, capture hashes/sizes, check no adapter path depends on the moving item, preserve sample memory dumps and old installations, and define rollback.

## IRFlow Timeline Windows and FTK Imager decisions

- **IRFlow Timeline Windows:** packaged Electron/React/DuckDB app with no supported CLI/headless entry point (`main: electron/main.js`, no `bin`; a file path only opens GUI). Source inspection shows analyzers can be called only through an undocumented Electron/DuckDB harness; pinning a version and wrapping it adds maintenance risk. Keep manual GUI; only approve a synthetic, GUI-free PoC spike if a concrete requirement cannot be met by Hayabusa/Plaso/EZ tools and manual use is the bottleneck. If spiked, scope to import/query + one or two analyzers, not a port.
- **FTK Imager:** installed 4.x Windows binary is GUI-subsystem with only `/CreateDirListing`, `/VerifyImage`, `/EnableDebugLog`; no CLI extraction/browse/imaging/mount. Legacy `ftkimager.exe` 2.9 is separate, not installed and not supported. EULA restricts redistribution; do not bundle EXE/guide. Keep manual GUI; any switch test must use a tiny synthetic E01, working dir off evidence, hard timeout, and record exit code/files/created output; extraction must use a separate validated headless tool (TSK/libewf path).

## Workspace-first target architecture

Seven engines over the existing Phase 4 implementation: **Evidence → Extraction → Processing → Workspace → Correlation → Investigation → Reporting**.
- Model evidence as **sets → members → logical targets**, preserving member hashes and deriving only targeted artifacts with parent lineage; do not copy entire images unnecessarily.
- Default processing executes **all applicable validated tools**, stores every raw output + executable/tool/version/rules/config hashes, and treats multiple tools on the same source as tool agreement, never independent evidence. Record failed/skipped/unsupported/manual jobs; scheduler is idempotent, resumable and resource-aware.
- Workspace is a bounded read model over existing case JSON/JSONL and SQLite; add views/tables for evidence, artifacts, tool runs, detections, overlap/discrepancies, coverage/gaps. Keep large evidence/raw outputs/SQLite and processing on Windows; Hermes retrieves bounded JSON pages/excerpts via SSH (cap rows/excerpts, opaque cursors, no arbitrary SQL).
- Incremental ingestion, progressive context retrieval and adaptive processing require approval gates and explicit coverage gaps. Do not promote findings automatically.
- Preserve the thin hub, progressive disclosure, 26 playbooks, tool/artifact cards and the claim ladder; adapt playbooks to coverage gates and workspace queries rather than duplicating command lists.

Full designs and roadmap live under `/root/dfir-audit/`: `windows-dfir-phase5-architecture.md`, `windows-dfir-workspace-design.md`, `windows-dfir-phase5-roadmap.md`, `windows-dfir-manual-tool-migration-plan.md`, `windows-dfir-irflow-ftk-feasibility.md`, `windows-dfir-tool-automation-matrix.json`. Re-verify current tool counts and installed paths before acting on them.
