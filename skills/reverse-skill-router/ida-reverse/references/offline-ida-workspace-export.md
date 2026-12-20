# Offline Linux IDA Workspace Export (No MCP)

Use this path when Hermes needs repeatable headless IDA analysis on Linux and the user does not want an MCP server, provider, dynamic execution, or automatic renaming. The installed wrapper is `/usr/local/bin/hermes-ida` (implementation under `/opt/security-tools/hermes-ida/`). It launches IDA/IDALib in a fresh network namespace, writes an evidence workspace to disk, and leaves sample-controlled files as untrusted data.

## Commands

```bash
hermes-ida export --input /absolute/path/sample --output /absolute/path/new-case
hermes-ida verify --workspace /absolute/path/new-case/AI-Workspace
hermes-ida inspect --workspace /absolute/path/new-case/AI-Workspace --function 0xADDRESS
hermes-ida refresh --workspace /absolute/path/new-case/AI-Workspace \
  --database /absolute/path/new-case/database/original.i64 --function 0xADDRESS
hermes-ida cache-info
hermes-ida cache-prune --max-mb 1024
```

`export` accepts fresh binaries or an existing `.i64`; `inspect` reads exported files only; `refresh` is opt-in targeted IDALib work and must not be part of ordinary inspection. `cache-prune` prunes completed cache entries only and must never touch investigation cases.

## Installed architecture

- Wrapper CLI: `/opt/security-tools/hermes-ida/hermes_ida.py`
- IDAPython bootstrap: `/opt/security-tools/hermes-ida/ida_export_bootstrap.py`
- IDA-side extensions: `/opt/security-tools/hermes-ida/ida_workspace_extension.py`
- Host-safe helpers: `/opt/security-tools/hermes-ida/ida_workspace_adapter.py`
- Reopen verifier: `/opt/security-tools/hermes-ida/idalib_reopen.py`
- Trusted investigation workflow: `/opt/security-tools/hermes-ida/TRUSTED_WORKFLOW.md`
- Pinned exporter source: `/opt/security-tools/OmniIDB-e6935f8553642a763c3224a785f5575640c42291` (do not modify upstream)
- IDA executable: `/opt/security-tools/ida-pro/idat`
- IDALib interpreter: `/opt/security-tools/ida-python/bin/python3`

## Workspace schema and verification

Schema 2 adds `instruction_bytes.json` (per-function raw bytes, RVA/file offsets), `address_map.json`, `pe_resources.json` plus bounded `resources/` blobs and SHA-256 hashes, `strings_extended.json` (UTF-16LE/BE and IDA string types), `function_enrichment.json` (comments and naming provenance), `control_flow_diagnostics.json`, `indirect_calls.json`, `unassigned_executable.json`, `completeness_manifest.json`, and `schema.json`. `catalog/hermes_export.json` records schema and performance counters.

Verification rules:

- Never treat a zero exit code or the mere presence of `AGENTS.md` as completeness. Require `verify` success, required catalogs, per-function C/ASM/brief files, declared-vs-actual function counts, zero write errors, and no collector error artifacts.
- Require `completeness_manifest.json` to report complete; surface truncation indicators as warnings, not silent success.
- Keep schema 1 compatibility for old cases, but if any extended artifact marker exists without `hermes_export.json`, fail closed instead of falling back to legacy checks.
- Validate the case manifest (listed paths, sizes, SHA-256, exact file set) before trusting an output or cache entry. Reject symlinks/special files anywhere, duplicate/malformed rows, extra files, schema-2 provenance mismatches, and completion-binding mismatches. Workspace catalog and inspect reads must reject symlink components, including fallback paths.

## IDA/OmniIDB pitfalls and fixes

1. **`auto_wait()` success is not the same as `auto_is_ok()` on IDA 9.3.** OmniIDB's gap collector can record `autoanalysis_complete: false` with state 0 after a successful wait. Check `ida_auto.auto_wait()` yourself and write explicit completion evidence into `analysis_gaps.json`; otherwise strict verification rejects a valid export.
2. **Opening an existing `.i64` can mutate it even as root.** Never pass the caller's source database directly to IDA. Stage a separate copy, open only the copy, save a separate exported snapshot, and verify the source SHA-256 before and after. For binary inputs, stage a copy and verify the source hash at the end.
3. **Saved-database reopen expected count is total IDA functions, not exported subset.** With `--function-limit N`, workspace records/artifacts are limited but the saved `.i64` contains all IDA functions; use `hermes_export.json`'s `total_ida_functions` for reopen verification.
4. **OmniIDB decompiles each function twice** (`decompile_text` and `collect_function_variables`). Wrap `ida_hexrays.decompile` results and `idautils.FuncItems` in a per-export single-threaded cache, restore hooks in `finally`, and log counters in `hermes_export.json`. Do not add IDAPython threading.
5. **Function limits must be applied before decompilation**, not only while writing files; otherwise `--function-limit` still pays for all functions. Global scans (xrefs/globals/unassigned regions) may remain whole-binary; declare that explicitly.
6. **Upstream drops function comments and naming provenance** from function records. Add a post-export enrichment catalog and compatibly extend `functions.json`; preserve `renamed_by_hermes: false`.
7. **API/version offsets differ PE32 vs PE32+.** PE32 optional data directories start at optional+96, PE32+ at optional+112; test resource parsing against both. For resource directory entries, high bit set means subdirectory; a data entry has high bit clear and offsets are relative to resource root. Use a pure-stdlib parser inside IDA if the IDA Python environment lacks `pefile`.
8. **Do not silently hide partial output.** Write `completeness_manifest.json` with `truncated_artifacts`/errors, preserve failed staging with diagnostics, and never write `completion.json` for a failed export. Use temp-file + `fsync` + `os.replace` for manifest/completion JSON.
9. **Cache reuse needs strict validation and path-only relocation, never re-hashing.** Verify every manifest hash, exact file set, absence of symlinks/special files, and completion binding (`manifest_sha256`, input hash, mode, workspace path) before reuse. Copy only regular files without following symlinks; then `relocate_case()` may update destination path metadata and the completion manifest hash, but must never recompute/accept changed artifact hashes. Re-validate the destination and quarantine invalid cache entries instead of silently reusing them.
10. **Prune only real cache entries.** Restrict pruning to 64-hex cache-key directory names whose completion `cache_key` matches; skip symlinks and arbitrary directories. Never prune or automatically delete investigation cases.
11. **Refresh must not break base-case integrity or trust caller paths.** Require a validated case and a manifest-recorded database inside that case; reject symlink paths; check the source database hash before and after; check `idapro.open_database()` return status; require the returned function address to match the request; record script hash, before/after hashes, metrics, and `closed_without_save`; write results atomically and keep refresh files in a separate `refresh-manifest.json` bound to the base manifest hash so base verification remains valid.
12. **Use a clean child environment and keep the network namespace.** `unshare --net`, absolute paths, argv arrays, `PATH=/usr/local/bin:/usr/bin:/bin`, private `TMPDIR`/XDG dirs, `PYTHONNOUSERSITE=1`, timeouts and rlimits. Keep `HOME=/root` only when the verified root-owned IDA licence requires it; do not change licence components or set `IDAUSR` blindly (it can alter config/licence discovery).
13. **Root execution is a real residual risk.** A dedicated non-root account needs a vendor-supported named licence or floating licence/seat arrangement — not licence-file copying or permission widening. `bwrap`/mount namespaces may be available for a future opt-in plugin allowlist sandbox, but validate licence/config access first.

## Benign benchmark recipe

- Build fixtures with `gcc/g++`, `go build`, `rustc`; synthesize PE32/PE32+ images with `.text`, `.rdata`, `.rsrc`, UTF-16LE/BE markers and a small resource tree when no Windows compiler is installed.
- For a C switch fixture, use `-O1`; `-O2` may optimize the switch to a data lookup table and `switches` will be 0.
- Always keep explicit timeouts and record peak RSS, wall time, disk use, function count, decompilation failures, switches, resources and reopen status. Treat timed-out or autoanalysis-warning runs as incomplete, not successful benchmarks — IDA's Go plugin can emit many `npcdata`/type-link warnings on large Go binaries and exceed harness time.
- Record decompilation cache counters to prove duplicate Hex-Rays work was removed; do not claim speedup without a baseline.
