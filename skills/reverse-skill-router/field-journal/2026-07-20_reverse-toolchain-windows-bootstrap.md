# 2026-07-20 Complete bootstrap of the Windows reverse-engineering toolchain

## Scenario classification

Other / Toolchain and environment

## Target overview

Installed and verified a reverse-engineering toolchain on a Windows 24H2 host covering native, managed, Android, firmware, protocol, forensics, browser, and MCP tooling.

## Complete execution chain

1. Read the shared tool-index and reused already-installed tools first.
2. Ran the generic PATH probe and filled gaps with static, dynamic, firmware, and protocol tools.
3. For large files, extracted URLs and SHA-256 from the trusted manifest and downloaded directly with aria2 with IPv6 disabled.
4. Established a unified entry point at `{user_profile}\Tools\reverse-bin` for portable tools.
5. Built and registered the Ghidra, IDA, JS, browser-traffic, and Burp MCP servers.
6. Verified tools with real PE/APK/.NET/PYC/WASM/firmware fixtures, not just version commands.
7. Refreshed the shared tool-index and produced a formal installation report and flowchart.

## Pitfalls

| Problem | Cause | Solution | Time spent |
|---|---|---|---|
| winget large-file downloads showed no progress for a long time | Delivery Optimization and the default IPv6 path are unstable | Take the official URL/hash from the winget metadata and use `aria2c --disable-ipv6=true` | high |
| anything-analyzer SQLite ABI mismatch | A plain `pnpm rebuild better-sqlite3` builds for the Node ABI, but Electron needs the Electron ABI | Use the project's `pnpm run postinstall` | medium |
| WSL service 1053, system feature does not exist | The Windows image has the WSL, VirtualMachinePlatform, and Hyper-V feature packages stripped out | Keep the genuine Linux command gaps, switch to Windows-native tools and QEMU full-system | medium |
| Dr. Memory version works but injection crashes | Windows 11 24H2 build 26100 compatibility issue | Record the upstream issue; use AppVerifier/PageHeap/UMDH/CDB/Frida | medium |
| Codex TOML fails to load | Garbled legacy project paths caused missing quotes, invalid escapes, and duplicate keys | Fixed only the table-header syntax and validated with `codex mcp list` | low |
| Burp MCP registers but shows no tools | The Burp GUI had not loaded the extension yet; 9876 was not listening | Build a fixed JAR and document the GUI loading prerequisites | low |

## Toolchain findings

- The generic probe ended at 57/64; all 7 gaps are Linux user-mode or kernel capabilities.
- Windows SDK Debugging Tools are an important supplement when Dr. Memory is incompatible: CDB, GFlags, UMDH, NTSD, KD.
- MCP must be verified separately for "stdio/HTTP initialization" and "GUI backend online"; successful registration does not mean the tools are callable.
- IDA Free is usable for local interactive analysis, but cannot replace the idalib/Hex-Rays MCP backend of a legitimate IDA Pro.

## Key code/commands

```powershell
python "{skill_root}\scripts\toolchain_probe.py" --format markdown
aria2c --disable-ipv6=true --max-connection-per-server=16 --split=16 "{official_url}"
powershell -NoProfile -ExecutionPolicy Bypass -File "{package_root}\skills\scripts\refresh-tool-index.ps1"
codex mcp list
cdb -g -G C:\Windows\System32\where.exe cmd
```

## Improvement suggestions for this package

- Add Dr. Memory, CDB, GFlags, UMDH, DTC, SquashFS, flashrom, and Frida Trace to the Windows tool-index catalog.
- capability status should distinguish `installed`, `bridge-ready`, `backend-online`, `runtime-verified`.
- Add explicit Linux-only gap notes for trimmed Windows images; do not generate same-named fake wrappers.

## Reusable patterns/script snippets

Fixed pattern for large-file downloads: first verify the version, URL, and SHA-256 from the official package metadata, then download with aria2 with IPv6 disabled; after download, verify both the hash and Authenticode (if applicable).

## Evolution actions

- [ ] Updated the routing matrix
- [x] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation
- [x] Added a pitfalls record
- [ ] No update needed

## Environment information

- OS: Windows NT build 26100.4946, 24H2, x64
- Tool versions: see the local formal installation report and tool-index
- Target platform/version: Windows native toolchain, plus Android and Linux/ELF static analysis and full-system emulation

## Redaction requirements

This record contains no real target, credentials, token, internal URL, or username; all paths use placeholders.

## Index synchronization

The statistics and the "Toolchain and environment" category in `_index.md` have been updated.

---
<!-- [community contribution] Local record complete. -->