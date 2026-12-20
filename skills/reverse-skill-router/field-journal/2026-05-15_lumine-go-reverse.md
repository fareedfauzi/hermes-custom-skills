---
name: lumine-reverse-2026-05-15
description: Full reverse-engineering recovery of the Go 1.24.5 TLS fragmentation proxy lumine v0.9.1, including source reconstruction of 7 packages
metadata:
  type: project
---

# lumine v0.9.1 — Go TLS fragmentation proxy reverse engineering

**Date**: 2026-05-15
**Target**: `lumine_v0.9.1_windows_amd64.exe` (PE32+, Go 1.24.5, 11.6 MB)
**Original report**: `REVERSE_REPORT.md`

## Background

The user asked for the binary to be reconstructed as readable Go source. The target is a TLS anti-DPI proxy tool whose technique originates from the Python project [TlsFragment](https://github.com/maoist2009/TlsFragment).

## Process

1. **Toolchain setup**: Python + capstone disassembly, GoReSym to recover the symbol table (1944 Go functions, 269 from the project)
2. **Package structure identification**: inferred 12 packages from GoReSym's `package.function` naming
3. **Type recovery**: derived JSON deserialization types from `config.json`, and recovered fields in combination with function cross-references
4. **Source reconstruction**: wrote readable Go code package by package, preserving logic rather than restoring line by line
5. **Sub-package completion**: dial (outbound binding), errors (error types), format (string utilities)

## Key findings

- Core anti-DPI mechanisms: TLS record fragmentation + noise injection + wait for ACK + OOB + Fake TTL
- Policy engine: domain Trie + IP Trie → Policy matching
- Depends on `go-freelru` (LRU cache) for DNS/TTL caching
- The source repository `github.com/moi-si/lumine` returns 404, so recovery relies entirely on the binary

## Tools

| Tool | Purpose | Version |
|---|---|---|
| GoReSym | Go symbol recovery | v1.7.1 (Mandiant) |
| Capstone | Disassembly engine | latest |
| pefile | PE structure parsing | latest |

## Pitfalls

1. **Python3 path issue**: the WindowsApps stub python3 does not support pip install capstone; the full CPython path is required
2. **GoReSym subprocess path**: `~` is not expanded automatically; `os.path.expanduser()` is required
3. **Mixed tabs/spaces**: the auto-generated Python decompilation scripts mixed tabs and spaces, producing malformed Go source; v3 uses spaces throughout to fix this
4. **Vendor-less GoReSym**: when a Go 1.24.5 binary carries no vendor symbols, GoReSym still extracts function names, but parameters and local variables cannot be recovered
5. **String noise**: Go standard-library string constants are heavily mixed in and must be carefully filtered at the package level

## Deliverables

- `REVERSE_REPORT.md` — full reverse-engineering analysis report
- `reconstructed_src_v3/` — 7 Go source files, core engine + 3 sub-packages