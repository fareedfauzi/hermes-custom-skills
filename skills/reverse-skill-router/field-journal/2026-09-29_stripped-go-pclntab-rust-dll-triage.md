# 2026-09-29 Static triage of a stripped Go EXE + rustc native DLL

## Scenario classification
Binary analysis (Go / Rust reverse engineering, language runtime identification + symbol/metadata recovery)

## Goal overview
Pure static triage of a stripped Go application EXE and a rustc-compiled native licensing runtime DLL:
recover the Go function name table, identify the native DLL's identity and exports, export key decompilations, without touching cryptographic program semantics.

## Scope summary (redacted)
- auth_basis: own_system (owner's own local sample)
- network_profile: offline
- asset_types: [pe-exe, pe-dll]

## Roles
- lead_role: lead
- specialists: []

## Full execution chain

1. Routing: `master-route.ps1 -Hint "... go rust binary ..."` → PRIMARY R33 (go-rust-reverse), secondary R22 (ghidra-reverse).
2. case-init (`offline-sample` preset) → `auth.status=granted`, `network_profile=offline`, `ready_for_act=true`; case-guard OK.
3. Sample hash and type confirmation; the `rabin2` index path is stale (see pitfalls), so switch to a script to parse the PE.
4. `go version -m <exe>` → toolchain/modules/dependencies/build flags/local replace paths (`-trimpath -tags=release` still present).
5. `go tool nm <exe>` → `no symbols`; `go tool buildid <exe>` → empty (confirms stripped).
6. String scan recovers the Go function names in `runtime.pclntab` (no GoReSym needed).
7. String scan of the native DLL → rustc commit hash + 9 C ABI exports.
8. Script parses the PE export table → exact RVA/VA; Ghidra 12.1.4 headless auto-analysis + export decompilation.

## Evidence chain summary (redacted)

| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-002 | info | validated | command | `go version -m <exe>` | F-001 |
| E-003 | info | validated | command | `python3 scripts/extract_strings.py <exe> gofunc` | F-002 |
| E-006 | info | validated | command | `analyzeHeadless ... -postScript ExportDecomp.java` | F-002 |

## Finding / Path summary
- top_finding: The stripped Go EXE still exposes the vendor's protection surface completely (down to function-name level) through the retained `runtime.pclntab`,
  complementing the clean C ABI exports of the native rustc DLL; together they allow reconstructing the licensing call path without dynamic analysis.
- path_type: callflow
- path_one_liner: `go version -m` → pclntab function names → native DLL exports → Ghidra decompile the exported functions.

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| `rabin2`/`r2` not found | the path exists in `tool-index.md` but the install `bin` only contains `r2sdb`, and it is not in PATH | switch to the `pe_exports.py` script to parse the PE; do not guess paths | small |
| Ghidra postScript reports "class could not be found" | actually a `javac` type error: `getExternalEntryPointIterator()` returns `AddressIterator`, not `SymbolIterator` | read the real compilation error at the start of the headless log; fix the type | small |
| Ghidra has no system java | `JAVA_HOME` not set | point at Ghidra's bundled JDK directory | small |

## Toolchain findings
- Go's own toolchain (`go version -m` / `go tool nm` / `go tool buildid`) is enough to obtain Go metadata and decide "stripped or not"; GoReSym is not required.
- GoReSym-like results (thousands of function names) can be reproduced by a pclntab string scan, suitable for environments without GoReSym.
- Ghidra 12.1.4 headless is stable on Windows; a Java postScript is a reliable way to batch-decompile.
- The radare2 index may lag; always confirm that the executable really exists.

## Key code/commands

```
go version -m <exe>
go tool nm <exe>          # expect no symbols
go tool buildid <exe>     # expect empty
python extract_strings.py <exe> gofunc
python extract_strings.py <dll> rust
python pe_exports.py <dll>
$env:JAVA_HOME="<ghidra>\jdk-21..."; $env:KOTIK_GHIDRA_OUT="<out>"
analyzeHeadless.bat <projdir> Proj -import <dll> -scriptPath . -postScript ExportDecomp.java -deleteProject
```

## Improvement suggestions for this package
- Refreshing `tool-index.md` should verify executability, not merely record that a path exists.
- Add a "pclntab triage without GoReSym" section and scripts to go-rust-reverse (contributed this time).
- The skill could mention the Ghidra postScript type trap and how to locate it in the logs.

## Reusable patterns/script snippets
- `scripts/extract_strings.py`: Go pclntab name / Rust string filtering, pure Python, no dependencies.
- `scripts/pe_exports.py`: dependency-free PE section table + export table parsing (outputs exact RVA/VA).
- `references/ExportDecomp.java`: Ghidra headless decompilation of exported executable entry points + panic anchors.

## Evolution actions
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [x] Updated sub-skill documentation (go-rust-reverse SKILL.md)
- [x] Added pitfalls entries (stale tool-index, Ghidra postScript type error)
- [ ] No update needed

## Environment information
- OS: Windows 10.0.26100
- Tool versions: Go 1.27.0 (target), Ghidra 12.1.4 + JDK 21, Python 3.13
- Target platform/version: windows/amd64 (Go application + rustc native DLL)

## Redaction requirements
Redacted: no real domains/IPs/tokens; the sample is an owner-owned local file.
