# Go Binary Reverse Engineering Guide

> Go-compiled binaries present unique challenges: static linking makes them huge, function counts reach the tens of thousands, string format is special, and symbol recovery is hard after stripping.
> This document covers the toolchain, recovery techniques, and practical workflows.

---

## Identifying Go binaries

Quickly determine whether a binary was compiled with Go:

```bash
# String characteristics
strings binary | grep -E "runtime\.|go\.buildid|GOROOT"

# rabin2 reconnaissance
rabin2 -z binary | grep -i "runtime"

# Unusually large file size (statically linked runtime)
# Typical Hello World: C ~20KB, Go ~2MB
```

Common characteristics:
- A large number of functions with the `runtime.` prefix
- Contains a `go.buildid` section
- Contains `GOROOT`, `GOPATH` path strings
- Function count of 5000-50000+ (includes the entire runtime and standard library)

---

## Core toolchain

### Symbol recovery

| Tool | Purpose | Link |
|------|------|------|
| **GoReSym** | By Mandiant; parses Go symbol information (pclntab/moduledata) | https://github.com/mandiant/GoReSym |
| **GoResolver** | By Volexity; automatically deobfuscates Garble binaries using CFG similarity | https://github.com/volexity/GoResolver |
| **redress** | Analyzes stripped Go binaries and recovers types/interfaces/package structure | https://github.com/goretk/redress |
| **GoStringUngarbler** | By Google; specifically recovers Garble-obfuscated strings | https://github.com/mandiant/GoStringUngarbler |

### IDA plugins

| Tool | Purpose | Link |
|------|------|------|
| **go_parser** | IDA plugin; parses moduledata/pclntab/type information | https://github.com/0xjiayu/go_parser |
| **IDAGolangHelper** | IDA script collection; parses Go type information | https://github.com/sibears/IDAGolangHelper |
| **AlphaGolang** | SentinelLabs' IDAPython script collection | https://github.com/SentineLabs/AlphaGolang |
| **Native support in IDA 9.2+** | Hex-Rays' official Go decompilation improvements | https://hex-rays.com/blog/stop-guessing-and-start-going |

### Ghidra plugins

| Tool | Purpose | Link |
|------|------|------|
| **Ghidra + GoReSym output** | Export symbols with GoReSym then import into Ghidra | used together |
| **golang_loader_assist** | Ghidra Go loading helper | community script |

### Standalone analysis tools

| Tool | Purpose | Link |
|------|------|------|
| **gore** | Go reverse engineering library (the foundation of redress) | https://github.com/goretk/gore |
| **garble** | Go obfuscation tool (you must understand it to counter it) | https://github.com/burrowers/garble |

---

## Key structures in Go binaries

### pclntab (PC Line Table)

The most important structure in a Go binary; it contains:
- All function names and address mappings
- Source file paths
- Line number information
- Stack frame sizes

Even after symbols are stripped, pclntab usually still exists (the Go runtime depends on it).

```text
Locating it:
1. Search for magic bytes: 0xFFFFFFF0 (Go 1.16+) or 0xFFFFFFFB (Go 1.18+)
2. Use GoReSym to locate it automatically
3. Use the go_parser IDA plugin to parse it automatically
```

### moduledata

Contains:
- pclntab pointer
- Type information table
- itab (interface table)
- Global variable information

### String format

Go strings are not C-style null-terminated; they are `(pointer, length)` structures:

```text
C string:   "hello\0"
Go string:  struct { ptr *byte; len int } → ptr points to "hello" (no \0)
```

Because of this, IDA/Ghidra's default string detection misses a large number of Go strings.

**Solutions**:
- Use `go_parser` to detect Go strings automatically
- Use GoReSym to export the string list
- Manually: find `runtime.stringtable` or locate them through cross-references

---

## Practical workflows

### Scenario 1: Unstripped Go binary

```text
1. GoReSym -t -d -p binary > symbols.json
   → export all function names, types, source file paths
2. Load into IDA/Ghidra
3. Import the GoReSym symbol information
4. Filter out runtime.* and standard library functions, focus on user code
5. Start analyzing from main.main
```

### Scenario 2: Stripped Go binary

```text
1. GoReSym -t -d -p binary > symbols.json
   → even after stripping, pclntab usually remains
2. If GoReSym fails → use redress
   redress -src binary    # recover source file paths
   redress -pkg binary    # recover package structure
   redress -type binary   # recover type information
3. Load into IDA + go_parser plugin
4. Run go_parser for automatic recovery
5. Start from the recovered main.main
```

### Scenario 3: Garble-obfuscated Go binary

```text
Garble does the following:
- Randomizes function names (main.main → main.a3f2b1c)
- Encrypts strings
- Removes file path information
- Obfuscates package names

Countermeasures:
1. GoResolver (CFG signature matching)
   → recovers standard library function names via control-flow graph similarity
2. GoStringUngarbler (string decryption)
   → automatically identifies Garble's string encryption pattern and decrypts it
3. Dynamic analysis (Frida/dlv)
   → hook runtime functions to observe actual behavior
4. Comparative analysis
   → compile a Hello World with the same Go version, then use binary-diff to compare the runtime portion
```

### Scenario 4: CGo mixed compilation

```text
1. Identify the CGo boundary (_cgo_* functions)
2. Recover the Go part with go_parser
3. Analyze the C part with conventional IDA analysis
4. Focus on bridge functions such as _cgo_topofstack, crosscall2
```

---

## Common command quick reference

```bash
# GoReSym: export symbols
GoReSym -t -d -p binary > symbols.json
GoReSym -t -d -p binary -o ida_script.py  # generate an IDA script

# redress: analyze stripped binaries
redress -src binary          # source file paths
redress -pkg binary          # package structure
redress -type binary         # type information
redress -interface binary    # interface information
redress -filepath binary     # full file path

# GoResolver: deobfuscate Garble
GoResolver -binary binary -output resolved.json

# GoStringUngarbler: decrypt Garble strings
GoStringUngarbler -i binary -o deobfuscated_binary

# Quickly determine the Go version
strings binary | grep "go1\."
GoReSym -p binary | grep "Version"
```

---

## Go analysis workflow in IDA

```text
1. Load the binary (select the correct architecture)
2. Wait for automatic analysis to finish
3. Run the go_parser plugin:
   - File → Script File → go_parser.py
   - or Edit → Plugins → Go Parser
4. The plugin will automatically:
   - parse pclntab
   - recover function names
   - mark Go strings
   - parse type information
5. Filter the view:
   - hide runtime.* functions
   - focus on main.* and third-party packages
6. Start reverse engineering from main.main
```

---

## Common pitfalls

| Pitfall | Description | Solution |
|------|------|------|
| Too many functions to review | Go static linking results in 5000-50000 functions | Filter by package name, only look at main.* and business packages |
| Incomplete string detection | Go strings are not null-terminated | Recover with go_parser or GoReSym |
| Decompiled output hard to read | Go's defer/goroutine/interface make the pseudocode complex | IDA 9.2+ has improvements, or use dynamic analysis as an aid |
| Garble obfuscation | Function names/strings all randomized | GoResolver + GoStringUngarbler |
| Version differences | The pclntab format differs between Go versions | GoReSym supports Go 1.2-1.23+ |
| CGo boundary | Go and C code mixed together | Identify _cgo_* functions as the boundary |

---

## Coordination with other skills

| Need | What to use |
|------|--------|
| In-depth IDA analysis of Go binaries | `ida-reverse/` + go_parser plugin |
| Ghidra analysis (free) | Ghidra + GoReSym symbol import |
| Quick reconnaissance | `radare2/` — `rabin2 -z` to view strings |
| Dynamic hooking | Frida (hook runtime functions) or dlv (native Go debugger) |
| Cross-version comparison | `binary-diff/` — migrate symbols from the old version to the new one |
| Garble deobfuscation | GoResolver + GoStringUngarbler |
