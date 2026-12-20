# Go/Rust Static Toolchain and Workspace Notes

## Go

- First run `file`, `go version -m <bin>`, `go tool buildid <bin>`, `go tool nm <bin>`.
- Recommended GoReSym command:
  `/opt/security-tools/goresym/GoReSym -t -d -p -strings <bin> > goresym.json`
  - Only `-t` enumerates `Types`/`Interfaces`; without `-t` these two fields may be `null`, which does not mean "no types".
  - `-p` exports source paths, `-strings` exports Go internment strings; when parsing, all list/dict fields need `null` normalization.
  - A `strip`ped Go binary may still yield `UserFunctions`/`StdFunctions`/`Files`/`Strings`; `go version -m` often retains build info too.
  - The upstream README is already marked archived; pin a version in production and record it; do not judge "missing symbols" as "no Go metadata" outright.
- Common Redress commands:
  - `redress info <bin>`: OS/Arch/Compiler/Build ID/GoRoot/Main root/build flags.
  - `redress packages <bin> --std --vendor --unknown --filepath`: main, third-party, standard library, and unknown packages.
  - `redress types all|struct|interface <bin> --std --vendor --methods`; `redress source <bin>`; `redress moduledata <bin>`.
  - Redress outputs text; keep the raw output before parsing. It uses the GoRE library, so Redress and GoRE do not count as independent corroboration — GoReSym is the independent path.
- GoStringUngarbler depends on unicorn emulation and patches the binary, and only covers the old Go/Garble range; excluded by default in Phase 3D, and MUST NOT be enabled automatically in "static-only" tasks.

## Rust

- Symbols/addresses/sizes: `llvm-nm -S --defined-only <bin>`; add `-C` when needed.
- Run all three separately on the same batch of raw symbols:
  ```bash
  rustfilt < symbols.txt > rustfilt.txt
  llvm-cxxfilt < symbols.txt > llvm.txt
  c++filt < symbols.txt > gnu.txt
  ```
  - `rustfilt 0.2.2` (`rustc-demangle 0.1.28`) usually outputs `crate::module::function`; `llvm-cxxfilt` may keep the `crate[hash]` disambiguator for v0 symbols, and GNU `c++filt` may use another hash form. Keep all three results and report discrepancies; do not silently pick one to overwrite the others.
  - Install rustfilt 0.2.2: `cargo install rustfilt --version 0.2.2 --root /opt/security-tools/rustfilt`, then symlink to `/usr/local/bin/rustfilt`; the system apt version may be older.
- Independent structural/DWARF evidence: `llvm-readobj`, `llvm-objdump`, `llvm-dwarfdump --debug-info <bin>`, GNU `readelf -n`/`objdump`. DWARF `DW_AT_producer` can provide rustc/LLVM version evidence; build-id, `.comment`, panic strings, and `src/` paths serve as compiler/target clues, but are not sufficient on their own to prove an exact dependency version.
- A fully stripped Rust binary has no symbols to demangle; you can only report the absence or use function boundaries/string xrefs from the native engine — you MUST NOT invent original function names.

## Native integration and safety

- Go/Rust binaries are still native binaries: the language extractor handles the compiler/metadata/package/crate/symbol/string layer; disassembly/decompiler/xref/callgraph use the existing Phase 3A/3D workspace infrastructure of IDA (preferred), Ghidra, and radare2.
- Unified addressing: use normalized VAs as the primary key, keep RVA, file offset, image base, and PIE/relocation information; verify base addresses and architecture before merging across tools.
- Do not automatically rename or write back to IDA databases, Ghidra projects, or OmniIDB workspaces; keep original symbols and recovered symbols separately and expose them via structured exports for subsequent native analysis.
- Run every analysis subprocess as non-root (`nobody`), with `unshare --net`, `setpriv --no-new-privs`, a private HOME/TMP/XDG, and resource limits; do not execute/load the sample, and do not allow network access to analysis artifacts.
- Keep each tool's raw output and the normalized catalog; record tool versions, extraction method, address, original value, normalized value, confidence, missing/conflicting items, and truncation.
