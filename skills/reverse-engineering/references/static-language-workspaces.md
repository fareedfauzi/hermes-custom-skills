# Static Language-Aware Workspaces

Use this workflow when a reverse-engineering target is a **language-specific binary or script** — Go, Rust, PowerShell, JavaScript/JScript, VBScript/VBE, Python/PYC/PyInstaller, AutoIt, Lua, shell, batch/CMD, PHP, Perl, Ruby, HTA/WSF/WSC, or embedded HTML script — and the goal is to produce durable, machine-readable evidence rather than one-off console output.

The core idea is simple: **extract language truth first, then route only the genuinely native parts to a native engine.** Do not start with a generic disassembler when the target has a language-specific metadata/AST layer that can recover names, source locations, or structure more reliably and more cheaply.

## Procedure

1. **Identify the language and artifact type before choosing tools.**
   - Use extension, magic bytes, and a small content probe.
   - Record the detected language in the workspace `sample.json`/`language.json`.
   - If detection is ambiguous, record the ambiguity; do not silently guess.

2. **Build a language-aware static workspace first.**
   - Preserve every raw tool output under `raw/`.
   - Normalize findings into catalogs with source line/column/offset, not fabricated native addresses.
   - Keep tool name, version, path, SHA-256, command line, return code, timeout, and duration in `tool_findings.json`.
   - Keep one root artifact for the input and child artifacts for each raw output, with parent-child provenance.

3. **Use the authoritative language extractor before generic RE.**

| Target | First-pass tools | Notes |
|---|---|---|
| Go | GoReSym, Redress, official `go version -m`, `go tool buildid`, `go tool nm`, `go tool objdump` | GoReSym and Redress/GoRE share the GoRE library; do not count Redress and GoRE as independent corroboration. Reconcile GoReSym, Redress, and official Go metadata explicitly. |
| Rust | rustfilt / rustc-demangle, LLVM `nm`/`objdump`/`readobj`/`dwarfdump`, GNU `nm`/`objdump`/`readelf`/`c++filt` | Preserve rustfilt and llvm-cxxfilt outputs separately; hash-suffix differences are expected and must remain visible. |
| PowerShell | PowerShell AST via `[System.Management.Automation.Language.Parser]::ParseFile` | Never execute the script. Control JSON serialization depth so AST output is not silently truncated. |
| JavaScript/JScript | Acorn, Esprima, js-beautify or ppjscript | Use Acorn as the primary AST and Esprima as a second parser when cross-checking matters. Keep both raw outputs if they disagree. |
| VBScript/VBE | VBE decoder, then VBScript static parser | Decode VBE deterministically; keep encoded and decoded forms as separate artifacts with provenance. |
| Python/PYC | Python `ast`/`dis`, xdis, pycdc/pycdas | For modern bytecode where pycdc lacks magic support, use xdis and record the limitation. Never import or execute the target. |
| PyInstaller | pyinstxtractor-ng | Extract archive contents, then route recovered `.pyc` files back through the Python adapter. |
| AutoIt | autoit-ripper | Validate on a real compiled AutoIt fixture when available; otherwise record the unsupported-sample limitation explicitly. |
| Lua | luaparser for source, luac for bytecode | Use luac disassembly only; do not execute Lua. |
| Shell/Bash | ShellCheck, bashlex, Tree-sitter bash grammar | Prefer bashlex for AST; Tree-sitter is a useful independent concrete-syntax cross-check. |
| Batch/CMD | static command/variable parser | Do not emulate `cmd.exe`. |
| PHP/Perl/Ruby | static syntax/tokenizer/AST support (`php -l`, Perl `B::Deparse`, Ruby `Ripper`) | Use these only for parsing; do not execute the target. |
| HTA/WSF/WSC/embedded HTML | extract `<script>` blocks, then route each block by language | Preserve the containing document as a parent artifact and each recovered script as a child. |

4. **Preserve evidence, do not normalize it away.**
   - Keep per-tool findings even when they disagree.
   - Record a normalized aggregate and a reconciliation summary, not a single silently chosen “winner”.
   - Mark heuristic indicators as `heuristic_only`.
   - Record explicit `analysis_gaps.json` entries for unsupported formats, failed tools, stripped symbols, missing DWARF, or bounded decoding stops.

5. **Decode obfuscation with bounded recursion and provenance.**
   - Support Base64, hex, Unicode, URL encoding, literal concatenation, character arrays, gzip/zlib/bz2/lzma, and nested combinations.
   - Bound depth and output size.
   - Every decoded artifact must carry the parent artifact ID, input/output hashes, source location, tool, and depth.
   - Never use `eval`, `exec`, `import`, reflection, or emulation to decode target content.

6. **Route recovered native payloads to the existing native engines.**
   - If the language workspace recovers an embedded PE/ELF/Mach-O/.so/.dll, record it as an `embedded_payload` and route to IDA/Ghidra/radare2 explicitly.
   - Do not duplicate native disassembly inside the language workspace.
   - Do not auto-rename symbols or overwrite native databases. Provide structured exports and let the analyst apply them deliberately.

7. **Run under strict static-only isolation.**
   - Stage the input read-only.
   - Run child tools as an unprivileged user under `unshare --net` and `setpriv --no-new-privs`.
   - Sanitize `HOME`, `TMPDIR`, and `XDG_*`.
   - Apply CPU/memory/file-size/open-file/process limits and disable core dumps.
   - Reject symlinked inputs and outputs.
   - Verify every workspace file hash and manifest before promotion.

8. **Keep inspection filesystem-only.**
   - `inspect` must work with an empty `PATH` and must never launch language tools.
   - Selectors should return structured JSON from the exported catalogs, not re-run analysis.

## Pitfalls

- Do not fabricate native addresses for script content; use line/column/offset locations.
- Do not treat two tools that share the same analysis library as independent corroboration; document the shared-library relationship.
- Do not claim support from installation alone; build and process a benign fixture and record the result.
- Do not overwrite an existing native database or workspace to “apply” recovered names; export structured evidence instead.
- Do not collapse rustfilt and llvm-cxxfilt into one demangled name; preserve both and record mismatches.
- Do not hide stripped-binary gaps; empty symbol/function catalogs with an explicit gap are more useful than invented names.

## Minimal validation checklist

- [ ] Language detected and recorded.
- [ ] Raw outputs preserved with hashes and tool versions.
- [ ] Source locations use line/column/offset where applicable.
- [ ] Multi-tool disagreements are visible in reconciliation.
- [ ] Decoding provenance is complete and bounded.
- [ ] Embedded payloads are routed, not duplicated.
- [ ] No target execution/import/eval/emulation occurred.
- [ ] Workspace verifies and tamper rejection works.
- [ ] Filesystem-only `inspect` works with an empty `PATH`.
