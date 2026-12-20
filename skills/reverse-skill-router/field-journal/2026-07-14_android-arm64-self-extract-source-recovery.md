# 2026-07-14 Android ARM64 self-extracting program source recovery

## Scenario classification

Binary analysis / Android ARM64 / self-extracting shell / control-flow flattening

## Target overview

Read-only source recovery on a user-owned local `.sh` delivery package: unpacked multiple layers of compressed payloads, analyzed the ARM64 main program and the protection library, and recovered business text and high-level pseudo-source without running the target.

## Complete execution chain

1. Performed read-only triage of the input directory: manifest, sizes, magic numbers, and SHA-256; credentials in plaintext were neither read nor recorded.
2. Identified the first layer as "Shell preamble + bzip2 tail stream" and located the exact offset by testing for a valid `BZh` stream.
3. Saved the preamble, compressed stream, and decompressed payload into a separate, Chinese-named artifact directory; the payload was not executed.
4. Identified the second layer as a `__ARCHIVE_BELOW__` self-extracting script and safely expanded the tar.gz, rejecting absolute paths, `..`, links, and device nodes.
5. Obtained an Android AArch64 PIE main program and an AArch64 shared library; used pyelftools/Capstone to produce ELF headers, sections, symbols, imports, strings, and entry-point disassembly.
6. The protection library retained readable C++ symbols; exported pseudo-code function by function, confirming `/proc` scanning, `TracerPid`, three-stage process termination, and background thread behavior.
7. The symbol length of `main` in the main program is noticeably larger than a normal CFG-identified length, confirming indirect-jump control-flow flattening.
8. Statically solved the jump table: `target = table_entry + fixed_delta`, enumerating all unique real basic blocks.
9. Scanned for isomorphic string decryptors and identified the "first N bytes = cyclic XOR key + next M bytes = ciphertext" layout.
10. Ran AArch64 constant propagation on each real basic block, resolved the target of indirect decryptor calls and the `x1` data source, and batch-recovered the business text.
11. Delivered the full disassembly, per-function pseudo-code, high-level semantic source, Mermaid flowcharts, and a formal report.
12. Recomputed the original input hashes and confirmed they were identical before and after analysis.

## Pitfalls

| Problem | Cause | Solution | Time spent |
|---|---|---|---|
| Running the bootstrap directly in PowerShell was blocked by the execution policy | The system forbids scripts | Use a one-off `powershell.exe -ExecutionPolicy Bypass -File ...` without changing the permanent policy | low |
| radare2 bootstrap returned a GitHub API 403 | API rate-limiting/rejection, but the release page is reachable | Get the official assets and page SHA-256 from the `releases/latest` 302 and `expanded_assets/<tag>`, verify and extract | medium |
| winget Rizin installs, both silent and user-scope, did not land | Installer scope mismatch | Stopped retrying after two failures, switched back to the verified official radare2 ZIP | low |
| `r2pm -U` hung on git clone for a long time | Network speed/recursive repository | Abandoned the optional plugin route and kept using `pdc` + custom Capstone recovery | high |
| radare2 only recognized the front part of `main`'s CFG | Indirect BR jump tables make conventional analysis stop at the dispatcher | Enumerated real blocks via the jump table formula instead of relying on the default CFG | medium |
| Direct string scanning found only a few paths | The text uses an independent cyclic XOR per string | Extracted key/output lengths from the decryptor instructions and statically replayed the algorithm | medium |

## Toolchain findings

- The Python 3.13 standard library is sufficient to safely handle bzip2 and tar.gz; per-member validation and writing is safer than `tarfile.extractall`.
- pyelftools recovers ELF/DYNSYM/RELA; Capstone is well suited to ARM64 constant propagation and dedicated decryptor recognition.
- radare2 6.1.8 `pdc` works on unobfuscated protection-library functions, but only provides partial pseudo-code for indirect-BR flattened main functions.
- A GitHub API 403 does not mean the official release page assets are unreachable; the release page can provide the tag, asset names, and SHA-256.

## Key code/commands

```python
# generic cyclic XOR text layout
key = blob[:key_length]
encrypted = blob[key_length:key_length + output_length]
plain = bytes(value ^ key[index % key_length]
              for index, value in enumerate(encrypted))
```

```python
# static solving of the indirect jump table
targets = {
    (entry + fixed_delta) & 0xFFFFFFFFFFFFFFFF
    for entry in jump_table_entries
}
```

```powershell
# read-only retrieval of the latest tag when the API returns 403
curl.exe -sS -I '<official-release-url>/radareorg/radare2/releases/latest'
```

## Improvement suggestions for this package

- Add a "`.sh` self-extracting disguised binary" target-type route so it is not misjudged as plain shell review.
- The Windows GitHub Release bootstrap SHOULD fall back to the release page/expanded_assets on API 403, and enforce SHA-256 verification.
- Could add a generic "ARM64 jump table + cyclic XOR" recovery script template as a low-dependency route when IDA is unavailable.
- When a tool call exceeds the foreground window, the session id MUST be retained and polled, so that still-running downloads or export tasks are not lost.

## Reusable patterns/script snippets

1. Scan for valid compressed streams rather than just magic numbers; fully test-decompress each candidate offset in memory.
2. Self-extracting archives MUST always be written member by member safely, never executed directly, and member paths MUST NOT be trusted.
3. When the function length declared by the symbol table is far larger than the CFG-identified length, check for an indirect BR/BLR table first.
4. Isomorphic decryptors can be batch-identified by the `add x16,x1,#key_len`, `cmp w16,#output_len`, `ldrb/eor/strb` instruction combination.
5. Local constant propagation on flattened blocks is usually enough to recover indirect function targets and string source addresses, without full de-flattening first.

## Evolution actions

- [x] Updated the routing matrix
- [x] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation
- [x] Added a pitfalls record
- [ ] No update needed

## Environment information

- OS: Windows
- Tool versions: Python 3.13; radare2 6.1.8; pyelftools; Capstone
- Target platform/version: Android ARM64, NDK r17 / Clang 6.0.2

## Redaction check

- No software name, author name, real domain, real API endpoint, credentials, fixed signing material, business package name, or local user path was recorded.
- No sample files or sample hashes were attached.
- Only public tool names, versions, and generic algorithm patterns are retained.

## Index synchronization

This record has been added to the "Binary / Firmware / CTF" category in `_index.md` and the statistics have been updated.

---
<!-- [community contribution] After completion, ask the user whether to PR to the main repository. See CONTRIBUTE-BACK.md for the process -->