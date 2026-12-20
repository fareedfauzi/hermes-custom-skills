# 2026-09-17 Mir2-family thick client "wrapper + encrypted payload" two-stage structure analysis

## Scenario classification

Binary analysis / Windows thick client / Mir2 (Legend of Mir)-family game client / packed payload / proxy tunnel / anti-cheat integrity check

## Goal overview

Complete offline static reverse engineering of a Windows x86 C/S game client (`{game_root}`, path contains non-ASCII characters): confirm the division of labor between the "user-facing launcher" and the "real main program", the nesting of the encrypted payload, the game engine lineage, the resource container format, and the launcher's network/privilege/self-update capability surface. `network_profile=offline` throughout, with no remote connection made.

## Full execution chain

1. Follow the reverse-skill ladder: `RULES.md` → `MASTER-ROUTING.md` → `master-route.ps1` → PRIMARY=`thick-client` (R32) → `case-init.ps1 -Preset offline-sample` → then start work.
2. **Resolve the tool-path pitfall first**: `rabin2` cannot open paths containing non-ASCII (this project contains `[<CJK>]`), reporting `Cannot open file` and printing garbled paths. Copy the sample to a pure-ASCII temp directory before analyzing; keep the original file read-only.
3. Do a "triangle" on both PEs: sections + entropy + imports + resources + overlay. This directly determines the subsequent route.
4. The main program is judged a **packing stub**: `.text` entropy 8.000, overlay 24 MB with entropy 7.998, **only 4 imports in the whole program** (`LoadLibraryA`/`GetProcAddress`/`VirtualAlloc`/`VirtualFree`), entry lands at the start of `.text`, and that section is writable and executable.
5. The launcher is judged a **normal MSVC/MFC wrapper**: 685 imports (including `WS2_32` 21 / `CRYPT32` 8), 22.8 MB `.rsrc`, no overlay, PDB leaks the internal project name and developer path.
6. Parse the resource tree and find that `MYDATA#136`'s size (34,273,734 B) is **byte-for-byte identical to the main program's file size** → confirms "the wrapper embeds the encrypted main program". Also extract three small payloads `MYDATA#131/132/138`.
7. **Keystream recovery (crib drag)**: exploiting "a PE must start with `4D5A9000 03000000 04000000 FFFF0000`", XOR directly from the ciphertext to recover the keystream. After recovering 16 bytes, verify — **only the first 16 bytes hold**; decrypting the whole thing with that key still yields entropy 7.9999 and no `PE\0\0` at `e_lfanew` → judged to be **position-dependent (multi-table/rolling) XOR**; static decryption blocked. Record the blocking point and pivot.
8. Pivot to **behavioral-surface evidence**: GBK-aware string mining + string-VA cross-reference mapping, recovering the capability surface from `.rdata/.data`: AES configuration layer (`secretkey`/`ipconfigSecretKey`/`ipconfigSecretVI`), `configServerIP`, `clientFileMD5`/`cDataTopMD5`, proxy-tunnel logs, `SeDebugPrivilege`, `\pro.nlp`/`\update.temp`/`\dunupdate.`.
9. Extract VERSIONINFO and manifest: internal name, version, and **`requireAdministrator`**; the company/product fields in VERSIONINFO are still `TODO:` templates, and it is **not digitally signed**.
10. Resource-container triangle determines the engine: map file header `90 01 90 01` + plaintext `"Legend of mir"` → **Mir2**; `.Pak` carries the `GAMEOFMIR` signature → GOM engine family; `WZL`/`puk` fully encrypted.
11. **Find real runtime residue** (not produced by this session): `%APPDATA%\awsip\cloudx<id>.ip`, `%APPDATA%\clinkm2.data`, `pro.nlp`. Reconstruct each structure: `pro.nlp` = BOM + GBK full install-directory path (**anti-relocation criterion**); `clinkm2.data` = `u32 len` + 32-char hex (16-byte machine ID) + zero padding to 4096 B; `cloudx*.ip` = `u32 len` (= total file length) + ciphertext.
12. Find the only solvable layer: the file disguised as `.zip` has header `78 9C` (zlib, not `PK`); `zlib.decompress()` succeeds on the first try (1.30 MB → 3.09 MB).
13. Reconstruct the semantics of the decompressed content: Delphi objects/RTTI tables, including config dialog classes, auto-play, auto-supply, monster filtering, item/skill lists, and `Config\%s.%s.{Friends,Target,HeiMingDan}.txt` three name-list files → judged a **third-party game-assist module configuration table distributed with the package** (static reconstruction only, never executed).
14. Output report + trust-boundary diagram + evidence ledger (each evidence item with a repro command) + timeline, and list the 4 method failures separately, forbidding them from entering conclusions.

## Pitfall log

| Problem | Cause | Solution | Time |
|---|---|---|---|
| `rabin2` reports `Cannot open file` with garbled path | the tool cannot handle non-ASCII paths | copy to a pure-ASCII temp directory and analyze there | low |
| `IP`/`Nt`/`MZ` appear among high-entropy "strings" | random bytes with entropy ≈8 inevitably produce many short false hits | only take strings from `.rdata/.data`; high-entropy hits are never evidence | low |
| GBK byte-pair scanning produces **820,000** "Chinese" strings | GBK decoding of binary byte pairs inevitably yields massive false hits | **discard this method**; switch to ASCII strings + semantic keywords | medium |
| UTF-16LE scanning produces **56,000** false Chinese strings | same as above, occasional `0x4E-0x9F` high bytes in binary | **discard this method**; drop the results entirely | medium |
| PAK 2-byte periodic XOR brute force yields 8557 "viable" keys | constraints too weak (anything printable passes), no discriminating power | judge as a degenerate result and **discard**; switch to dynamic stack reads or extract the server-side password table | medium |
| crib drag keystream holds only in the first 16 bytes | mistaking "multi-table XOR" for "fixed-period XOR" | use post-decryption entropy + the signature at `e_lfanew` as **counter-evidence**, confirm the block and change route | medium |
| `.zip` cannot be opened with zipfile | the extension lies; the actual content is a zlib stream | check the file-header magic first, then pick the decoder | low |
| Embedded payload and main program are **the same size but different hashes** | mistaking "size matches" for "content is identical" | size match is only a lead; hash/byte-by-byte confirmation is required | low |
## Toolchain findings

- **Entropy + import count + section layout** as a trio can identify a "packing stub" within seconds and is the least time-consuming triage method: `.text` entropy 8.000 with ≤ 5 imports is almost certainly a runtime decrypting loader.
- **Abnormal resource-section size** is the first clue for embedded payloads; comparing the size of every `MYDATA`/custom type in the resources against known file sizes in the directory directly pins down the nesting relationship.
- **crib drag requires counter-evidence**: after recovering a candidate key, you must validate it with "entropy after full decryption" and "structural fields (such as `e_lfanew`, `PE\0\0`)", otherwise a coincidence of fixed-period XOR is mistaken for success.
- **Runtime residue is often more readable than the binary**: configuration/cache files under `%APPDATA%` are usually simple "length prefix + encrypted body" structures, far more efficient than analyzing the packed main program.
- **Extensions cannot be trusted**: `.zip` is really zlib, `.puk` is really encrypted data, `.dat` is really GBK text; always check the magic first.
- For Windows projects with non-ASCII paths, **copying the sample to an ASCII path first** should be a standard prerequisite step.

## Key code/commands

```powershell
# 0) Routing and authorization gate
powershell -NoProfile -ExecutionPolicy Bypass -File "<ROOT>\skills\scripts\master-route.ps1" `
  -Hint "Windows thick-client C/S game client reverse engineering analysis" -ProjectRoot "<PROJECT_ROOT>"
powershell -NoProfile -ExecutionPolicy Bypass -File "<ROOT>\skills\scripts\case-init.ps1" `
  -Hint "<task>" -CaseName "<case>" -Preset offline-sample -Sample "<sample.exe>" -ProjectRoot "<PROJECT_ROOT>"

# 1) ASCII path to avoid the non-ASCII path pitfall
Copy-Item -LiteralPath "<PROJECT_ROOT>\{game}.exe" -Destination "C:\Temp\<ascii>\game.exe" -Force

# 2) Packing stub determination (entropy / sections / imports / overlay)
& "<r2>\rabin2.exe" -I "C:\Temp\<ascii>\game.exe"
& "<r2>\rabin2.exe" -S "C:\Temp\<ascii>\game.exe"
& "<r2>\rabin2.exe" -i "C:\Temp\<ascii>\game.exe"
# If available, use r2.bat for symbolized cross-references (on Windows the main program is r2.bat, not r2.exe)
& "<r2>\r2.bat" -2 -q -e scr.color=0 -c "izz" "<sample>"
```

```python
# 3) crib drag + counter-evidence (the PE header is known plaintext)
MZ = bytes([0x4D,0x5A,0x90,0x00,0x03,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0xFF,0xFF,0x00,0x00])
ks = bytes(a ^ b for a, b in zip(cipher[:16], MZ))
# period detection: if there is no smaller period within 16 bytes -> the fixed-period XOR hypothesis is suspect
per = next((p for p in range(1, 17) if all(ks[i] == ks[i % p] for i in range(16))), None)
# counter-evidence: post-decryption entropy still ≈8 or e_lfanew not 'PE\0\0' -> multi-table XOR, statically blocked
```

```python
# 4) The extension lies: check the magic first, then pick the decoder
import zlib
d = open(path, 'rb').read()
if d[:2] in (b'\x78\x9c', b'\x78\xda', b'\x78\x01'):
    out = zlib.decompress(d)          # the case where .zip is really a zlib stream
```

## Improvement suggestions for this package

1. Fix a **"entropy 8 + imports ≤5 ⇒ packing stub"** quick criterion in the triage checklists of `thick-client` and `reverse-engineering`, plus the step "compare resource size ↔ directory file size" to find nested payloads.
2. Add a mandatory **crib-drag counter-evidence** item: after recovering a key you MUST verify "entropy after full decryption" and "structural fields"; asserting decryption success from the first N bytes alone is forbidden — this session nearly misjudged exactly here.
3. Add an explicit warning for "high-entropy-region strings": keyword hits in entropy≈8 regions are noise and MUST NOT be written into the report as capability evidence.
4. Add **"non-ASCII path → copy to an ASCII path first"** to the prerequisite steps of the Windows reverse-engineering route, to avoid repeating the pitfall across tools (rabin2/IDA plugins, etc.).
5. Add a **"runtime residue first"** hint: when the main program is packed, look in `%APPDATA%`/`%LOCALAPPDATA%`/the registry for configuration and cache first — much better cost/benefit than grinding through the decryption algorithm.

## Reusable patterns/script snippets

1. **Two-stage wrapper identification pattern**: wrapper (normal MSVC/MFC + large resource section + network and integrity-check capabilities) → resource embeds the main program (size matches the same-named file in the directory) → the main program is a packing stub. Once this pattern is identified, analyze the **wrapper** (unpacked, fully readable strings) rather than the main program.
2. **Length-prefixed configuration record pattern**: `u32 length + payload`, where `length` is often equal to the whole file length; this lets you slice out the ciphertext body and determine whether the file was truncated.
3. **Install-path anchor pattern**: writing the install directory into a self-owned marker file (BOM + GBK/local encoding) and comparing the actual path at startup ⇒ achieving "moved means invalidated/suicide". During evidence collection, fix both that file and the actual directory path.
4. **Integrity-check field naming heuristic**: camelCase key names like `clientFileMD5` / `cDataTopMD5` are high-value signposts for locating anti-cheat logic, and often appear adjacent to `configServerIP` and update logic.
5. **Method invalidation discipline**: degenerate/non-discriminating brute force (such as weakly constrained short-period XOR) and noise-exploding heuristics (broad CJK scanning of binaries) MUST be **explicitly invalidated and written into the ledger**, to keep their results from polluting the report.

## Evolution actions

- [x] Added pitfalls entries
- [x] Updated the experience index
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation

## Environment information

- OS: Windows 11 x64
- Tool versions: radare2 6.1.4 (rabin2/rahash2/r2.bat), Python 3 (msys64 ucrt64), zlib
- Target platform/version: Windows x86 PE32 / 32-bit Mir2-family game client

## Redaction requirements

This document retains only generic structures, byte-level format characteristics, capability categories, and analysis methods. Sample names, game names, install directories, machine IDs, internal project names, developer paths, PDB paths, real domains, file hashes, and specific offsets have all been replaced with placeholders or omitted; no sample files or decompressed artifacts are attached.
