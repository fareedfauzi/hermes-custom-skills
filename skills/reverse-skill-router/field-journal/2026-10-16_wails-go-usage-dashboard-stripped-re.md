# 2026-10-16 Full logic reconstruction of a Go+Wails usage-dashboard desktop app (stripped, no symbols)

## Scenario category
Binary analysis / Go stripped PE symbol recovery + logic reconstruction (Wails v2 desktop application)

## Target overview
**Purely static black-box** reconstruction of an in-house Windows desktop "AI coding assistant usage dashboard" (`{target_app}`, Go + Wails v2, single exe ~15MB):
without reading the same project's source code, recover all function symbols from the binary alone, and reconstruct the data collection (3 data-source categories), SQLite storage, cost calculation, reports, and the frontend interface surface.

## Scope summary (sanitized)
- auth_basis: user's own program, explicit authorization for static analysis (read-only, sample not executed)
- network_profile: offline (purely local static analysis, no external connections throughout)
- asset_types: [pe_go_stripped, wails_v2_desktop, sqlite_schema]

## Roles
- lead_role: lead
- specialists: []

## Full execution chain

1. Baseline forensics: sha256 / PE structure / BuildInfo / full string dump (41k strings) → confirmed Go 1.24.4, `-trimpath -s -w`, Wails v2.11.0, CGO_ENABLED=1
2. Symbol recovery step one: GoReSym v1.7.1 → **`failed to locate pclntab`** (incompatible with the new Go layout) → dropped, switched to a self-built tool
3. Manual pclntab parsing: scan `.gopclntab` for magic `0xFFFFFFF1` to locate pcHeader (file_off=10,155,296), read nfunc=15,684 / nfiles=1,062 / the subtable offsets
4. functab location: offset pclntab+72 is zero-filled (failed as expected), so brute-force locate via "enumerate candidate offsets + entryoff/funcoff structural validation" (file_off=12,921,688), exporting the full `va/entryoff/name` set
5. Disassembly and merging: per-function capstone x86-64 disassembly, resolve `call rel32` targets back through the functab to get function names (including `+offset` inline annotations); three string-resolution strategies: `[E]` LEA + length immediate exact pairing, `[V]` descriptor (ptr,len), `[R]` printable-window fallback → 2,418 lines of pseudocode for 208 project functions
6. Logic reconstruction: group the 208 functions into 9 modules by call graph + strings (startup lifecycle/config/store/report/claude/cursor/pricing/netx/frontend interface); runtime behaviour triangulated with "time constants + string constants + call chain" (e.g. 5h=18e12 ns block, 20s timeout, 1.5s retry)
7. Byte-level review of key chains: wrote `probe_func.py` single-function probes (header constants / error text / lengths all locked), e.g. `User-Agent: token-meter/1.0` (len=15 confirmed by `mov [rax+8],0xf`)
8. Data model: extracted 5 business table DDLs from the `CREATE TABLE` strings (entries/raw_lines/sessions/files/kv) + indexes; confirmed incremental scanning (files.offset watermark), idempotent upsert, WAL pragma
9. Delivery: mermaid architecture diagram + pseudocode for 30+ key functions (VA/line numbers traceable) + full report; case-review `--strict --verify-hashes` → **0 error / 0 warning PASS**

## Evidence chain summary (sanitized)
| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-001 | n/a | observed | command | `sha256sum <target>.exe` + BuildInfo extraction | F-001 |
| E-002 | n/a | validated | script | `python scripts/pclntab_parse.py <exe>` (magic scan) | F-002 |
| E-003 | n/a | validated | script | `python scripts/pclntab_find_ftab.py <exe>` (structural-validation brute force) | F-002 |

## Finding / Path summary
- top_finding: For a new-version stripped Go PE where GoReSym fails, "magic scan + functab structural-validation brute force + capstone call-rel32 back-lookup" fully recovers function names; combined with exact string-length pairing (LEA+mov len), header constants and error text can be recovered to the byte level
- path_type: solve
- path_one_liner: magic-locate pclntab → brute-force locate functab → full disassembly + string merging → group into modules by call graph → byte-level verification with single-function probes → deliver architecture diagram/pseudocode/report

## Pitfall log

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| GoReSym `failed to locate pclntab` | Tool lacks compatibility with the new Go (1.24.x) layout | Self-built Python parser (magic 0xFFFFFFF1 scan + header field parsing) | 1h |
| functab not at pclntab+72 | That region is zero-filled; the layout after the header differs from the assumption | Enumerate candidate offsets + double validation ("entryoff monotonic + funcoff resolves to known function names") to brute-force locate | 0.5h |
| Temp script used a flat `va-0x400000+0x1c00` mapping and every string came out garbled | Only valid for .text; fails across sections (.rdata/.data) | Always go through pefile section mapping (va_to_off) | 0.3h |
| `probe_func.py` truncated FetchLimits to 0x400 bytes | Assumed jsonl had off/size fields (actually only va/entry_off/name) | Binary search on sorted VAs for the next function entry; the delta is the function size | 0.3h |
| Bash pipeline output containing CJK got flagged `[Binary output]` | Terminal encoding (GBK) issue | Always write to a file and read with the Read tool; never pipe directly | 0.2h |
| 9 evidence records mistakenly written into the same E-001.md | Did not follow the "one record per file + title matches filename" contract | Split into independent files E-001..E-009 (the review_case contract is already emphasized in the template, but still needs care) | 0.3h |
| String extraction was flooded with standard-library noise | Go stores all constants in one place | Use only [E]-class strings from "function-adjacent window + exact length match" for conclusions | 0.5h |

## Toolchain findings
- **GoReSym v1.7.1**: fails to locate pclntab on the Go 1.24.4 + `-trimpath -s -w` sample → this scenario requires manual parsing
- **capstone** (Python): x86-64 disassembly is stable; resolving a `call rel32` target VA back through the function table names every call (including inline offsets)
- **pefile**: section mapping (VA→file offset) is the prerequisite for string/data parsing
- The self-built trio is reusable: pclntab parsing / functab brute-force location / function-level disassembly + string merging (see the script patterns below)

## Key code/commands

```
# 1) Locate pclntab: scan for magic 0xFFFFFFF1 (little-endian bytes F1 FF FF FF)
#    Parse pcHeader: magic, pad, minLC, ptrSize, nfunc, nfiles, textStart, funcnameOff, cuOff, filetabOff, pctabOff, pclnOff
python scripts/pclntab_parse.py <target>.exe

# 2) functab brute-force location: read the {entryoff u32, funcoff u32} array at candidate offsets
#    Validation: entryoff strictly increasing; funcoff points into the funcnameOff region and funcnameOff can decode the "runtime." prefix
python scripts/pclntab_find_ftab.py <target>.exe

# 3) Full disassembly + string merging ([E] LEA+len exact pairing / [V] descriptor / [R] raw window)
python scripts/disasm_funcs.py <target>.exe evidence/funcs_all.jsonl evidence/pseudocode_raw2.txt

# 4) Single-function byte-level probe (header constants / error text / immediate lengths)
python scripts/probe_func.py <target>.exe evidence/funcs_all.jsonl "<pkg>.<Func>" out.txt

# 5) Consistency review (Evidence/workitem/timeline/report four-way cross-linking)
python skills/case-review/scripts/review_case.py work/<case> --verify-hashes --strict
```

## Suggestions for this package
- `seed-002_go-malware-stripped` could add the branch "manual pclntab/functab recovery after GoReSym fails", including the functab structural-validation brute-force idea
- In tool-index, GoReSym SHOULD be annotated with its known version limitation (1.7.1 gives `failed to locate pclntab` on some Go ≥1.24 samples)
- Could add reusable script entries: `pclntab_parse.py` / `pclntab_find_ftab.py` / `disasm_funcs.py` (proven in this case)
- The evidence-record contract "one file per record, title = filename" is very useful but easy to trip over (the template already hints at it; consider putting a fix example directly in the case-review error message)

## Reusable patterns/script fragments
- **Three-step full symbol recovery for stripped Go PE**: magic scan → (if +72 fails) functab structural-validation brute force → call rel32 back-lookup naming
- **Byte-level string recovery**: Go string constants have `MOV reg, len` with an immediate right after the LEA instruction → exact (pointer,length) pairing; an order of magnitude more trustworthy than raw window scanning
- **Runtime-constant triangulation**: `time` constants (ns bignum) + string constants + call graph cross-checked; even without dynamic execution, behaviour parameters (timeout/retry/block size) can be recovered with high confidence
- **Windows credential-chain recognition**: `Local State → os_crypt.encrypted_key → base64 → DPAPI → AES-GCM("v10")` is the generic Chromium-app fingerprint; importing `CryptUnprotectData` alone lets you predict it

## Evolution actions
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill docs
- [x] Added a pitfalls entry (the pitfall table in this file)
- [ ] No update needed

## Environment information
- OS: Windows 10.0.26300 (x64, Git Bash)
- Tool versions: GoReSym v1.7.1 (dropped), capstone(pip), pefile, Python3
- Target platform/version: PE32+ x86-64, Go 1.24.4, Wails v2.11.0, strip+trimpath

## Sanitization requirements
Handled per anonymization.md: no real username paths, no token/credential values, no private domains; the target is referred to as `{target_app}`.

---
<!-- [evolution stats] Projects completed by this package to date: 22 | New patterns this time: 4 | Toolchain issues fixed this time: 0 -->
<!-- [community contribution] After completion, ask the user whether to PR to the main repo. Process in CONTRIBUTE-BACK.md -->
