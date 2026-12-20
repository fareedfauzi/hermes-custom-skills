# 2026-09-20 iJiami packer dyncryptor RC4 variant + zlib decryption chain recovery

## Scenario classification

APK reverse engineering (recovery of a commercial packer's custom decryption chain)

## Goal overview

Perform offline static reverse engineering on a client-authorized BaZi chart Android APK ({target_package}, sha256 {sample_sha256}): determine whether the Java business layer is recoverable, recover the packer's custom decryption pipeline, and collect the UI contract for the authorized party's native rebuild. Fully offline, single sample, no production contact.

## Scope summary (redacted)

- auth_basis: client-authorized sample + authorized rebuild context, offline static analysis only
- network_profile: offline
- asset_types: [Android APK (~89 MB), native .so (arm32/x64), DEX overlay encrypted region, encrypted blobs, asset dataset]

## Roles

- lead_role: lead (case management, evidence registration, report wrap-up)
- specialists: [cre (static reverse engineering), doc (closeout documentation)]

## Full execution chain

1. case-init + scope (offline / anonymize / low), set the three goals and red lines.
2. apktool baseline decode (E-001): Application=`s.h.e.l.l.S`, 124 activities, no business Java; libjgdtc / libijmDataEncryption{,_x64}.so → preliminary packer identification.
3. Take over the iJiami metadata blobs left from the first round (E-002, 208 B marker prefix).
4. x64 loader r2 recon (E-003/E-004/E-007): stripped PIE, NX partial-RELRO, zlib/dlopen imports, no network imports; 6-byte indirect thunk `fcn.00002de0: jmp qword [0x3ff48]` → VMP signs (F-004 candidate).
5. On-device UI collection (E-016): dumpLayout pins down the launch Activity and root-node contract.
6. arm32 chain (E-005/E-006/E-012): overlay magic xrefs locate JNI chain fcn.00012e60 → KSA fcn.00012788 → PRGA fcn.00012834; identify a computed-jump opcode-dispatch interpreter (VMP-style).
7. Manual overlay parsing (E-008): after stub_end 0x3a70 there is a 21,499,724 B overlay, 3 records (r1 2,420,690 B @0x4020 entropy 7.999927; r2 19,037,852 B; r3 39,708 B), magic `71680001`, shared prefix `632337b8`.
8. **Full dyncryptor decryption (E-009/E-010/E-011)**: RC4 variant KSA (i=3, j=5, i+=2, j+=state[i]+1) + KEY {key_hex} + zlib to EOF; arm32 678,676 B → 1,260,533 B, x64 926,149 B → 2,257,585 B, independently verified on both architectures (F-003 validated/high).
9. Dead end #1: assets/bttets (698 files) initially judged to be an algorithm dataset; after full-hash fingerprint triage all are confirmed to be 1-byte 0x20 placeholders (E-013) → conclusion that the Java layer is unrecoverable (F-002 / F-005).
10. Dead end #2: unidbg dynamic confirmation (E-017) captured 0 bytes and its timestamp predates the source mtime → honestly recorded as INCOMPLETE (F-007 candidate/low); the static conclusion is self-sufficient.
11. Wrap-up: 17 evidence items immutably registered (append-evidence.ps1), 7 findings + 2 paths, timeline 10 entries, a 5-section English report, and this journal.

## Evidence chain summary (redacted)

| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|---|---|---|---|---|---|
| E-009 | info | observed | command | self-written unpacking script applies RC4-variant decryption + zlib to EOF on the blob; output sha256 recorded | F-003 |
| E-011 | info | observed | command | after r2 `-A`, `pdf @ KSA function` extracts the stepping (i+=2 / j+=state[i]+1 / initial values 3,5) | F-003 |
| E-013 | info | observed | command | full sha256/crc32 histogram to identify placeholder datasets (698 × same hash → 0x20 placeholder) | F-005 |

> Contract alignment: all 17 evidence items are immutably registered via `append-evidence.ps1` (severity=info / status=observed / source_type=command; substantive severity is carried by the findings); this table lists only the 3 most critical items of the decryption chain, see the case's `evidence/INDEX.md` for the full set.

## Finding / Path summary

- top_finding: F-003 — dyncryptor pipeline (RC4 variant KSA/PRGA + zlib) fully recovered, validated / high
- path_type: solve
- path_one_liner: manual overlay parsing locates the encrypted blob → statically read the KSA variant stepping and KEY → self-written script reproduces the dual-architecture decryption offline (P-002)

## Pitfall log

| Problem | Cause | Solution | Time |
|---|---|---|---|
| bttets misjudged as a BaZi algorithm dataset | all 698 files are same-size 1-byte 0x20 placeholders; single-file sampling is unreliable | full sha256/crc32 histogram + comparison of the complete payload_hex set; placeholder confirmed | ~0.5h |
| unidbg captures 0 bytes | the capture timestamp predates the harness source mtime; the run aborted without producing observable output | honestly record INCOMPLETE (F-007), do not block the static conclusion; lesson: a capture file must be verified non-empty and mtime-checked before it is trusted | ~1h |
| apktool stops before the iJiami overlay and cannot continue | the custom overlay layout is not a standard zip/dex structure | self-written parsing script splits it manually by magic + record headers (offset/size) | ~1h |

## Toolchain findings

- radare2 6.2.2 is stable on an 89 MB APK + 21 MB overlay; `recon.ps1` batch output can be filed directly as evidence.
- apktool does not parse the iJiami overlay: baseline decoding (manifest/res) is still valid, but the encrypted region must be handled manually.
- `append-evidence.ps1` immutable registration + `review_case.py` contract validation makes the evidence chain machine-auditable, and is worth keeping.
- unidbg's default filesystem resolution for the iJiami packer tends to fail silently — no output ≠ success.

## Key code/commands

(identification characteristics, illustrative and not runnable; see case evidence E-008..E-011 and the report for the authoritative implementation)

```python
# iJiami dyncryptor RC4 variant identification characteristics (arm32 KSA fcn.00012788, x64 isomorphic)
i, j = 3, 5                          # non-standard initial values (textbook RC4 uses 0, 0)
while i < 256:
    j = (j + state[i] + 1) & 0xFF    # non-standard stepping (textbook RC4 uses j + state[i])
    i += 2                           # non-standard stride
    state[i], state[j] = state[j], state[i]
# KEY is a 10-byte hardcoded {key_hex}
# keystream is then zlib-decompressed to EOF
# dual-architecture verification: arm32 blob@0x44514 678,676 B → 1,260,533 B; x64 blob@0x343b0 926,149 B → 2,257,585 B
```

## Improvement suggestions for this package

1. `append-evidence.ps1` should validate an evidence-relative path prefix on repro_command (in this case the repro for E-003..E-006 lacks the `evidence\` prefix, and after immutable registration it cannot be fixed).
2. For unidbg / dynamic-class tools, add a "mandatory capture-validity check" to pitfalls: output non-empty + capture mtime later than the source mtime.
3. The workitems coverage statement should use neutral wording (e.g. "Report via docs-generator" → "Report authored per closeout contract"), to avoid checkbox items contradicting the facts.

## Reusable patterns/script snippets

1. **Manual packer overlay parsing pattern**: when apktool stops at the encrypted region, read the end offset of the DEX stub (stub_end) → scan for magic → split by record headers (offset/size) → confirm encryption via entropy. In this case stub_end=0x3a70, magic=0x71680001.
2. **RC4 variant identification signal**: KSA/PRGA containing i+=2, j+=state[i]+1, initial values i=3/j=5 means a variant — rewrite according to the actual instructions, do not apply the textbook implementation.
3. **Placeholder dataset hash-fingerprint triage**: for large numbers of small files, first build a full sha256 histogram; same hash × N means placeholder, saving per-file manual analysis.

## Evolution actions

- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation
- [ ] Added pitfalls entries
- [x] No update needed

## Environment information

- OS: Windows + PowerShell 5.1
- Tool versions: radare2 6.2.2 (commit ad27058…), apktool, Python 3 (self-written parsing/unpacking scripts), unidbg (tentative use)
- Target platform/version: Android APK; iJiami (Aijiami) commercial packer; UI collection on a real Android device (API 26)

## Redaction requirements

This file has been redacted per [`anonymization.md`](anonymization.md):

- Placeholders: {target_package} / {sample_sha256} / {key_hex}
- Excluded: device model/serial number, real package name/bundleName, the complete KEY, plaintext blob sha256 values, any real user data
- Retained: tool names + versions, function names/offsets, magic/structural characteristics, pattern-level conclusions (public technical information)

## Index synchronization

- [x] Added an entry under "By scenario classification → APK / Android reverse engineering"
- [x] Added the "Android packer custom decryption chain" subsection under "High-frequency success patterns"
- [x] Added the "iJiami (Aijiami) packed APK" subsection under "Entity inverted index"
- [x] Updated "Cumulative statistics" (real projects 22 / total entries 39 / last updated 2026-09-20)

---

<!-- [Evolution stats] Cumulative items completed in this package: 22 | New patterns this time: 1 | Toolchain issues fixed this time: 0 -->
