# 2026-08-06 Self-keyed mask rotation/XOR packing of a Cortex-M virtual-disk upgrade firmware

## Scenario classification

Binary / Firmware reverse engineering

## Target overview

Analyzed a Cortex-M debug-tool upgrade package, identified its custom packing algorithm, and distinguished the application image inside the upgrade package from the USB Mass Storage bootloader resident on the device.

## Scope summary (redacted)

- auth_basis: own_system
- network_profile: authorized_target_only (actually a local offline sample)
- asset_types: [firmware_container, cortex_m_application, usb_msc_updater]

## Roles

- lead_role: lead
- specialists: [cre, cce, doc]

## Complete execution chain

1. Ran length, entropy, tail periodicity, and block statistics on the original package, and found the file size is an integer multiple of 1 KiB with a 7-byte period at the tail.
2. Starting from the Cortex-M vector table constraints, enumerated single-byte rotation/XOR relationships and recovered the first block first.
3. Found that each 1 KiB block resets the rotation phase, and the ciphertext byte at the block start can serve directly as that block's XOR mask.
4. Decoded each block with `P[i] = ROR8(C[i], (3*i) mod 7) XOR C[0]` and rebuilt the original package byte by byte with the inverse transform.
5. Cross-verified with a second official firmware from the same family: the same format yielded a valid vector table, version strings, and readable code; all block-start plaintext bytes were zero.
6. Derived the application base address from the vector target address and file offset, confirming the upgrade package does not include the preceding bootloader.
7. Combined with the official "enter bootloader / emulate USB drive" instructions to reconstruct the external flow of copying MSC files into Flash for writing, and marked the bootloader's internal details as inferred.
8. Tested common CRC, STM32 hardware CRC, Adler, and additive sums against the trailing 32-bit field; none matched, so it was retained as an unresolved integrity field.

## Evidence chain summary (redacted)

| E-id | source_type | Reusable command pattern | Related Finding |
|---|---|---|---|
| E-001 | local_binary | block entropy, periodic tail, vector constraints | F-001 |
| E-002 | derived_algorithm | block-start mask + ROR/XOR + round-trip | F-001 |
| E-003 | static_analysis | vectors, strings, Thumb disassembly | F-002 |

## Finding / Path summary

- top_finding: some high-entropy firmware packages are merely self-keyed mask ROR/XOR obfuscation reset every 1 KiB and should not be classified early as standard encryption.
- path_type: solve/callflow
- path_one_liner: period and block structure → vector table crib → first block recovery → block-boundary reset → second-firmware cross-validation → application/bootloader boundary → MSC upgrade external flow.

## Pitfalls

| Problem | Cause | Solution | Time spent |
|---|---|---|---|
| First used each block's "most common byte after de-rotation" as the mask, but a few blocks were still garbled | The most common plaintext byte in text-dense blocks is not necessarily zero | Compared the block-start-byte model; garbling disappeared and reproduced on the second firmware | medium |
| A single whole-file XOR/rotation only worked at the beginning | The rotation phase and mask reset every 1 KiB | Explicitly split into `0x400` blocks | low |
| IDA and radare2 failed to start | No IDA path on this machine and the r2 bootstrap installer was abnormal | Used Python + Capstone to verify the Cortex-M entry | medium |
| Assumed the tail was a standard CRC32 on seeing `firmware_crc32` | The string is a metadata key and cannot prove the package-tail parameters or coverage | Systematically ruled out common families, then kept it unknown without forcing a name | low |

## Toolchain findings

- Python is well suited to bitwise transform enumeration, round-trips, and cross-sample invariant verification.
- Capstone is enough to verify Cortex-M vector entries and local control flow when IDA/Ghidra/radare2 are unavailable.
- String recovery quality is a strong signal for comparing candidate mask models, but it MUST be combined with absolute pointers and disassembly, to avoid judging by "looks readable" alone.

## Key algorithm

```text
block_size = 0x400
mask = packed_block[0]
rotation(i) = (3 * i) mod 7
plain[i] = ROR8(packed[i], rotation(i)) XOR mask
```

The inverse transform uses `ROL8`; the verification standard is that the encoded result matches the original package byte for byte.

## Improvement suggestions for this package

- Add a "does the block boundary reset the period" check to the container identification stage of firmware-pentest.
- When a heuristic zero-byte crib fails on a few blocks, prefer testing self-describing masks at the block start/end.
- When the "upgrade package contains only the application", the report MUST label the bootloader's internal behavior separately from protocol-layer mandatory behavior.

## Reusable patterns

1. First check whether the period resets at common Flash/transport block sizes (256, 512, 1024, 2048, 4096).
2. Use the Cortex-M SRAM stack pointer and Thumb Reset Vector as strong cribs.
3. Run three verifications for each candidate model: full-file round-trip, reproduction on a second sample, and consistent absolute address references.
4. When the trailing field does not match common checksums, do not take variable names or strings as algorithm evidence.

## Evolution actions

- [x] Added a field-journal record
- [x] Updated the field-journal index
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation

## Environment information

- OS: Windows
- Tool versions: Python 3.12, Capstone 5.0.6
- Target platform/version: Cortex-M3 / F1-compatible MCU, application-region firmware

## Redaction check

- [x] No real domain, IP, credentials, token, or PII
- [x] No local absolute paths
- [x] No sample file body or sample hashes
- [x] Vendor, product, and version information generalized