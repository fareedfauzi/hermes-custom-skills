# [Seed] ELF Self-Extracting Loader Reverse Engineering

## Scenario category
Binary analysis

## Objective overview
Analyze an ARM64 ELF self-extracting loader disguised as a .sh script, and reconstruct its decompression algorithm and payload injection flow.

## Full execution chain

1. The `file` command confirms the real type (ELF, not a shell script)
2. `readelf -l` to view the program headers → discover that the 3rd PHDR is deliberately corrupted (0x0a padding)
3. `rabin2 -I` to obtain the architecture (AArch64), entry point, and compiler information
4. Load in IDA/Ghidra → start analysis from the entry point
5. Identify the LZSS decompression loop (bit-stream operations + sliding-window copy-back)
6. Identify the mmap → decompress → mprotect → jump injection flow
7. Rewrite the decompressor in Python and dump the payload
8. Analyze the payload content (it contains a /proc/self/exe reference, indicating a process injector)

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| readelf errors out and cannot parse | the 3rd PHDR is deliberately padded with 0x0a | ignore the corrupted PHDR and only look at the first 2 LOAD segments | 10min |
| IDA decompilation output is unreadable | ARM64 is dense with bit operations; Hex-Rays does not optimize well | switch to the disassembly view and analyze manually | 30min |
| Python decompressor implementation produces wrong output | the pop_bit refill path returns the wrong value (adcs vs adds) | carefully compare against the assembly: on refill the returned value is bit31 of the newly loaded word | 2h |
| Unsure of the payload entry offset | the meaning of the entry_offset field in the data table is unclear | trace the loader function's `br mmap_base + 0x14` and confirm the entry is at +0x14 | 20min |

## Toolchain findings

- The `file` command is the first step; never trust the file extension
- `rabin2 -I` is more tolerant than `readelf` (it can handle corrupted PHDRs)
- For ARM64 code dense with bit operations, a decompiler is not as useful as reading the assembly directly
- The Python struct module + a hand-written decompressor is the standard method for analyzing custom compression

## Key code/commands

```bash
# Confirm the file type
file LinYuDriverLoader4.9.sh
# ELF 64-bit LSB executable, ARM aarch64

# View the program headers
readelf -l binary 2>/dev/null | head -20

# Extract the compressed data
dd if=binary bs=1 skip=$((0xa6a24)) count=1981 of=compressed.bin

# Compute the file offset
# vaddr 0x3d66bc → file_offset = 0x3d66bc - 0x330000 = 0xa66bc
```

```python
# LZSS decompressor core (simplified)
def decompress(data):
    shift_reg = 0x80000000
    # ... bit-stream reading + literal/match branches
```

## Improvement suggestions for this package

- `elf-analysis.md` should add more signatures for "custom compression algorithm identification"
- The ARM64 syscall table should include explanations of cache maintenance instructions (dc cvau / ic ivau)
- Recommend adding a general methodology for "how to rewrite an assembly algorithm in Python"

## Reusable patterns/script snippets

**Standard pattern for identifying a self-extracting ELF**:
```text
entry point → small amount of initialization → call the decompression function → mmap(RW) → decompress into the mmap region → mprotect(RX) → jump
```

**General pattern for ARM64 bit-stream reading**:
```text
lsl w4, w4, #1    # shift left (move the MSB into carry)
cbz w4, refill    # if the register is exhausted, load a new 32-bit word from input
```

## Evolution actions
- [x] Updated the sub-skill documentation (elf-analysis.md has been added)
- [ ] No need to update the routing matrix
- [ ] No need to update bootstrap-manifest

## Environment info
- OS: Linux/Android ARM64 target
- Tool versions: IDA Pro / Ghidra + radare2
- Target platform: Android ARM64 (AArch64)

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real target.

---
<!-- [Community contribution] Seed data, no PR required -->
