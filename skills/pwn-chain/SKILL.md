---
name: pwn-chain
description: |
  End-to-end engineering methodology from reverse engineering to a working exploit.
  When to use: you have the binary + vulnerability point + target environment, and need to write an exploit that reliably lands (not a script that only reproduces locally and crashes on the remote).
  Covers three major directions: stack overflow / heap exploitation / kernel pwn. Emphasizes the engineering gap between "works locally on CTF → reliably lands on the real remote": libc version mismatch, heap spray timing, SMEP/SMAP/KASLR, stack alignment, remote buffering.
  Core toolchain: pwntools + GEF/pwndbg + ROPgadget/Ropper + one_gadget + libc-database + qemu-system kernel debugging.
  Trigger keywords: pwn, stack overflow, heap overflow, ROP, ret2libc, ret2csu, one_gadget, libc-database, heap exploitation, tcache, fastbin, unsorted bin, kernel pwn, kROP, SMEP, SMAP, KASLR, modprobe_path, pwntools, GEF, pwndbg.
---

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-reverse.md` — confirm that this skill's operations are authorized routine operations
2. `NOW`: Confirm whether the current task falls within this skill's scope
3. `NEXT`: Read `../tool-index.md`, verify tool availability and actual paths
4. `NEXT`: When tools are missing, call bootstrap; do not guess paths
5. `ACT`: Enter the first step of the "Workflow" and execute it; do not stop at the confirmation stage

# From Vulnerability Point to Working Exploit (Pwn Chain)

## Scope

Use this skill when the task falls into one of the following scenarios:

1. **Have the binary + a known vulnerability point** — static analysis / audit / fuzzing has already found an overflow/UAF/double free, and you need to go from triggering it to getting a shell
2. **The CTF challenge works locally but not remotely** — differences in the remote environment break the script, and you need to stabilize it
3. **Binary exploitation of a real target** — in SRC / red team scenarios, a memory corruption vulnerability has been identified and you need to build RCE
4. **Linux kernel driver ioctl bug** — triggered from user mode, with the goal of privilege escalation to root

**Prerequisites**: you already know "where it blows up". This skill is not responsible for finding vulnerabilities (that is fuzzing / auditing); it is only responsible for "writing an exploit from the vulnerability point".

### Division of labor with other skills

| Scenario | What to use |
|------|--------|
| Identifying custom VM / anti-debug / complex obfuscation | `reverse-engineering/` |
| Opening a binary from scratch for static analysis | `ida-reverse/` or `radare2/` |
| **Have a vulnerability point, write an exploit to land remotely** | **This skill** |
| Integrating the shell obtained from pwn into a complete attack chain | `attack-chain/` (downstream) |

`reverse-engineering/` focuses on "understanding what the program is doing" (pattern recognition, protocol recovery, solving strange mechanisms in CTF challenges); this skill focuses on "turning an already understood vulnerability into an executable attack". The two are often used together, but the division of labor is clear.

## Core Workflow

```text
Step 1: Confirm vulnerability type + protection mechanisms
   ├─ checksec ./vuln (NX / Canary / PIE / RELRO / Fortify)
   ├─ file ./vuln  + readelf -d ./vuln
   ├─ Vulnerability classification: stack overflow / format string / heap (UAF/DF/OF) / integer / race / kernel
   └─ → decide which references/ to follow

Step 2: Choose the exploitation strategy
   ├─ NX off + no ASLR → direct shellcode
   ├─ NX on + libc provided → ret2libc / one_gadget
   ├─ NX on + no libc → leak, then reverse-lookup with libc-database
   ├─ Heap → pick the technique for the glibc version (tcache/fastbin/unsorted/large)
   └─ Kernel → commit_creds / modprobe_path / core_pattern

Step 3: Prepare libc + gadgets
   ├─ libc-database: ./find puts 0x6f0
   ├─ ROPgadget --binary ./libc.so.6 --only "pop|ret"
   ├─ one_gadget ./libc.so.6
   └─ Compute base: leak_addr - libc.sym['puts']

Step 4: Write the pwntools template (local process)
   ├─ context.binary = ELF('./vuln')
   ├─ p = process('./vuln')  /  p = gdb.debug('./vuln','b *main+xx')
   ├─ payload = cyclic(N) + p64(ret) + ...
   └─ p.interactive()

Step 5: Works locally
   ├─ Repeatedly attach + inspect registers + tweak offsets
   ├─ Use vmmap / heap / bins / telescope from pwndbg/GEF
   └─ Once it works, switch to remote()

Step 6: Stabilize for remote
   ├─ libc offset: use the leak to look it up in libc-database; do not guess
   ├─ Stack alignment: 16-byte misalignment → movaps crashes → add one ret gadget
   ├─ Remote network latency → recvuntil precise anchor strings, no vague sleep
   ├─ Remote buffering: sendlineafter is more reliable than sendline
   ├─ Heap spray success rate: increase spray count + keep padding chunks to prevent consolidation
   └─ Run repeatedly: write a while True to verify success rate ≥ 95%
```

## Typical scenarios

### Scenario 1: Remote 64-bit binary (NX+PIE+canary, libc provided)

```text
Given: ./vuln (64-bit ELF, NX, PIE, canary) + ./libc.so.6 + nc host port
Vulnerability: read(buf, 0x200) but buf is only 0x40 bytes → stack overflow
Protections: canary blocks it, PIE randomizes .text

Strategy:
1. Leak the canary first (stack / format string / partial read)
2. Then leak a libc function address (puts@got)
3. Compute the libc base with libc.address = leaked - libc.sym['puts']
4. Use one_gadget ./libc.so.6 to pick a magic gadget whose constraints can be satisfied
5. payload = padding + canary + saved_rbp + (pop_rdi + bin_sh + system) or one_gadget directly
6. Add a ret gadget to fix stack alignment (critical!)
```

For the full template see `references/stack-pwn.md`.

### Scenario 2: Linux kernel driver ioctl out-of-bounds write → root

```text
Given: vmlinux + bzImage + initramfs.cpio.gz + custom vuln.ko
Vulnerability: in ioctl(0x1337, ptr), copy_from_user length is controllable → kernel heap overflow (kmalloc-64 slab)
Protections: SMEP, SMAP, KASLR, KPTI

Strategy:
1. Modify the init script to get a root shell (CTF) or leak the KASLR base first and then continue (real target)
2. Leak the kernel base via /proc/kallsyms (may be restricted) or an uninitialized heap spray
3. Spray tty_struct / msg_msg / pipe_buffer into the kmalloc-64 slab
4. Overwrite the vtable pointer to point to user mode → not possible (SMEP), so use stack pivot + kernel ROP instead
5. ROP chain: prepare_kernel_cred(0) → commit_creds → swapgs+iretq → user-mode execve("/bin/sh")
6. Or simpler: overwrite modprobe_path to "/tmp/x", write a /tmp/x, then trigger modprobe
```

For the full template see `references/kernel-pwn.md`.

## On-Demand Bootstrap

### Tool dependencies

| Tool | Purpose | Installation |
|------|------|---------|
| pwntools | exploit development framework | `pip install pwntools` |
| GEF | gdb enhancement (recommended for kernel + user mode) | `git clone https://github.com/bata24/gef` (actively maintained fork) |
| pwndbg | gdb enhancement (best heap debugging experience) | `git clone https://github.com/pwndbg/pwndbg && ./setup.sh` |
| ROPgadget | gadget search | `pip install ropgadget` |
| Ropper | gadget search (alternative, supports more architectures) | `pip install ropper` |
| one_gadget | libc magic gadget lookup | `gem install one_gadget` (requires ruby) |
| libc-database | libc fingerprint reverse lookup | `git clone https://github.com/niklasb/libc-database && ./get` |
| qemu-system-x86_64 | kernel challenge debugging | `apt install qemu-system-x86` |
| binwalk / cpio | initramfs unpacking | `apt install binwalk cpio` |
| patchelf | switching libc versions | `apt install patchelf` |

### Bootstrap check script

```bash
# One-shot check + install of core tools
for t in pwntools ropgadget ropper; do
  pip show $t >/dev/null 2>&1 || pip install $t
done

command -v one_gadget >/dev/null || gem install one_gadget

[ -d ~/tools/libc-database ] || git clone https://github.com/niklasb/libc-database ~/tools/libc-database
[ -d ~/tools/libc-database/db ] || (cd ~/tools/libc-database && ./get ubuntu debian)

[ -d ~/tools/pwndbg ] || (git clone https://github.com/pwndbg/pwndbg ~/tools/pwndbg && cd ~/tools/pwndbg && ./setup.sh)
```

### After automatic installation of the same tool fails twice

Stop retrying; output structured manual installation steps (pip index / gem source / git domestic mirror / apt source) for the user to confirm.

## Routing Context

**Upstream entry**: `skills/SKILL.md` (master control), `routing.md`
**Trigger condition**: a binary + an identified vulnerability point, and an exploit needs to be written

**Upstream skills (use them first, then return to this skill)**:
- Still do not understand what the binary does → `reverse-engineering/`
- Need detailed static analysis → `ida-reverse/`
- Quick reconnaissance to confirm architecture/protections → `radare2/`

**Downstream skills (after getting a shell)**:
- Integrate into a complete attack chain (lateral movement, privilege escalation, persistence) → `attack-chain/`

**Submodule navigation**:
- Stack exploitation (ret2libc / ret2csu / one_gadget / stack alignment) → `references/stack-pwn.md`
- Heap exploitation (tcache / fastbin / unsorted / large bin / FILE struct) → `references/heap-pwn.md`
- Kernel pwn (kROP / SMEP-SMAP bypass / KASLR leak / modprobe_path) → `references/kernel-pwn.md`

## Notes

- **Do not call it done just because it works locally** — the local libc / ASLR / network environment differ from the remote, so you MUST run it 20+ times consecutively in remote mode to verify stability
- **The libc version must be confirmed** — use the leak + libc-database reverse lookup; do not assume it is the Ubuntu 22.04 default libc
- **Stack alignment is a common 64-bit pitfall** — `movaps xmm0, [rsp]` segfaults when rsp is not 16-byte aligned; add an empty `ret` gadget to fix it
- **Heap exploitation is extremely sensitive to glibc version** — tcache was introduced in 2.27, safe-linking in 2.32, and hooks were removed in 2.34; the exploitation path differs for each version
- **For kernel pwn you must first confirm the cpu flags** — whether qemu's boot arguments include +smep +smap +pku directly determines how the ROP chain is written
- **One KASLR leak is enough** — once you have one kernel address, all other addresses are computed by offset; do not leak repeatedly

## Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step of the workflow (rather than just reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (command/script/screenshot/report)?
- [ ] Did I complete and write back the Checklist items required by RULES?
