# OLLVM Deobfuscation / Obfuscator-LLVM Deobfuscation

> An OLLVM deobfuscation workflow for APK .so, ELF binaries, and control-flow flattening scenarios.
> Tool and variant information is based on a 2026 survey of active community projects, not on training memory.
> Applies to: Android NDK hardening, CTF reverse engineering, packed .so analysis, and competing with commercial obfuscators.

---

## 0. Quick Decision: Which Tool Should I Use?

Based on your environment and your assessment of the target's obfuscation type, pick directly from this table:

| Your situation | First choice | Alternative | Notes |
|---------|---------|------|------|
| Have IDA Pro 7.5-7.7 + Hex-Rays, want one-click unflattening | **obpo-plugin** | d810-ng | obpo uses microcode + data flow + concolic execution, the strongest results, but it is a cloud plugin (requires network, core is closed source) |
| Have IDA Pro (any recent version), want a local all-in-one deobfuscator | **d810-ng** | D-810 original | Local, open source, integrates Z3, supports many OLLVM/Tigress/Hodur/Approov variants |
| Have Binary Ninja | **ollvm-breaker** | — | Built for real-world Android .so (libvdog and other hardened samples) |
| No IDA/BN, pure scripting, x86/x64 target | **ollvm-unflattener** (Miasm) | angr deflat | Miasm-based symbolic execution, BFS multi-layer handling |
| No IDA/BN, pure scripting, x86/x64 target | **ollvm-unflattener** (Miasm) | angr deflat | Miasm-based symbolic execution, BFS multi-layer handling |
| Pure Python symbolic execution, CTF scenario | **angr** Deobfuscator | Triton | No GUI dependency, scriptable |
| Target is an ARM64 .so, no IDA | **deollvm** (Unicorn) | angr | Unicorn-based ARM64 deflat |
| Encounter BR obfuscation (indirect branches) | **DeObfBR** | Set the data segment read-only | Goron/Arkari-style BR obfuscation can be countered simply by making the data segment read-only |
| Encounter Tigress obfuscation | d810-ng `UnflattenerSwitchCase`/`UnflattenerTigressIndirect` | — | d810-ng has built-in Tigress-specific unflatteners |

> **Core recommendation:** Prefer **d810-ng** (local, actively maintained, broad variant coverage). When a cloud service is available, **obpo-plugin** gives the best results. If both fail, fall back to **angr/Miasm** symbolic execution for custom handling.

---

## 1. The Modern OLLVM Variant Ecosystem (2026 Community Survey)

OLLVM has long been more than that original 2017 repository. Below are the currently active obfuscator forks; **before deobfuscating you MUST first determine which variant the target is**, because the countermeasures differ greatly between variants:

### 1.1 Obfuscator Fork Lineage

| Variant | Base LLVM | New features compared to original OLLVM | Key countermeasures |
|------|----------|----------------------|---------|
| **Obfuscator** (original) | 3.3~4.0 | sub + bcf + fla (the three basic passes) | Standard tools can all handle it |
| **Hikari** | 6~8 | Anti Class Dump, Function Call Obfuscate, Function Wrapper, Indirect Branching, Split BB, String Encryption | Need to decrypt strings first + fix indirect jumps |
| **Hikari-LLVM15** | 15~19 | + Anti Debugging, Anti Hook, Constant Encryption | Now closed source; Constant Encryption increases static analysis difficulty |
| **goron** | 7~10 | Indirect Branch/Call/GlobalVariable | ⚠️ Goron-style indirect obfuscation can be countered simply by "setting the data segment read-only" |
| **Arkari** (komimoe/Hikari) | 14~latest | Based on goron, actively maintained | Same as goron; read-only data segment partially counters it |
| **Pluto** | 14 | MBA Obfuscation, Random CF, Split BB, **Trap Angr** (specifically traps angr) | ⚠️ The Trap Angr pass makes angr symbolic execution fail; you need another tool or to bypass the traps |
| **Polaris** (formerly Pluto) | 16 | Alias Access, Indirect Branch/Call, String Encryption, Merge Function, Linear MBA, Dirty Bytes Insertion, Function Splitting, Junk Insertion | Combines Hikari+Pluto, the most difficult, needs layered handling |
| **O-MVLL** | open-obfuscator | Python-driven pass manager; Anti Hooking, Arithmetic(MBA), BB Duplicate, CF Breaking, Function Outline, Indirect Branch/Call, Opaque Constants | Common in modern Android hardening, easy to customize via Python configuration |
| **amice** (Rust) | Rust implementation | Full set + VM Flatten, Instruction Virtualization, Delayed Offset Loading, Parameter Aggregation | Includes VM-ization; requires VM handler recovery rather than simple deflat |
| **VMP family** (SmallVmp/VMPilot/xVMP/VMPacker) | — | Instruction virtualization | **Not part of the OLLVM scope**; requires VM reverse engineering, see VM-specific tools |

### 1.2 Key Diagnostic Clues

- **Trap Angr** (Pluto/Polaris): if angr blows up while running, or hits path explosion, suspect the target uses the Trap Angr pass → switch to d810-ng or a Unicorn dynamic approach
- **Goron/Arkari indirect jumps**: if the dispatcher uses indirect jumps (BR x8 instead of switch), first try making the relevant data segment read-only; indirect jump targets often become statically solvable
- **Constant Encryption** (Hikari-LLVM15/Polaris/O-MVLL): constants are decrypted at runtime, so static analysis cannot see the real values → need Unicorn dynamic execution of the decryption stub
- **VM Flatten** (amice): control flow becomes a VM dispatch loop; **do not treat it as ordinary fla** — you need to identify the VM handler table first

---

## 2. OLLVM Obfuscation Type Detection

Identification characteristics of OLLVM's three core passes:

### 2.1 Control Flow Flattening (`fla`)

**IDA view characteristics:**
- The function entry first jumps to a single dispatcher block
- The main logic is split into multiple basic blocks, each ending by jumping back to the dispatcher
- The dispatcher uses a **state variable** to decide which block executes next
- A huge `switch` structure, with no logical relationship between cases

```
Original:             OLLVM flattened:
  block_A               entry -> dispatcher
  block_B                 ↓
  block_C              state_machine:
                         switch(state):
                           0 → block_A
                           1 → block_B
                           2 → block_C
```

**Variant forms (multiple dispatchers recognized by d810-ng):**
- O-LLVM: switch / if-chain + state variable
- Tigress: `m_jtbl` (switch-case) or `m_ijmp` (indirect jump, requires `goto_table_info` configuration)
- Hodur (PlugX): nested `while(1)` state machine, `jnz state, #CONST`, **no switch dispatcher**
- Approov: `while(v8 != C)`, state constants concentrated in `0xF6000–0xF6FFF`

### 2.2 Bogus Control Flow (`bcf`)

- **Unreachable fake branches** are inserted between every real branch
- Fake branches are protected by **opaque predicates** (conditions always true/false, but static analysis cannot prove it directly)
- Large amounts of dead code bloat the function size

```c
// Classic opaque predicate: x(x+1) is always even, but the compiler cannot prove it
if (x * (x + 1) % 2 == 0) {
    // real logic
} else {
    // unreachable junk code
}
```

### 2.3 Instruction Substitution (`sub`) → MBA

- Simple arithmetic/bit operations are replaced with equivalent complex expressions (MBA, Mixed Boolean-Arithmetic)

```
a + b  →  (a ^ b) + 2*(a & b)
a ^ b  →  (a | b) - (a & b)
a - b  →  a + (~b) + 1
```

### 2.4 Quick Classification Table

| Obfuscation type | IDA characteristics | Main countermeasures |
|---------|---------|------------|
| fla (flattening) | Huge switch + dispatcher | obpo / d810-ng / deflat |
| bcf (bogus control flow) | Unreachable branches + dead code | d810-ng opaque predicate removal / symbolic execution |
| sub/MBA | Complex arithmetic expressions | d810-ng MBA simplifier / SiMBA (Z3) |
| fla + bcf + sub | All of the above, massive bloat | **Layered deobfuscation (bcf first, then fla, then sub)** |

---

## 3. Major Tools in Detail (Active Community Projects)

### 3.1 obpo-plugin — Strongest Results, Cloud Plugin

> [obpo-project/obpo-plugin](https://github.com/obpo-project/obpo-plugin) · 629⭐ · active as of 2026-06

A pseudocode optimizer based on Hex-Rays **microcode**, using **data-flow tracking + program slicing + concolic execution** to reconstruct flattened control flow. Its results are widely regarded in the community as among the strongest.
**Key features:**
- Operates at the microcode level, directly optimizing the decompiler output (not editing ASM)
- Supports IDA 7.5.0 / 7.6.0 / 7.7.0 + Hex-Rays
- Architectures: ARM, ARM64, x86, x86_64, PowerPC, PowerPC64, MIPS (7.6/7.5)
- **Cloud plugin**: the target function binary is uploaded to obpo-server for processing (core is closed source, the plugin is free and open source)
- The server is maintained at the author's own expense, 600s timeout, **multithreaded/malicious calls are forbidden**

**Installation and usage:**
```text
1. Download obpo_plugin.py and the obpoplugin directory
2. Copy them to the IDA plugins path
3. Restart IDA and open the target binary
4. Locate the dispatch block (dispatcher) in the CFG; it usually looks like this:
   [screenshot: see assets/dispatchblock.png in the repository]
5. Right-click → OBPO → Mark and process function
6. Refresh the decompiler after processing completes
7. You can keep marking new dispatch blocks based on the decompilation changes (iteratively handling nested fla)
```

**Applicable scenarios and limitations:**
- ✅ Standard and nested fla, good results
- ⚠️ Requires network; use with caution on sensitive samples (internal unpublished vulnerabilities, commercial secrets) — the binary is uploaded
- ⚠️ The server may go down; depends on the author's maintenance
- ❌ Cannot solve all obfuscation (explicitly stated by the author)

### 3.2 d810-ng — Local All-in-One First Choice

> [w00tzenheimer/d810-ng](https://github.com/w00tzenheimer/d810-ng) · 223⭐ · updated 2026-06-26

The modern maintained/refactored version of D-810 (Next Generation). Runs locally, open source, integrates the **Z3 SMT** solver, widest variant coverage.

**Core capabilities (compiled from the d810-ng README):**

*Instruction-level optimization:*
| Category | Description |
|------|------|
| MBA simplification | `(a+b)-2*(a&b) => a^b`, DSL rules verified by Z3 |
| Hacker's Delight | Bitwise-operation equivalences (from the Hacker's Delight book) |
| O-LLVM patterns | Obfuscator-LLVM-specific MBA patterns |
| Constant folding | 22 constant simplification rules |
| Predicate simplification | Opaque predicate removal (setz/setnz/lnot/smod) |
| Z3 rules | Falls back to SMT solving when template matching fails |
| Hodur-specific | MBA patterns of the PlugX (Hodur) malware |

*Control-flow Unflattener (grouped by target obfuscation):*
| Unflattener | Target | Description |
|------------|------|------|
| `Unflattener` | O-LLVM | Standard switch/if-chain + state variable |
| `UnflattenerSwitchCase` | Tigress | Tigress switch-case dispatch (`m_jtbl`) |
| `UnflattenerTigressIndirect` | Tigress | Tigress indirect jump (`m_ijmp`), requires `goto_table_info` configuration |
| `HodurUnflattener` | Hodur (PlugX) | Nested `while(1)` + `jnz state, #CONST`, no switch |
| `BadWhileLoop` | Approov | `while(v8 != C)`, state constants in 0xF6000–0xF6FFF |
| `UnflattenerFakeJump` | General | Removes always-true/always-false conditional jumps |
| `SingleIterationLoopUnflattener` | Residual | Cleans up single-iteration loops where `INIT == CHECK` and `UPDATE != CHECK` |
| `UnflattenControlFlowRule` (experimental) | General | Path emulation-based CFG unflattener |

**Installation and usage:**
```text
1. Clone d810-ng
2. Install dependencies (including Z3)
3. Copy to the IDA plugins directory
4. In IDA, press Ctrl-Shift-D to load the plugin
5. Check the rule sets to apply in the GUI
6. Apply to the target function
```

**Why choose d810-ng over the original D-810:**
- The original D-810 is less maintained
- d810-ng has CI tests, refactored code, and new Tigress/Hodur/Approov-specific unflatteners
- Integrates Z3 and falls back to SMT solving when template matching fails, giving a higher success rate

### 3.3 ollvm-unflattener — Miasm Symbolic Execution, Pure Scripting

> [cdong1012/ollvm-unflattener](https://github.com/cdong1012/ollvm-unflattener) · 265⭐ · active as of 2026-06

Based on the **Miasm** symbolic execution engine, no IDA/BN dependency, pure Python command line.

**Features:**
- Uses Miasm symbolic execution to recover the original control flow (unlike MODeflattener's purely static approach)
- **BFS multi-layer handling**: automatically follows calls from the target function and recursively deobfuscates
- Supports Windows/Linux x86/x64
- Outputs a new deobfuscated binary

**Installation and usage:**
```bash
git clone https://github.com/cdong1012/ollvm-unflattener.git
cd ollvm-unflattener
pip install -r requirements.txt   # miasm, graphviz, keystone-engine

# Basic usage
python unflattener -i <input.bin> -o <output.bin> -t <function_addr> -a
# -a: automatically follow calls for multi-layer handling
```

**Applies to:** no IDA, x86/x64 targets, and cases needing batch scripted processing.

### 3.4 ollvm-breaker — Binary Ninja in Practice

> [amimo/ollvm-breaker](https://github.com/amimo/ollvm-breaker) · 441⭐

Unflattening with **Binary Ninja**; the repository ships an Android hardened sample `libvdog.so` as a test case, with JNI_OnLoad, crazy::GetPackageName, prevent_attach_one and other functions already fixed.

**Applies to:** Binary Ninja users, real-world Android .so.

### 3.5 deollvm — ARM64 Unicorn

> [GeT1t/deollvm](https://github.com/GeT1t/deollvm) · 34⭐ · 2026-04

Unicorn-based ARM64 OLLVM deflat. An alternative for handling ARM64 .so when IDA is unavailable.

### 3.6 DeObfBR — BR Obfuscation Specialist

> [Mrack/DeObfBR](https://github.com/Mrack/DeObfBR) · 96⭐ · 2026-06-25

Specifically removes **BR obfuscation** (indirect branch obfuscation, Goron/Arkari style).

**⚠️ Simple countermeasure trick (from awesome-ollvm):** Goron/Arkari-style indirect branch obfuscation can be countered simply by **setting the data segment read-only** — indirect jump targets often depend on a data segment that is writable at runtime, and once it is read-only they become statically solvable.

### 3.7 angr — General Symbolic Execution Framework

```python
import angr

proj = angr.Project("target.so", auto_load_libs=False)
cfg = proj.analyses.CFGFast()
func = proj.kb.functions[0x12345]

# Built-in Deobfuscator
deob = proj.analyses.Deobfuscator(func=func)
deob.normalize()
```

**⚠️ Pluto/Polaris's Trap Angr pass:** these two variants specifically added traps to sabotage angr symbolic execution. If angr hits path explosion or behaves abnormally, suspect the target uses Trap Angr → switch to d810-ng or a Unicorn dynamic approach.

---

## 4. Complete Deobfuscation Workflow (by Scenario)

### 4.1 General Decision Tree

```
Target binary
  ↓
1. Identify the OLLVM variant (see the clues in section 1.2)
  ├── Original OLLVM / Hikari / O-MVLL  → standard fla/bcf/sub
  ├── Pluto / Polaris                → watch out for Trap Angr, avoid angr
  ├── Goron / Arkari                 → try read-only data segment first, then handle BR
  ├── Tigress                        → d810-ng Tigress unflattener
  ├── Hodur (PlugX)                  → d810-ng HodurUnflattener
  └── amice (includes VM)            → not plain fla, needs VM handler recovery
  ↓
2. Select a tool (see the decision table in section 0)
  ├── Have IDA + network available + non-sensitive sample → obpo-plugin
  ├── Have IDA + local              → d810-ng
  ├── Have Binary Ninja            → ollvm-breaker
  ├── No GUI + x86/x64           → ollvm-unflattener (Miasm)
  ├── No GUI + ARM64             → deollvm (Unicorn) / angr
  └── Pure symbolic execution / CTF   → angr
  ↓
3. Layered deobfuscation (order matters)
  a) remove opaque predicates first (bcf)   → d810-ng opaque predicate removal
  b) then remove control-flow flattening (fla) → unflattener
  c) finally simplify MBA (sub)       → d810-ng MBA simplifier / SiMBA
  ↓
4. Verify
  ├── Function size significantly reduced?
  ├── CFG changed from star/radial to chain/tree?
  └── Frida hook on key functions verifies the logic is correct?
```

### 4.2 Android NDK .so Deobfuscation Specialization

OLLVM-hardened .so files built with the Android NDK are the most common APK reverse engineering scenario.

**Step 1 — Extract the .so:**
```bash
adb pull /data/app/~~/lib/arm64/libnative.so
# or unzip directly from the APK: unzip target.apk -d out/ ; find out -name "*.so"
```

**Step 2 — Identify OLLVM and the variant:**
```bash
readelf -a libnative.so | grep -E "Size|text"   # .text unusually large but few functions → most likely OLLVM
# Open in IDA and look at the function characteristics:
#   huge switch → fla
#   unreachable branches → bcf
#   complex arithmetic → sub/MBA
#   indirect jump BR x8 → Goron/Arkari, try read-only data segment
#   while(1) + jnz state → Hodur, use d810-ng HodurUnflattener
```

**Step 3 — Deobfuscate (layered):**
```
a) bcf: d810-ng opaque predicate removal  (or let obpo handle it automatically)
b) fla: d810-ng Unflattener / obpo-plugin / deollvm(ARM64)
c) sub: d810-ng MBA simplifier
```

**Step 4 — Frida dynamic verification:**
```javascript
// Trace OLLVM state variables to help deflat determine the state variable address
const target = Module.findBaseAddress("libnative.so");
console.log("[+] libnative.so @", target);

// Hook at the dispatcher entry to observe the state change sequence
Interceptor.attach(target.add(0x1234), {  // dispatcher offset
    onEnter(args) {
        // read the state variable (register/stack location must be determined from decompilation)
        console.log("[state]", this.context.x8);  // assume state is in x8
    }
});
```
### 4.3 Quick Deobfuscation for CTF Scenarios

CTFs are usually time-constrained; prefer the fastest path:

```python
#!/usr/bin/env python3
"""CTF OLLVM quick deflat with angr"""
import angr

proj = angr.Project("challenge", auto_load_libs=False)
cfg = proj.analyses.CFGFast()

# Find the largest few functions (most likely the obfuscated ones)
funcs = sorted(cfg.functions.values(), key=lambda f: f.size, reverse=True)[:5]
for func in funcs:
    print(f"[*] {func.name} @ {hex(func.addr)} size={hex(func.size)}")
    try:
        deob = proj.analyses.Deobfuscator(func=func)
        deob.normalize()
        print(f"    [+] deobfuscated")
    except Exception as e:
        print(f"    [-] failed: {e}")
        # angr fails → suspect Trap Angr → switch to d810-ng / Unicorn
```

---

## 5. MBA Expression Simplification

### 5.1 Common OLLVM MBA Patterns

```python
# These identities are the simplification targets for expressions generated by the OLLVM sub pass
"(a | b) + (a & b)"        # → a + b
"(a | b) - (a & b)"        # → a ^ b
"(a ^ b) + 2*(a & b)"      # → a + b
"(a | b) & ~(a & b)"       # → a ^ b
"~(~a & ~b)"               # → a | b (De Morgan)
```

### 5.2 Tool Selection

| Tool | Method | Applies to |
|------|------|------|
| **d810-ng MBA simplifier** | Batch inside IDA, Z3-verified | First choice, integrated into the decompilation workflow |
| **SiMBA** (`pip install simba-simplifier`) | Command line/library | Pure expression simplification, batch processing |
| **Arybo** | Symbolic bit-vectors | Large numbers of MBA expressions |
| **Direct Z3 solving** | SMT | Most general, when all template matches fail |

```python
# SiMBA example
from simba import simplify_mba
exprs = ["(a | b) + (a & b)", "(a ^ b) + 2*(a & b)"]
for e in exprs:
    print(f"{e}  →  {simplify_mba(e)}")
```

---

## 6. Complete Deobfuscation Case Script

```bash
#!/bin/bash
# OLLVM deobfuscation pipeline (2026 community tools)
# For standard OLLVM / Hikari / O-MVLL hardened ELF/.so

BINARY=$1

echo "[*] Stage 0: basic analysis and variant identification"
file $BINARY
readelf -h $BINARY 2>/dev/null | head -5
echo "    → confirm the variant in IDA (see section 1)"

echo "[*] Stage 1: d810-ng local deobfuscation (first choice)"
echo "    IDA → Ctrl-Shift-D to load d810-ng"
echo "    enable: MBA + Opaque predicate + Unflattener"
echo "    Apply to target functions"
echo "    save the IDB"

echo "[*] Stage 2: obpo-plugin (if d810-ng results are insufficient and network is available)"
echo "    IDA → right-click dispatcher → OBPO → Mark and process"
echo "    ⚠️ do not use on sensitive samples (binary uploaded to the cloud service)"

echo "[*] Stage 3: no-IDA alternative (x86/x64)"
echo "    python unflattener -i $BINARY -o deobf.bin -t <func_addr> -a"

echo "[*] Stage 4: ARM64 .so no-IDA alternative"
echo "    deollvm (Unicorn) or angr Deobfuscator"

echo "[+] Done. Re-analyze in IDA to verify."
```

---

## 7. Common Pitfalls (Community Practice Summary)

| Problem | Cause | Solution |
|------|------|---------|
| angr path explosion/abnormal exit | Pluto/Polaris's **Trap Angr** pass | Switch to d810-ng or a Unicorn dynamic approach |
| obpo-plugin cannot connect | Server is maintained at the author's own expense and may be down | Switch to local d810-ng; you can file an issue in the obpo repository |
| Goron/Arkari indirect jump deflat fails | Dispatcher uses BR x8 instead of switch | Set the data segment read-only first, then use DeObfBR |
| Function still messy after d810-ng | OLLVM customized the pass parameters/seed | Symbolically execute to remove opaque predicates first, then unflatten |
| Nested fla (multi-layer flattening) not fully cleaned in one pass | obpo/d810-ng only clears one layer per run | **Iterative processing**: mark the newly appearing dispatcher each time |
| ARM64 .so errors with deflat | Old deflat scripts only support x86 | Use d810-ng / obpo (support ARM64) / deollvm |
| Hikari strings not visible | String Encryption pass | Use Unicorn to emulate the decryption stub, then dump the decrypted strings |
| deflat completely ineffective on an amice target | Contains VM Flatten / Instruction Virtualization | **Not OLLVM fla**, needs VM handler recovery (see VM reverse engineering) |
| Hodur(PugX) sample has no switch dispatcher | Nested while(1) + jnz state | Use d810-ng **HodurUnflattener**, not the generic Unflattener |
| No pattern visible in Approov sample state constants | Constants concentrated in 0xF6000–0xF6FFF | Use the d810-ng **BadWhileLoop** unflattener |
| Sensitive sample mistakenly used with obpo | Binary uploaded to the cloud service | For classified/unpublished-vulnerability samples **use local tools only** (d810-ng/angr) |
| Frida hook on an OLLVM function hangs | Modified state variables cause an infinite loop | Add a conditional breakpoint at the dispatcher entry to limit the execution count |

---

## 8. Tool Quick Reference (2026 Community Activity)

| Tool | Platform | Method | Stars/Cost | Last update | Open source | Notes |
|------|------|------|---------|---------|------|------|
| **obpo-plugin** | IDA | microcode+concolic (cloud) | 629 | 2026-06 | plugin open source/core closed source | Strongest results, requires network |
| **ollvm-breaker** | Binary Ninja | BN API | 441 | 2026-06 | ✅ | Real-world Android .so |
| **ollvm-unflattener** | CLI | Miasm symbolic execution | 265 | 2026-06 | ✅ | x86/x64, BFS multi-layer |
| **d810-ng** | IDA | microcode+Z3 | 223 | 2026-06 | ✅ | **Local first choice**, broad variant coverage |
| **DeObfBR** | — | BR obfuscation specialist | 96 | 2026-06 | ✅ | Goron/Arkari indirect branches |
| **IDA_Ollvm-unflattener** | IDA | Miasm plugin version | 90 | 2026-04 | ✅ | IDA plugin wrapper for ollvm-unflattener |
| **deollvm** | CLI | Unicorn | 34 | 2026-04 | ✅ | ARM64 specialist |
| **angr** | CLI | Symbolic execution | — | active | ✅ | General purpose, countered by Trap Angr |
| **SiMBA** | CLI/library | MBA simplification | — | — | ✅ | Expression simplification |
| **Triton** | CLI | Symbolic execution + taint | — | active | ✅ | Dynamic symbolic execution |

---

## 9. Reference Links

**Obfuscators (to understand the target of the countermeasures):**
- [obfuscator-llvm/obfuscator](https://github.com/obfuscator-llvm/obfuscator) — original OLLVM
- [HikariObfuscator/Hikari](https://github.com/HikariObfuscator/Hikari) — Hikari
- [komimoe/Hikari](https://github.com/komimoe/Hikari) — Arkari (based on goron, LLVM 14+)
- [amimo/goron](https://github.com/amimo/goron) — goron
- [bluesadi/Pluto](https://github.com/bluesadi/Pluto) — Pluto
- [za233/Polaris-Obfuscator](https://github.com/za233/Polaris-Obfuscator) — Polaris (formerly Pluto)
- [open-obfuscator/o-mvll](https://github.com/open-obfuscator/o-mvll) — O-MVLL
- [fuqiuluo/amice](https://github.com/fuqiuluo/amice) — Rust implementation of OLLVM passes
- [lich4/awesome-ollvm](https://github.com/lich4/awesome-ollvm) — **overview of the variant ecosystem (strongly recommended reading first)**

**Deobfuscation tools:**
- [obpo-project/obpo-plugin](https://github.com/obpo-project/obpo-plugin) — strongest cloud plugin
- [w00tzenheimer/d810-ng](https://github.com/w00tzenheimer/d810-ng) — local first choice
- [cdong1012/ollvm-unflattener](https://github.com/cdong1012/ollvm-unflattener) — Miasm pure scripting
- [amimo/ollvm-breaker](https://github.com/amimo/ollvm-breaker) — Binary Ninja
- [GeT1t/deollvm](https://github.com/GeT1t/deollvm) — ARM64 Unicorn
- [Mrack/DeObfBR](https://github.com/Mrack/DeObfBR) — BR obfuscation specialist
- [maskelihileci/IDA_Ollvm-unflattener](https://github.com/maskelihileci/IDA_Ollvm-unflattener) — IDA plugin version
- [angr](https://angr.io/) — symbolic execution framework
- [SiMBA](https://github.com/tech-srl/simba) — MBA simplification

**Academic/blog:**
- [Quarkslab: Deobfuscation: Recovering an OLLVM-protected program](https://blog.quarkslab.com/deobfuscation-recovering-an-ollvm-protected-program.html) — classic deflat principles
- [MODeflattener](https://github.com/mrT4ntr4/MODeflattener) — static deflat (contrast with ollvm-unflattener)

> Related documents: [[anti-analysis.md]] (anti-debugging/anti-analysis overview table), [[tools-advanced.md]] (advanced tool set), [[elf-analysis.md]] (ELF file analysis), [[ai-assisted-re.md]] (AI-assisted reverse engineering)