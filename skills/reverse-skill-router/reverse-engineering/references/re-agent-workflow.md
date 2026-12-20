# RE Agent Workflow Gates (Static ↔ Dynamic)

> Inspired by: binary-re stage division, community RE skills (Frida/r2/Ghidra/IDA loops), the Cerberus three-headed ring (static/dynamic/instrumentation)  
> Issue #65 additions: IAT-repair iron rule, six-phase mapping, .NET/DLL·SYS equivalent paths; user-instruction feasibility gate; bypass patches 6–10; anti-debugging/obfuscation cookbook A–T; non-PE multi-format cookbook U–AV (2026-08-12)  
> Applies to: `reverse-engineering/`, `ida-reverse/`, `radare2/`, `malware-analysis/`, and handoff to the cre role

## 0. Startup

```text
□ scope.md: offline sample path or authorized device/lab machine
□ tool-index: actual paths for file/strings/r2/ida/frida etc.
□ Role: cre (ops/role-map)
```

## 0.1 Transition Handoff (decision delta)

Between phases, the full case context is not re-injected. `scope.md` / `workitems.md` / Evidence remain authoritative; `timeline.md` only carries the transition delta:

1. At the end of a stage/turn, write only the `decision_delta` that genuinely changes subsequent actions; write `[]` if nothing changed.
2. Unchanged route/auth/scope/network profile/tool state/hypothesis go only into `carry_forward_refs`; the consumer reads them by reference and does not re-serialize / re-emit them.
3. `decision_delta` is not the complete state; the consumer MUST inherit the refs first, then apply the delta.
4. Stop at a next-step menu only when two or more evidence-supported branches would lead to different next actions; deterministic gates proceed directly.

Example: when Triage is complete and the only legitimate next step is Static, the transition only needs `decision_delta: [phase=triage->static]` + `carry_forward_refs: [scope.md, evidence/E-triage.md]`.

## 0.5 User-Instruction Feasibility Gate (Issue #65)

**Principle**: obey the user's **goal**, not blind adherence to the user's **step order**. Before skipping steps you MUST state the prerequisites and ask for confirmation; mandatory steps that are confirmed MUST be performed, with honest labeling of Evidence quality.

| Situation | Agent MUST |
|------|------------|
| The user wants to do X, and the current state can yield **valid** Evidence | Perform X, update Evidence |
| The user wants to do X, but there is a **known blocking prerequisite** (e.g., packing has been determined and the static IAT is unreadable) | Pretending to complete a meaningful IAT check is **forbidden**; ① state the blocker in one sentence; ② give the recommended order (unpack/fix the IAT first, or capture APIs dynamically); ③ **ask the user to confirm** whether to "still force a look at the current garbled table" or "follow the recommended order" |
| The user explicitly **forces** the current step (e.g., wants to see the IAT even without unpacking) | Perform it and record Evidence, MUST annotate `quality=unreadable` / `packed` (or equivalent); drawing conclusions such as "no network capability" from it is **forbidden** |
| The user accepts the recommended order | Do the prerequisite step first; after it, do X automatically or upon request; using the prerequisite step (e.g., unpacking) to **impersonate** "import table check completed" is **forbidden** |

**Relationship to "redo X"**: redoing X still means redoing the named step (or its legally negotiated prerequisite as confirmed); secretly substituting an unrelated step is forbidden. Unpacking is a **prerequisite** of the import table, not a **substitute** for it.

Typical conflict: the user says "do not unpack first, look at the import table first" on a packed sample → packers often tamper with the import directory/encrypt descriptors, so the static table is garbled and meaningless → follow the "blocking prerequisite" row of this table; do not silently unpack and pretend, and do not silently hand over the garbled table as done.

## 1. Triage (5–15 minutes · mandatory starting point)

```text
□ Compute the sample Hash (MD5/SHA256) → unique ID
□ Identify the file type: EXE / DLL / SYS / ELF / Mach-O / .NET / script(bat/ps1/vba) / JS / APK etc.
□ Non-PE/script/APK/driver special cases: see §3.4 and `references/nonpe-format-cookbook.md` (U–AV)
□ file / DIE / entropy / packer signatures (PEiD / DIE / Exeinfo etc.)
□ Architecture: x86 / x64 / ARM; compiler language clues (VC++ / Delphi / .NET / Go / Rust)
□ Packer type clues: UPX / ASPack / VMProtect / Themida / unknown obfuscation
□ strings / rabin2 -z for quick wins
□ MUST obtain import/export anchors (see "Import Table Hard Gate and Equivalent Paths" below); if the user jumps ahead and the binary is packed → go through §0.5 first
□ Output: E-triage (MUST include imports or an equivalent anchor classification summary, with quality annotation if applicable) + hypothesis list
```

**Phase gate (Triage → Static/Dynamic)**: before imports **or** a legitimate equivalent anchor summary are recorded in E-triage, MUST NOT enter Dynamic (unless IAT repair failure has been recorded and a dynamic bypass chosen, see §1.2), and MUST NOT claim "basic triage complete". On parse failure you still MUST write the failure output to Evidence, and must not skip it. When the user asks to "redo the import table check", you MUST redo the imports/equivalent step itself (or first complete the prerequisite agreed in §0.5); substituting another analysis step is forbidden.

### 1.1 Import Table Hard Gate and Equivalent Paths

| Sample type | MUST anchor (Evidence) | Notes |
|----------|----------------------|------|
| Native PE/ELF/Mach-O (IAT readable) | `E-imports` / `E-triage-imports`: import classification summary | `rabin2 -i` / IDA imports / equivalent |
| DLL / SYS / shared library | **In parallel** `E-imports` + `E-exports` (`rabin2 -i` + `rabin2 -E`) | Export table priority equals the import table (external entry points) |
| .NET managed (no traditional IAT) | **Equivalent path**: dnSpy/IL/metadata/assembly references and sensitive API summary → still written into the `E-imports` or `E-triage-imports` semantic slot | Skipping the hard gate because "there is no IAT" is **forbidden**; viewing in dnSpy = the native "check imports" |
| Import table parse failure / empty / packed garbled table | Still record the failure or garbled table output as Evidence, and mark `quality` | Must not be silently skipped; a garbled table must not support negative capability conclusions |

**Clean import table warning (MUST remind)**: if the import table is "too clean" (only base DLLs such as kernel32/ntdll, almost no business APIs), highly suspect `LoadLibrary` + `GetProcAddress` dynamic loading → note the suspicion in Evidence, and **SHOULD** move to Dynamic to capture in-memory APIs; do not claim "no network/file capability" based on the static IAT alone.

**High-risk API combinations (patch 8 · SHOULD)**: when the import table is long, prioritize outputting **malicious combination clusters** and filter out pure system base calls. Examples (non-exhaustive):
- High-risk cluster: `FindWindowA/W` + `WriteProcessMemory` + `CreateRemoteThread` (injection)
- High-risk cluster: `CryptEncrypt` / `CryptAcquireContext` + many `FindFirstFile` / `DeleteFile` (ransomware tendency)
- High-risk cluster: `InternetOpen` / `WinHttp` / `URLDownloadToFile` + persistence APIs (`RegSetValue` / `CreateService`)
- Standalone `CreateFile` / `ReadFile` and similar are mostly benign noise, unless they co-occur with the clusters above

### 1.2 Unpacking and IAT Handling (high-risk branch · Issue #65)

```text
Branch A: unpacked / .NET managed
  → go directly to §2 Static (.NET uses the equivalent anchor)

Branch B: packed / heavy obfuscation
  Step 1: attempt unpacking (automatic unpacker / manual OEP finding) — must be in an authorized and isolated environment
  Step 2: attempt IAT repair
    Tools: x86 → ImportREC (or equivalent); x64 → Scylla (or equivalent). Grinding away with ImportREC on 64-bit samples is forbidden.
    Case B1: repair succeeds and is parseable → record E-imports (after repair) → §2 Static
    Case B2: ImportREC/Scylla errors, the repaired program cannot run, or the IAT is entirely garbled (VMP/encrypted packer)
      → [IAT repair iron rule] immediately stop further static IAT repair
      → MUST record E-iat-repair-fail (commands, tools, failure symptoms, decision to switch to dynamic)
      → go directly to §3 Dynamic: API breakpoints / hardware execution breakpoints / memory search to capture imports
      → this does not count as "skipping the import table": the import-table path was attempted and recorded as Evidence
    Case B3 (patch 6): after unpacking and IAT repair, double-click crashes / blue screen (suspected file CRC/size self-check)
      → give up further static file patching; record E-self-check-crash or merge into E-iat-repair-fail
      → switch to §3 Dynamic: breakpoint on CreateFile / GetFileSize / hash-related APIs to locate the check bypass point
```

**IAT repair iron rule (MUST)**: prefer automatic/semi-automatic repair first; once the repair tool errors or the repaired program cannot run, **immediately stop** grinding on the static import table, switch to dynamic debugging, and use API breakpoints (e.g. `bp CreateFile` / key network APIs) to capture imported functions at runtime.

## 2. Static (basic static anchors → deep dive)

| Tool | When |
|------|------|
| radare2 / rabin2 | Fast functions/imports/strings (imports MUST already be completed in Triage or a failure bypass recorded) |
| IDA / Ghidra (MCP or headless) | Deep dive, cross-references, types; review the imports classification during the survey phase |
| jadx / dnSpy | Android / .NET |
| OLLVM docs | Suspected control-flow flattening |

```text
□ Confirm E-imports / E-triage already contains the import table or equivalent anchor Evidence (if missing, fill it in first; deferring is forbidden)
□ If DLL/SYS: confirm E-exports is recorded
□ Sensitive API grouping + high-risk combination clustering (patch 8)
□ Hardcoded domain/IP/URL strings; whether the resource section hides a Payload
□ Locate key functions (crypto/check/network/authorization) → write addresses/symbols into Evidence
□ One path blocked → switch tools (IDA↔r2↔Ghidra)
□ Time box (patch 9 · SHOULD default): about 15 minutes of static deep dive with still no key path → force switch to §3 Dynamic (user/task may override the duration)
```

**Without MCP**: you can export decompiled text and analyze it separately (following the P4nda0s reverse-skills / IDA-NO-MCP approach), still writing the Evidence path.

## 3. Dynamic (cross-validation loop zone)

Core idea: **static provides clues → dynamic verifies → verification stalls → return to static for re-examination** (no fixed single order).

### 3.0 Opening Breakpoint Setup (patch 7 + 10 · MUST order)

Before starting the sample in a user-mode debugger (x64dbg etc.), preset breakpoints per the "four-stage rocket" (names may differ slightly by architecture/tool; the order does not change):

1. **TLS callback** breakpoint (may already have run before the debugger's EP)
2. **Entry point EP** breakpoint
3. **Sensitive API** breakpoints (e.g. `CreateRemoteThread` / network / file writes)
4. **Safety net**: `ExitProcess` / process-exit path breakpoint (patch 10) — if it exits immediately due to anti-debugging, **do not rush to restart**; dump memory immediately and write the pre-crash image path into Evidence for string/data recovery

```text
□ Frida / x64dbg / gdb / emulator: verify static hypotheses
□ Preset breakpoints per §3.0 before running; single-step the stack/registers (white box)
□ Behavior monitoring: sandbox / Procmon / RegShot (black box)
□ Samples with failed IAT repair / self-check crash: hardware execution breakpoints or memory search to force-capture APIs; CreateFile/GetFileSize to look for CRC checks
□ Anti-debugging/anti-Frida → reverse-engineering/anti-analysis
□ Android: root detection / SSL pinning bypass scripts generated on demand, **must be on an authorized device**
□ Crash logs drive the next round of hooks (adaptive loop)
□ Time box (patch 9 · SHOULD default): about 200 instructions of single-stepping with still no malicious behavior clues → force return to static string search/change anchors (overridable)
```

### 3.1 Sandbox / Dynamic No-Behavior Emergency Branch (MUST)

```text
No behavior, or immediate exit / infinite sleep
  → check anti-debugging / anti-VM routines (CPUID, high-precision timing, sandbox characteristics, etc.)
  → try hardware breakpoint bypass, patch the detection point, or switch to a physical machine/higher-fidelity environment
  → write "no behavior + suspected anti-VM" into Evidence; stating "sample is harmless" unconditionally is forbidden
```

### 3.2 Time-Box Strategy (patch 9 · SHOULD)

| Phase | Default threshold (overridable by user/task) | Action |
|------|------------------------------|------|
| Static deep dive finds no key path | ~15 minutes | Switch to Dynamic |
| Dynamic single-step makes no progress | ~200 instructions | Return to Static string/cross-reference re-anchoring |
| Any path fails repeatedly | Switch tools or bypass after recording Evidence | Idling on the same failing technique is forbidden |


### 3.3 Anti-Debugging / Obfuscation Bypass Quick Reference (Issue #65 patches A–T · high frequency)

For the complete index and action details see `reverse-engineering/anti-analysis.md` "Agent Response Cookbook A–T". Only **P0 mandatory checks + common transitions** are listed here. Default is an **authorized isolated lab**; patching/changing flags is not an unauthorized production action.
| Trigger signature | First-choice action (summary) | Evidence |
|----------|------------------|----------|
| `cpuid` followed by jz/jnz (A) | lab: change the flag or patch to take the real branch; record the detection point address | `E-anti-debug-cpuid` |
| `rdtsc` + sub/cmp (B) | bp rdtsc or hook the time source; idling indefinitely waiting for the sandbox to time out and calling it "harmless" is forbidden | `E-anti-debug-rdtsc` |
| PEB BeingDebugged / NtGlobalFlag (K) | ScyllaHide or manually edit the PEB; patch the conditional jump | `E-anti-debug-peb` |
| `NtQueryInformationProcess` DebugPort/Flags/Object (P) | ScyllaHide / hook the return value; record the class parameter | `E-anti-debug-ntqip` |
| Very few imports but rich behavior → API hashing (N) | bp GetProcAddress; reverse-lookup the hash and annotate back into IDA | `E-api-hash` |
| Empty strings but network/file behavior → string encryption (I) | Find the decode routine xref; decrypt then dump and annotate back | `E-string-decrypt` |
| Signed but suspicious origin (F) | SigCheck: valid/revoked/timestamp; **invalid does not lower** the threat level | `E-sig-forge` |
| No IOC in standard strings → try wide characters (T) | `strings -el` / UTF-16LE; Alt+A unicode | `E-wide-strings` |
| Debugger name strings / Toolhelp scanning (C) | bp the CreateToolhelp32Snapshot chain | `E-anti-debug-procscan` |
| AddVectoredExceptionHandler + deliberate exception (D) | bp VEH registration; analyze the handler | `E-anti-debug-veh` |
| int3 / DR0–DR7 (M) | Patch int3; software breakpoints or ScyllaHide to hide hardware BPs | `E-anti-debug-bp` |
| Multiple PE headers/overlapping sections (G) | Real section-table mapping + entropy; do not trust section names | `E-pe-anomaly` |
| File tail > sum of sections, Overlay (J) | Extract the overlay; file/entropy; find the loading offset xref | `E-overlay` |
| .rsrc abnormally large/high-entropy RT_RCDATA (Q) | Extract the resource; FindResource chain + decrypt and dump | `E-rsrc-payload` |
| DLL loaded only at runtime (R) | Check Delay Import; bp the delay-load helper | `E-delay-import` |
| while+switch star-shaped CFG (H) | **See** `ollvm-deobfuscation.md`; if the plugin fails, use the dynamic path | `E-cff` |
| Always-true/always-false branches (S) | **See** ollvm / symbolic execution; dynamic is authoritative | `E-opaque-pred` |
| `/proc/self/status` TracerPid (L) | **Linux/ELF**; hook or patch; not mandatory on the Windows main path | `E-anti-debug-tracerpid` |

**Constraints**: a failed bypass is also recorded as Evidence; writing "anti-debugging triggered an exit" as "sample is harmless" is forbidden. For the complete A–T and P2 (E compile time, O junk instructions), see the anti-analysis cookbook section.

### 3.4 Non-PE / Multi-Format Bypass (Issue #65 patches U–AV · routing)

Full index: `reverse-engineering/references/nonpe-format-cookbook.md`. Only **type → entry point** is listed here; action details are in the cookbook / corresponding skill.

| Type | Jump to | P0 Evidence anchor (example) |
|------|------|---------------------------|
| BAT/CMD | cookbook §1 + malware | `E-batch-deobf` |
| PowerShell | cookbook §2 + malware | `E-ps-decode-layer-N` |
| VBA macros | cookbook §3 + malware | `E-vba-pcode` |
| JS heavy obfuscation / JSVMP | **js-reverse** + cookbook §4 | `E-js-vmp` / `E-js-deobf` |
| SYS driver | kernel-driver-reverse + cookbook §5 | `E-driver-irp-handlers` / `E-driver-ioctl` |
| DLL focus | cookbook §6 (AM≡A–T **R**) | `E-dll-tls-dllmain` / `E-exports` |
| Android device wiping/hidden icons | **apk-reverse** + cookbook §7–8 | `E-android-wiper-*` / `E-android-hidden-icon-*` |

**Constraints**: do not start a separate "non-PE six-phase" flow; it divides work with §3.3 A–T (PE anti-debugging vs multi-format). Authorized lab; wiping/BYOVD/reflection = detection and forensic wording.


## 4. Synthesis (IOC / attack chain / report)

### Decision quality overlay (Issue #77)

Before closing Synthesis, apply the [analysis-decision-framework.md](../../ops/analysis-decision-framework.md) **P0 checklist**: R41 grounded claims, R4* validated sufficiency, R1 confidence->dynamic, R2 hypothesis exit, R43 deadlock replan (under feasibility gate), R8/R23 no default malice/IOC. Multi-module -> R50; anti-analysis effort -> R51 + A-T cookbook.

Blindspots (Rust/Go/VMP/injection/OLE/PDF/agent-meta): [analysis-blindspot-cookbook.md](../../ops/analysis-blindspot-cookbook.md) R52-R81 — detection-oriented; not a parallel master flow.



```text
□ Finding: algorithm/check logic/exploitable point / behavior conclusion
□ Path: callflow or solve steps linked to E-*
□ IOC: network fingerprints + host fingerprints (table if present; n/a + reason if absent)
□ Report via docs-generator (choose malware/apt/null/vuln overlay per task) + optional diagrams
□ Optional: YARA / Snort·Suricata rule write-up
□ field-journal redaction
```

## 5. Six-Phase Practice Mapping (Issue #65 mind map → this file)

| Practice phase | Section in this file | Hard gate / iron rule |
|----------|------------|-------------|
| 1 Initial rapid assessment | §0–§1 Triage | Hash, architecture, file type, packer check; imports/equivalent anchors; §0.5 instruction gate |
| 2 Unpacking and IAT | §1.2 | IAT iron rule; failure/self-check crash → Evidence → Dynamic |
| 3 Basic static anchors | §2 Static | High-risk API combinations; time box SHOULD |
| 4 Deep cross-validation | §3 Dynamic | Breakpoint four-stage rocket; no-behavior emergency branch; time box; §3.3 A–T; §3.4 U–AV type routing |
| 5 Extract IoCs and attack chain | §4 Synthesis | IOC + Kill Chain / Path |
| 6 Archiving and rule creation | §4 + docs-generator / YARA | Structured report; rules optional |

## 6. Differences from "Pile Up RE Skill Plugins"

- This package uses **phase gates + tool-index** and does not enable Hex-Rays "unsafe fully automatic execution" style plugins by default  
- Dynamic instrumentation defaults to an **offline/lab** network_profile  
- IAT/import table: **attempt + record** takes priority over "infinite static grinding" or "silent skipping"  
- User instructions: **goal-first + prerequisite negotiation**; substituting unrelated steps for the named step is forbidden