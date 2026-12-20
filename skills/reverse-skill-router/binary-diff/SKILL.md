---
name: binary-diff
description: |
  Cross-version symbol migration and binary diffing. Use when you have symbols/reverse-engineering results from an older version and need to migrate them quickly to a newer version.
  When to use: derive symbols from an older version when the kernel lacks PDBs, batch-migrate function names after a program update, quickly locate new offsets after an application update.
  Core method: use an LLM for structured diff comparison with programmatic input/output, at extremely low cost (200 functions ~1 CNY).
  Trigger keywords: symbol migration, bindiff, cross-version, missing PDB, function offset migration, symbol migration, binary diff, version comparison.
---

# Cross-Version Symbol Migration (Binary Diff)

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-reverse.md` — confirm that this skill's actions are authorized routine operations
2. `NOW`: Confirm whether the current task falls within this skill's applicable scope
3. `NEXT`: Read `../tool-index.md` and verify tool availability and actual paths
4. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
5. `ACT`: Enter the first step of the "Workflow" and execute it; do not stop at the confirmation stage

## Applicable Scope

Use this skill when the task falls into one of the following scenarios:

1. **Kernel/driver lacks PDBs** — you have symbols from an old ntoskrnl.exe version, the new PDB has been withdrawn by Microsoft, and you need to derive the addresses of non-exported functions in the new version from the old symbols
2. **Symbol migration after a program update** — you once reverse engineered a program, the program was updated, and you do not want to reverse it all over again; batch-migrate the old results
3. **Protection mechanism update** — the old version has complete reverse-engineering results, and in the new version you need to quickly locate the new offsets of the same functions
4. **Any binary comparison scenario with "old-version symbols + new version without symbols"**

### Division of Labor with Other Skills

| Scenario | What to use |
|------|--------|
| Reverse engineering a binary from scratch | `ida-reverse/` or `radare2/` |
| Have old-version results and want to migrate to the new version | **this skill** |
| Comparing two completely different binaries | BinDiff / Diaphora (traditional tools) |

### Core Advantages

Compared with traditional approaches:

| Approach | Cost for 200 functions | Time | Accuracy |
|------|--------------|------|--------|
| Manually comparing two IDA windows | free but soul-crushing | several hours | high |
| BinDiff automatic matching | free | fast | medium (fails when the structure changes a lot) |
| Handing it entirely to an Agent (CC/Codex) | 50-100 CNY | slow | high |
| **This skill (LLM batch comparison)** | **~1 CNY** | **~10 seconds/function** | **high** |

## Core Principle

```text
Old-version function (with symbols)          Same function in the new version (no symbols)
    ↓                              ↓
Export disassembly + pseudocode          Export disassembly + pseudocode
    ↓                              ↓
    └──────── LLM structured comparison ────────┘
                    ↓
         Output YAML (symbol mapping table)
                    ↓
         Programmatic parsing → batch-apply to the new-version IDB
```

Key points:
- The prompt is a fixed template, filled programmatically
- Input and output formats are fixed, parsed programmatically
- The LLM only handles the step "look at two code snippets and find the correspondence"
- Time cost and token cost are extremely low

## Prompt Template

### Standard Comparison Prompt

```text
I have disassembly outputs and procedure code of the same function.

This is the function for reference:

**Disassembly for Reference**
```c
{disasm_for_reference}
```

**Procedure code for Reference**
```c
{procedure_for_reference}
```

This is the function you need to reverse-engineering:

**Disassembly to reverse-engineering**
```c
{disasm_code}
```

**Procedure code to reverse-engineering**
```c
{procedure}
```

What you need to do is to collect all references to "{symbol_name_list}" in the function you need to reverse-engineering and output those references as YAML.

Example:
```yaml
found_vcall: # This is for indirect call to virtual function or virtual function pointer fetching.
  - insn_va: '0x180777700' # Always be the instruction with displacement offset
    insn_disasm: call [rax+68h] # Always be the instruction with displacement offset
    vfunc_offset: '0x68'
    func_name: ILoopMode_OnLoopActivate
  - insn_va: '0x180777778' # Always be the instruction with displacement offset
    insn_disasm: mov rax, [rax+80h] # Always be the instruction with displacement offset
    vfunc_offset: '0x80'
    func_name: INetworkMessages_GetNetworkGroupCount

found_call: # This is for direct call to non-virtual regular function.
  - insn_va: '0x180888800'
    insn_disasm: call sub_180999900
    func_name: CLoopMode_RegisterEventMapInternal
  - insn_va: '0x180888880'
    insn_disasm: call sub_180555500
    func_name: CLoopMode_SetSystemState

found_funcptr: # This is for non-virtual regular function pointer.
  - insn_va: '0x180666600' # Must load/reference the function pointer target address
    insn_disasm: lea rdx, sub_15BC910 # Must load/reference the function pointer target address
    funcptr_name: CLoopMode_OnClientPollNetworking

found_gv: # This is for reference to global variable.
  - insn_va: '0x180444400'
    insn_disasm: mov rcx, cs:qword_180666600 # Must load/reference the global variable
    gv_name: g_pNetworkMessages
  - insn_va: '0x180333300'
    insn_disasm: lea rax, unk_180222200 # Must load/reference the global variable
    gv_name: s_EventManager

found_struct_offset: # This is for reference to struct offset. NOTE THAT virtual function pointer should not be here! virtual function pointer should ALWAYS be in found_vcall !
  - insn_va: '0x1801BA12A' # Always be the instruction with displacement offset
    insn_disasm: mov rcx, [r14+58h] # Always be the instruction with displacement offset
    offset: '0x58'
    size: 8
    struct_name: CResourceService
    member_name: m_pEntitySystem
```

If nothing found, output an empty YAML. DO NOT output anything other than the desired YAML. DO NOT collect unrelated symbols.
```

### Variable Description

| Variable | Source | Description |
|------|------|------|
| `{disasm_for_reference}` | exported from the old-version IDA | disassembly with symbols |
| `{procedure_for_reference}` | exported from the old-version IDA | pseudocode with symbols |
| `{disasm_code}` | exported from the new-version IDA | disassembly without symbols |
| `{procedure}` | exported from the new-version IDA | pseudocode without symbols |
| `{symbol_name_list}` | extracted from the old version | list of symbols to locate in the new version |

## Workflow

### Full Flow

```text
Step 1: Prepare data
  - Load the old binary into IDA (with PDB/symbols)
  - Load the new binary into IDA (no symbols)
  - Find anchor functions that exist in both versions (exported functions, string references, etc.)

Step 2: Batch export
  - Export from the old version: disassembly + pseudocode of the anchor functions (with symbol names)
  - Export from the new version: disassembly + pseudocode of the same anchor functions (without symbol names)

Step 3: LLM comparison
  - Fill the prompt template with the data
  - Call the LLM API (recommended: deepseek is cheap at volume, switch to gpt for very large functions)
  - Parse the returned YAML

Step 4: Apply results
  - Batch-apply the symbol mappings from the YAML to the new-version IDB
  - Batch-rename with idapro_rename or an IDAPython script

Step 5: Iterate
  - The functions migrated in the first round become new anchors
  - Step into those functions and keep comparing internal calls
  - Repeat until all target functions are covered
```

### Anchor Selection Strategy

| Anchor type | Reliability | Notes |
|---------|--------|------|
| Exported functions | Highest | name unchanged, address may change |
| String references | High | string content unchanged, reference location may change |
| Constants/magic numbers | Medium | characteristic value unchanged |
| Code patterns | Medium | similar function structure but all addresses change |

### Batch Processing Recommendations

- Compare 1 function at a time (avoid context explosion)
- Use deepseek for medium functions (<200 lines)
- Switch to gpt-4o or claude for very large functions (>500 lines)
- Use concurrent calls for speed (10-20 concurrent)
- Cache results to avoid repeated calls

## Output Format

### The 5 Symbol Types in YAML Output

| Type | Meaning | Key fields |
|------|------|---------|
| `found_vcall` | Virtual function call (indirect call) | `vfunc_offset`, `func_name` |
| `found_call` | Direct function call | `insn_va`, `func_name` |
| `found_funcptr` | Function pointer reference | `insn_va`, `funcptr_name` |
| `found_gv` | Global variable reference | `insn_va`, `gv_name` |
| `found_struct_offset` | Struct offset reference | `offset`, `struct_name`, `member_name` |

### Application Actions After Parsing

```text
found_call → idapro_rename(addr=call_target, name=func_name)
found_vcall → idapro_set_comments(addr=insn_va, comment="vcall: {func_name} @ +{offset}")
found_funcptr → idapro_rename(addr=funcptr_target, name=funcptr_name)
found_gv → idapro_rename(addr=gv_addr, name=gv_name)
found_struct_offset → idapro_set_comments(addr=insn_va, comment="{struct_name}.{member_name}")
```

## Typical Scenario Examples

### Scenario 1: ntoskrnl.exe Is Missing Its PDB

```text
Have: ntoskrnl.exe 10.0.26100.2000 + full PDB
Target: ntoskrnl.exe 10.0.26100.2605 (PDB withdrawn)
Need: locate the new address of PspSetCreateProcessNotifyRoutine

Steps:
1. Load both versions into IDA
2. Find the exported function PsSetCreateProcessNotifyRoutine (present in both versions)
3. In the old version it calls PspSetCreateProcessNotifyRoutine (with symbol)
4. In the new version it calls sub_140822108 (no symbol)
5. The LLM spots it immediately: sub_140822108 = PspSetCreateProcessNotifyRoutine
6. Batch-apply
```

### Scenario 2: Migration After an Application Update

```text
Have: complete reverse-engineering results for target.exe v1.0 (200+ functions named)
Target: target.exe v1.1 (all symbols lost)
Need: batch-migrate 200 function names

Steps:
1. Export disassembly+pseudocode for all named functions from the old version
2. Find the corresponding anchors in the new version via exported functions/strings
3. Batch-call the LLM for comparison
4. Parse the YAML and batch-rename
5. Iterate deeper
```

## LLM Selection Recommendations

| Model | Best for | Cost | Speed |
|------|---------|------|------|
| DeepSeek V3 | Small-to-medium functions (<200 lines), batch processing | Very low | Fast |
| GPT-4o | Very large functions, complex control flow | Medium | Fast |
| Claude Sonnet | Medium-to-large functions requiring reasoning | Medium | Fast |
| Claude Opus | Extremely complex functions requiring deep understanding | High | Slow |

Recommended strategy: DeepSeek by default, automatically escalating when the context limit is exceeded or results are inaccurate.

## Notes

- **Do not throw the whole binary at the LLM** — compare one function at a time
- **Anchors must be reliable** — if the anchor itself is matched wrongly, everything that follows is wasted
- **Results need manual spot-checking** — the LLM is not 100% accurate; verify key symbols
- **Cache intermediate results** — avoid repeated calls wasting tokens
- **Watch context limits** — very large functions (>1000 lines of disassembly) need splitting or a large-context model

---

## On-Demand Bootstrap

### Tool Dependencies

| Tool | Purpose | Auto-installable |
|------|------|-----------|
| IDA Pro | Export disassembly/pseudocode | ✗ (commercial software) |
| Python | Script execution, API calls | ✓ |
| PyYAML | Parse the YAML returned by the LLM | ✓ (pip install pyyaml) |
| LLM API | Run the comparison | Requires an API key |

### Notes

The core of this skill does not depend on heavy tool installation; it mainly relies on:
- IDA Pro already present (managed by the `ida-reverse/` skill)
- Python + requests/httpx (to call the API)
- An LLM API endpoint

---

## Routing Context

**Upstream entry**: `skills/SKILL.md` (master control), `routing.md`
**Trigger condition**: you have old-version symbols/reverse-engineering results and need to migrate them to the new version
**Downstream exit**:
- Need to open the binary first → `ida-reverse/`
- Need quick reconnaissance to confirm version differences → `radare2/`

**Peer related modules**: `ida-reverse/` (both data export and symbol application go through IDA)


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than only reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
