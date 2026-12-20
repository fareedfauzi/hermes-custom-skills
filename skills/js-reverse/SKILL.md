---
name: js-reverse
description: Use when doing front-end JavaScript reverse engineering with js-reverse-mcp, applicable to signature chain discovery, page observation and evidence collection, runtime sampling, local environment reconstruction and reproduction, and evidence-based output. Prefers the js-reverse_* tools available in the current environment; when a stronger browser/CDP/Hook surface is needed, coordinates with jshookmcp.
---

# MCP Front-End JS Reverse Engineering Work Specification

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-reverse.md` — confirm that the operations of this skill are authorized routine operations
2. `NOW`: Confirm whether the current task falls within the applicable scope of this skill
3. `NEXT`: Read `../tool-index.md`, verify tool availability and actual paths
4. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
5. `ACT`: Enter step 1 of the "Workflow" and execute it; do not stop in the confirmation state

## Applicable Scope

Prefer this skill when the task belongs to the following scenarios:

- Locating endpoint signatures, encrypted parameters, risk-control fields
- Observing the page request chain and script sources
- Capturing function arguments and return values at runtime
- Tracing the trigger point of some XHR/Fetch/WebSocket
- Bringing page evidence back to Node for local reproduction and environment reconstruction

If the target is a binary, APK, PE, ELF, DLL, or SO, use `ida-reverse`, `radare2`, or `reverse-engineering` instead.

## Default Tool Mapping for the Current Environment

This skill does not assume bare tool names exist; by default it binds to the `js-reverse_*` tools available in the current client environment.

If the current task explicitly mentions `jshookmcp`, `JS hook`, `CDP`, browser breakpoints, network interception, SourceMap, or AST deobfuscation, still use this skill; just switch the underlying MCP surface to `jshookmcp` rather than treating it as a new master entry point.

Prerequisites: `jshookmcp` is not a local bare command-line tool, but an MCP server that must first be downloaded, explicitly registered, and enabled. Only after it is connected and enabled in the MCP configuration of the chosen client (Claude, Codex, etc.) do the related tool surfaces become actually callable.

Common mappings:

- `list_scripts` -> `js-reverse_list_scripts`
- `get_script_source` -> `js-reverse_get_script_source`
- `search_in_sources` -> `js-reverse_search_in_sources`
- `break_on_xhr` -> `js-reverse_break_on_xhr`
- `evaluate_script` -> `js-reverse_evaluate_script`
- `get_paused_info` -> `js-reverse_get_paused_info`
- `set_breakpoint_on_text` -> `js-reverse_set_breakpoint_on_text`
- `list_network_requests` -> `js-reverse_list_network_requests`
- `get_request_initiator` -> `js-reverse_get_request_initiator`
- `get_websocket_messages` -> `js-reverse_get_websocket_messages`
- `take_screenshot` -> `js-reverse_take_screenshot`
- `new_page` -> `js-reverse_new_page`
- `navigate_page` -> `js-reverse_navigate_page`
- `select_page` -> `js-reverse_select_page`
- `select_frame` -> `js-reverse_select_frame`
- `pause/resume` -> `js-reverse_pause_or_resume`

If the tool name prefix changes in the future, update this section first; do not guess on the fly during execution.

### Positioning of jshookmcp

- Role: the enhanced execution surface of `js-reverse`, not an independent master controller
- Good for: browser automation, CDP debugging, JS Hook, network interception, SourceMap reconstruction, AST-assisted understanding
- Call prerequisite: first download `@jshookmcp/jshook` and register it into the MCP client configuration, then ensure that the server is enabled
- Recommended entry: still follow `Observe → Capture → Rebuild`, only preferring jshookmcp's browser and Hook capabilities during the `Observe/Capture` phases
- Relationship with anything-analyzer: both can do browser/network-side evidence collection; anything-analyzer leans more toward packet capture and HTTP analysis, while jshookmcp leans more toward the JS runtime, CDP, Hook, and source understanding

## Core Principles

- `Observe-first`
- `Hook-preferred`
- `Breakpoint-last`
- `Rebuild-oriented`
- `Evidence-first`

Observe the page first, then do minimal sampling, then do local environment reconstruction; do not skip evidence collection and guess the environment directly.

## Five-Phase Workflow

### 1. Observe

Goal: first confirm the target request, related scripts, and candidate functions; do not guess the environment.

Default actions:

- Open the target page with `js-reverse_new_page` or `js-reverse_navigate_page`
- Find the target request with `js-reverse_list_network_requests`
- Trace back the call source with `js-reverse_get_request_initiator`
- Narrow the script range with `js-reverse_list_scripts` and `js-reverse_search_in_sources`

MUST produce:

- Target request URL or characteristics
- initiator clues
- Suspicious script URLs
- Initial task record

### 2. Capture

Goal: do minimally invasive sampling on the target request to obtain parameter samples, call order, and runtime evidence.

Rules:

- Prefer `js-reverse_break_on_xhr`
- Prefer `js-reverse_evaluate_script` for lightweight runtime observation
- After a hit, first look at `js-reverse_get_paused_info`
- Use `js-reverse_set_breakpoint_on_text` only when necessary

### 3. Rebuild

Goal: organize page evidence into locally iterable Node reproduction material.

Rules:

- Local environment reconstruction MUST be based on page observation evidence
- Speculative reconstruction of `window/document/navigator/crypto/storage` is not allowed
- Record only one minimal causal patch decision at a time

### 4. Patch

Goal: drive environment reconstruction by errors and the first divergence until the local script stably produces the target parameters.

Rules:

- First see what is missing, then patch what is missing
- Make only one minimal patch decision at a time
- Re-test immediately after each patch
- Write every patch into the task record

### 5. DeepDive

Goal: after the local run succeeds, do deobfuscation, control-flow recovery, and business-logic refinement.

Rules:

- If the current task only needs to produce a signature, this phase can be downgraded
- If the algorithm chain is to be reused long-term, this phase MUST be done
- Issue #65 obfuscation bypass (U–AV §4): JSVMP (AD) → `E-js-vmp`; CFF + string array (AE) → `E-js-deobf`; DevTools/debugger anti-debugging (AF) → `E-js-anti-debug`. For the complete trigger table see `../reverse-engineering/references/nonpe-format-cookbook.md`; for AST details still use `references/ast-deobfuscation.md`

## Execution Requirements

- Every important step MUST be written into the local task artifact
- If you cannot explain why a tool is being called, do not call it
- Prefer using the ready-made MCP capabilities of `js-reverse_*` or jshookmcp to collect evidence directly, rather than writing scripts first to rebuild the capability
- On failure, fall back according to `references/fallbacks.md`
- Output follows `references/output-contract.md`

## Required Reading / References

- Automation entry: `references/automation-entry.md`
- Parameter defaults: `references/tool-defaults.md`
- Task input template: `references/task-input-template.md`
- MCP-specific task orchestration: `references/mcp-task-template.md`
- Task artifacts: `references/task-artifacts.md`
- Local reproduction: `references/local-rebuild.md`
- Environment reconstruction: `references/env-patching.md`
- Node reproduction: `references/node-env-rebuild.md`
- Instrumentation: `references/instrumentation.md`
- AST deobfuscation: `references/ast-deobfuscation.md`
- Non-PE/JS obfuscation cookbook U–AV: `../reverse-engineering/references/nonpe-format-cookbook.md` (AD/AE/AF)
- Fallbacks: `references/fallbacks.md`
- Output contract: `references/output-contract.md`

---

## Routing Context

**Upstream entry**: `skills/SKILL.md` (master control), `routing.md`
**Upstream alternatives**:
- The browser tools of anything-analyzer MCP (port 23816) can serve as a substitute or supplement
- jshookmcp can serve as the stronger browser/CDP/Hook/Network/SourceMap/AST execution surface
- `reverse-engineering/SKILL.md` (if the target is not front-end JS)

**Downstream exits**:
- Needs environment reconstruction → `references/env-patching.md`
- Needs local reproduction → `references/local-rebuild.md` / `references/node-env-rebuild.md`
- Needs deobfuscation → `references/ast-deobfuscation.md`
- Fall back when stuck → `references/fallbacks.md`

**Peer related modules**: anything-analyzer MCP (browser automation and HTTP capture capabilities can complement each other)

---

## On-Demand Bootstrap

The MCP capabilities this skill depends on can be installed through the unified bootstrap system; MCP client registration MUST explicitly select a target, and by default no client global configuration is written.

### Automation Capability Boundaries

| Capability | Can auto-register | Method | Notes |
|------|-----------|------|------|
| jshookmcp | ✓ | npm-mcp (started via npx) | Register after explicitly selecting Claude / Codex / Both |
| anything-analyzer | ✓ | local-http-mcp | Service can be started automatically; client registration must explicitly select |
| Node.js | ✓ | winget install | Runtime dependency |

### Bootstrap Methods

```powershell
# Install and register jshookmcp; Codex can be replaced with Claude or Both
powershell -File "<skill-root>\scripts\bootstrap-reverse.ps1" -Capability @('jshookmcp') -McpHostTarget Codex

# Register and start anything-analyzer
powershell -File "<skill-root>\scripts\bootstrap-reverse.ps1" -Capability @('anything-analyzer') -StartServices -McpHostTarget Codex
```

### Notes

- After `jshookmcp` is registered, that MCP server still needs to be **enabled** in the AI client before it can be called
- When `-McpHostTarget` is not passed, only the capability is installed/prepared and registration-required is returned; the Claude or Codex configuration is not modified
- `anything-analyzer` requires pnpm and the project source code; bootstrap will automatically clone and install dependencies
- If Node.js is not installed, bootstrap will first install Node.js 22 via winget

<br><br>## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I perform every step in the workflow (rather than only reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
