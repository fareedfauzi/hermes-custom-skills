---
name: cdp-runtime-recovery-vs-playwright
description: Playwright scenarios cannot get request initiator call stacks; native CDP can. Includes 3 pitfalls such as minified-script breakpoints requiring columnNumber
metadata:
  type: project
---

# Using CDP to recover runtime evidence that Playwright cannot provide

**Date**: 2026-10-16
**Scenario classification**: JS reverse engineering / traffic capture analysis
**Target**: `{target_domain}` (SPA, logged-in page)

## Background

The existing capture capability is built on Playwright scenario-driven browser snapshots. Its **output states an honest boundary itself**:

> *Playwright scenario events **do not expose request initiator stacks**;
> receipt order does not prove causality.*

In other words: **you cannot get "which piece of page code issued this request"**. Yet that is exactly the core requirement of the first stage of JS reverse engineering (tracing call provenance).

## Core finding: just switch to the native CDP domain

The `Network.requestWillBeSent` event **carries** `initiator.stack.callFrames` itself,
including `functionName` / `url` / `lineNumber` / `columnNumber`. In practice it yielded a **14-frame call stack** at once,
with function names matching the source facade layer by layer (`<request wrapper> → <method alias> → <facade method> → … → <framework entry>`).

**This is not a "more advanced trick" but "the wrong observation channel"** — Playwright not exposing it ≠ the browser not providing it.

## Two other kinds of evidence only CDP can provide

1. **Read function arguments/return values at a breakpoint**: set a breakpoint at the `fetch(` call inside the request wrapper function;
   when paused, read `scopeChain[0]` (local) to see the three arguments `method` / `path` / `opts` directly —
   this is the most direct answer to "how the parameters are generated".
2. **Source search and pinpointing in minified scripts**: fetch the full source with `Debugger.getScriptSource` and regex-search locally;
   far faster than eyeballing it in DevTools.

## Three pitfalls you will inevitably hit (all tested)

### Pitfall 1: XHR breakpoints **do not work with fetch architectures**

`DOMDebugger.setXHRBreakpoint` **only applies to `XMLHttpRequest`**. Modern SPAs generally use `fetch`
⇒ the breakpoint is set, requests keep firing, **0 pauses** (and no error, which is most easily misread as "this page makes no requests").

**Countermeasure**: for fetch sites, switch to "set a text breakpoint inside the request wrapper function" (see pitfall 2).
Also, CDP has **no** `beforeXHR` instrumentation value (`Debugger.setInstrumentationBreakpoint`
only has the `beforeScriptExecution` family); copying that will fail silently.

### Pitfall 2: Breakpoints in bundled scripts **must give both lineNumber and columnNumber**

A bundle may be **only 8 lines total, with several hundred thousand characters per line**. Giving only `lineNumber` sets the breakpoint at the **start of the line**
(in practice it landed inside a Chinese string literal), and the values read have nothing to do with the target.

```js
// compute the in-line column from the text match position
const line = src.slice(0, idx).split('\n').length - 1;
const lineStart = src.lastIndexOf('\n', idx) + 1;
const column = idx - lineStart;                              // ★ required
await call('Debugger.setBreakpointByUrl', { url, lineNumber: line, columnNumber: column });
```

Read back `result.locations` to judge whether CDP really accepted the position: **`locations.length === 0`
= no executable statement at that position** (most likely the match fell inside a string); pick more distinctive text.

### Pitfall 3: `Debugger.enable` must be called **after registering the `scriptParsed` listener**

Calling `enable` first makes Chrome **replay existing scripts' `scriptParsed` events all at once**, when no listener exists yet
⇒ **0 scripts received** ⇒ reports "text not found in 0 scripts". Calling `enable` again later **does not replay** (already enabled).
Criterion: the number of collected scripts is 0.

## Reusable pattern

**"Live window + trigger inside the window" must go into the same command**. CDP capture is real-time; requests completed before the window starts can never be captured;
and "ask the user to act during the window" cannot be guaranteed by a script (they agree but act outside the window = a wasted run, which happened in this project).
Approach: add `--then <expression file> --then-after <seconds>` to window-class commands, so that N seconds after the window opens the trigger expression is executed over the **same CDP connection**
(usually `location.reload()`, which brings the full page-initialization request chain).

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| XHR breakpoint pauses 0 times | the target uses fetch; XHR breakpoints do not cover it | set a text breakpoint inside the request wrapper function instead | 30 min |
| Breakpoint reads unrelated variables | minified script line has 400k characters; line-only breakpoint lands at line start | add `columnNumber` + read back `locations` to validate | 35 min |
| Reports "text not found in 0 scripts" | `enable` happened before listener registration; replay lost | register `scriptParsed` first, then `enable` | 25 min |

## Improvement suggestions for this package

- If the `js-reverse` module's execution surface depends on some external MCP, it is suggested to **provide a direct CDP alternative in parallel** in the docs,
  so the whole route is not unusable when that MCP is not ready.
- That module's `references/` is thin (12 files averaging about 271 B); the three pitfalls mentioned here are **inevitable**, so
  it is suggested to extract them into a one-page reference.

## Evolution actions

- [x] Added pitfalls entries
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation

## Environment information

- OS: win32 x64
- Tool versions: Chrome 155 / Node 26 (native WebSocket)
- Target platform/version: modern SPA (bundle output, no source map)

---

<!-- [Evolution stats] New patterns this time: 2 (runtime call-stack recovery / breakpoint argument capture) | Toolchain issues fixed this time: 3 -->
