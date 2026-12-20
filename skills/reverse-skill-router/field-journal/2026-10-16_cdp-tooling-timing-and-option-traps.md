---
name: cdp-tooling-timing-and-option-traps
description: Six classes of silent failure in a CDP forensics tool: navigation resets the Debugger domain, a low script count raises no alarm, options are missed on individual subcommands
metadata:
  type: project
---

# Six classes of silent failure in a CDP forensics tool (all exposed by one end-to-end drill)

**Date**: 2026-10-16
**Scenario category**: Other (quality problems in a self-built toolchain)
**Target**: Local CDP direct-connection forensics script (not an external target)

## Background

I ran an "end-to-end drill" on a self-built CDP tool -- not a formality, but running every capability it promises against a real site.
One drill exposed **6 defects**, of which **3 are "silent failures"**: no error, no crash, just quietly wrong or incomplete results.

## The six defects

### 🔴 High severity (silent failures)

**1. No alarm when the script count is low → wrong conclusion**
When the page sat on a subroute (`/notifications`, a 404 route), the SPA had loaded only **10 scripts**, whereas a full load has **42**.
Search still returned "**0 hits**" -- it looked like "this site doesn't have that thing", when in fact the scripts had simply never fully loaded.
**Fix**: raise an explicit alarm when the number of collected http(s) scripts is low (<20), and suggest "go back to the site's home page first, then search".

**2. Whole-page navigation resets the Debugger domain → data from the old page**
If you call `Debugger.enable` and start collecting **before** navigation, you get the **old page's** scripts; the new page's `scriptParsed` events are never received.
The observed symptom is extremely misleading: the page **has navigated successfully** (`location` is correct, `readyState=complete`, DOM normal),
yet the script count is still the old page's 10, **and no error is reported**.
**Fix**: the order MUST be "navigate first → wait for `Page.loadEventFired` → then enable + collect", exposed as a `--navigate <URL>` option.

### 🟡 Medium severity

**3-4. Wiring session capabilities "per command" → guaranteed misses**
`--then` (in-window trigger) was wired into only 4 subcommands, missing `search_in_sources`;
`--navigate` was added only inside the shared collection function, while `list_scripts` is an independent implementation that never goes through that path.
**Symptom**: the option is accepted but **silently has no effect** (the argument is passed, the behaviour is unchanged).
**Fix (structural)**: do not wire per command; move it into the `main` flow as **unified pre-processing** --
any subcommand (including future ones) then gets the capability automatically. That single change eliminated both defect classes 3 and 4.

**5. Forgetting to register `VALUE_OPTS` when adding a value-taking CLI option**
Symptom: the log shows values like "navigating to **true** first" -- the option degraded to a boolean and its value was discarded as a positional argument.
**This same trap has now been hit three times in this project** (`--host` / `--group` / `--navigate`).
**Fix**: express "which options take values" as a data-driven set, with a hard-coded comment above the set: "when adding an option, add it here too".

### 🟢 Low severity (self-introduced)

**6. Calling an undefined helper function** (`sleep` exists in another file, but not in this one).

## Reusable patterns

**"Silent failure" is far more dangerous than a crash**: a crash makes you stop and investigate immediately;
a silent failure lets you **keep working on top of a wrong result**, and the more "normal-looking" the conclusion, the more readily it is accepted.
**Self-test criterion**: any "collection" operation should have a **plausibility check on counts** (do the script count, entry count, and byte count fall in the expected range? alarm on deviation).

**"Per-command wiring" is a design defect, not an oversight**: adding capabilities command by command necessarily misses some as commands grow.
Any "cross-cutting capability that every subcommand should have" (logging, timeouts, navigation, triggering, authorization) belongs at a single entry point.

## Suggestions for this package

- If any tool in the package does "collection + search", it SHOULD **always report the collection size** in its output (e.g. `searched across N scripts…`),
  so downstream can see at a glance whether N is absurd.
- Drills (end-to-end drills) SHOULD be a routine step in tool delivery: **simply running through is an illusion; only running against real data exposes problems**.

## Evolution actions

- [x] Added a pitfalls entry
- [ ] Updated the routing matrix / tool-index / bootstrap-manifest / sub-skill docs

## Environment information

- OS: win32 x64 | Tool versions: Chrome 155 / Node 26 (native WebSocket)
- Target platform/version: modern SPA (bundled artifacts, no source maps)

---

<!-- [evolution stats] New patterns this time: 2 (silent-failure criterion / unified wiring of cross-cutting capabilities) | Toolchain issues fixed this time: 6 -->
