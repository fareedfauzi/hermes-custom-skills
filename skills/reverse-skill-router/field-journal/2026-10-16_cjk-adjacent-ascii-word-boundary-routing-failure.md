---
name: cjk-adjacent-ascii-word-boundary-routing-failure
description: When CJK text sits directly against an ASCII keyword, the \b boundary silently fails and routing falls back; both the .NET and Python engines are affected
metadata:
  type: project
---

# CJK text directly adjacent to an ASCII keyword breaks the \b word boundary (silent fallback in the routing layer)

**Date**: 2026-10-16
**Scenario category**: Other (tool/routing-layer defect, not target reverse engineering)
**Target**: The local reverse-engineering skill routing package itself (not an external target)

## Background

When invoking the router with a real Chinese task description, tasks that clearly belonged to one specific route landed on `fallback` (the generic fallback).
The official regression benchmark was all green (178/178), which means the defect was not in the rule content but in the **matching semantics**.

## Root cause

In both `.NET` (PowerShell `-match`) and Python 3 `re`, `\w` on Unicode strings **includes CJK characters**,
so `\b` (word boundary) **fails on both sides when a Han character sits directly against an ASCII keyword ⇒ word chars on both sides ⇒ no boundary ⇒ the assertion does not hold**:

```
input "analyze whether thisAPK is packed"
  CJK "ge" (CJK, \w) adjacent to "a"(ASCII, \w) ⇒ not a word boundary
  \bapk\b does not match ⇒ every rule that mentions this route misses ⇒ falls back to the fallback route
```

**Why the benchmark did not catch it**: all 103 existing Chinese test cases **separate ASCII keywords with spaces** (e.g. the spaced phrase "Android APK hardening"),
and never covered the real-world input habit of "Han characters directly adjacent". **The benchmark's coverage blind spot is more worth recording than the defect itself.**

## Measurements

| Engine | Before fix | After fix |
|------|--------|--------|
| PowerShell (.NET Regex) | 11/20 correct | 18/20 |
| Python (used by the bash routing entrypoint) | **0/8 correct** | **8/8** |

Both platforms read the same rule file ⇒ one fix covers both sides. The remaining 2 non-matches are **intentionally kept**:
bare `so` / `elf` (without a dot) do not match -- adding them would produce false positives on common English words.

## Fix

Replace every `\b` in `must` / `mustAll` / `exclude` with an **ASCII-only boundary assertion**:

```
\bX\b   ->   (?<![A-Za-z0-9_])X(?![A-Za-z0-9_])
```

Key points:
- **Touch only the regex fields**; `\b` inside `note` (descriptive prose) stays as-is (that is prose, not a regex).
- When deciding whether a given `\b` is a leading or trailing boundary, **look at the left neighbour first**: if the left neighbour is an ASCII word char ⇒ trailing boundary;
  otherwise, if the right neighbour is a word char ⇒ leading boundary. Measured behaviour: implementing it as "look at the right neighbour first" misjudges `ad\b.?cs` and the `.` never matches.
- After the change you MUST run the regression benchmark (this time 178 → 197, still all green).

## Pitfall log

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| JSON became invalid after replacement | On disk the regex `\b` is **3 characters** (escaped backslash + b); replacing 2 characters eats the `\` | Byte-level / exact match of the 3-character sequence | 20 min |
| Huge diff after editing the file | Python text-mode read/write converted line endings | **Binary read/write**, no line-ending conversion | 15 min |
| Benchmark all green but functionality broken | Benchmark cases did not match real input habits (spaced vs. unspaced) | Added 15 "no space" cases to lock the regression | 10 min |

## Reusable patterns

**Criterion for "all-green benchmark ≠ correct functionality"**: sample-run with **real user phrasing** (not test-case phrasing).
The real phrasing trait in this case is "no space between Chinese and English". Any text-matching system should ask:
"Are my test inputs and real user inputs the same with respect to **tokenization boundaries**?"

## Suggestions for this package

- Benchmark cases SHOULD explicitly include "both spellings of the same keyword (with space / directly adjacent)" as **paired cases**, avoiding a false green caused by one-sided coverage.
- If upstream accepts it, the rule layer SHOULD uniformly use `(?<![A-Za-z0-9_])` instead of `\b`, because this package targets **mixed Chinese/English** users.
- `references/` could gain a page on "Unicode word-boundary traps" (including the same issue on the JS side: JS `\w` is ASCII-only, so JS implementations do **not** have this bug -- inconsistent behaviour across three engines is itself a trap).

## Evolution actions

- [x] Added a pitfalls entry
- [x] Updated the routing matrix (R3 keyword gaps filled in at the same time)
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill docs

## Environment information

- OS: win32 x64
- Tool versions: PowerShell 5.1 / Node 26 / Python 3.10-3.14
- Target platform/version: local routing package v1.0.1

---

<!-- [evolution stats] New patterns this time: 1 (cross-engine Unicode word boundaries) | Toolchain issues fixed this time: 1 -->
