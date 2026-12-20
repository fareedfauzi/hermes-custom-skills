---
name: fidelity-verification-layering
description: Fidelity verification of a 1:1 rebuild needs three layers: implementation presence → numeric agreement → response-structure agreement. The first two can be all green and still miss field-level gaps
metadata:
  type: project
---

# Fidelity verification needs three layers (the first two all green, only the third catches the problem)

**Date**: 2026-10-16
**Scenario category**: Web / API (1:1 rebuild acceptance)
**Target**: `{target_domain}` (the original site) and its self-built rebuild

## Background

The rebuild had already been completed along a separate, independent path. To accept its fidelity, I deepened the checks layer by layer, and **each layer produced a different conclusion**:

| Layer | What is checked | Result |
|---|---|---|
| **L1 Implementation presence** | Are all endpoints/features present? | 22/22 full coverage → looks fine |
| **L2 Numeric agreement** | Do key constants match the original (tiers, coefficients, enums, time limits)? | **Character-for-character identical** (including self-check traces like "this used to be a 0.675 fitted value, now corrected per the original") → looks very thorough |
| **L3 Response-structure agreement** | Each endpoint's **response body field structure** | **3 discrepancies caught** -- one endpoint missing 8 fields, two others missing 2-3 each |

**Examples of L3 findings** (the general shape of this class of problem):
- Config endpoint: the rebuild returns 6 fields, the original returns 11 -- **missing** `usage` / `constants` / `uploadBlocked` / `suspendedUntil` / a second set of constants …
- Knowledge-base endpoint: **missing** `categories` / `quota` / `revealedToday` (quota and "number revealed today" -- the basis for the frontend's "how many more can I view")
- Asset endpoint: **missing** `total` / `quota`

**Why L1/L2 being all green still hides a problem**: L1 only asks "does it exist", L2 only asks "is the number right".
**Missing field structure** violates neither "has an implementation" nor "numeric correctness" -- it only becomes visible when the two **response body field sets** are placed side by side.

## Layered verification method (can be copied directly)

**The right way to do L3**: call **read-only endpoints** directly on the **logged-in** real page to capture the real response structure.

```js
(async () => {
  const out = {};
  const G = async (p) => {
    const r = await fetch(p, { credentials: 'include' });
    let j = null; try { j = await r.json(); } catch {}
    return { status: r.status, ok: j && j.ok,
             topKeys: j ? Object.keys(j) : null,
             dataKeys: j && j.data && typeof j.data === 'object'
               ? (Array.isArray(j.data) ? `[array ${j.data.length}]` : Object.keys(j.data))
               : null };
  };
  out['config'] = await G('/api/<service>/config');
  return JSON.stringify(out, null, 1);
})()
```
Then compute the **set difference** against the fields returned by the corresponding handler in the rebuild.

**Two kinds of information this also catches**:
- **Unified response envelope**: measured as `{ok:true, data}` / `{ok:false, error}` -- usable as a site-wide contract baseline
- **Parameter validation behaviour**: when a required parameter is missing, does it return **400 + `{ok:false,error}`** or **200 + empty array**? Both styles need to be aligned

## Security boundaries (MUST be observed when doing L3)

- **Call GET only**. Generating/revealing POST endpoints (`score` / `cards` / `convert` / `kb/:id/reveal` etc.)
  **consume quota or have side effects**; before scripting, you MUST run **one** call and check whether the response contains `charged` / `quota` fields;
  if it is billed, stop immediately and honestly tell the user how much was consumed.
- **Do not treat static extraction as conclusive**: the rebuild side's fields were statically harvested from code and may miss uncovered return branches,
  or the fields may be supplied by **another endpoint**. The report MUST state "needs confirmation from the other side, not conclusive".

## Reusable patterns

**The depth of acceptance determines what you can find**:
"does it exist" → "is it right" → "**does it look the same**".
The first two layers are cheap and easily all green, **and most likely to make you misjudge that "the rebuild is done"**;
the third layer requires hitting real endpoints, costs a bit more, but is often the real fidelity gate.

## Evolution actions

- [x] Added a pitfalls entry

## Environment information

- OS: win32 x64 | Tool versions: Chrome 155 / Node 26

---

<!-- [evolution stats] New patterns this time: 1 (three-layer fidelity verification) | Toolchain issues fixed this time: 0 -->
