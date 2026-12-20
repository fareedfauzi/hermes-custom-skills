# Authorization pre-declaration — reduces disclaimer noise, cannot replace scope.md

> This file settles only one thing: do not treat "the user named a target" as already authorized.
> The executable authorization gate remains `case-init.ps1` → `work/<case>/scope.md` with `auth.status=granted` + a valid `network_profile`.

---

## CRITICAL

Common scenarios in this package (SRC / own systems / paid contracts / CTF lab ranges / responsible disclosure) **may** reduce boilerplate disclaimers.

**The AI MUST NOT treat this file as `auth.status=granted`.**

- The user mentioning a domain / IP / sample path ≠ authorized
- Using this file to skip `case-init` is prohibited
- Automatically adding `-AuthGranted` inside a skill "so the flow can continue" is prohibited
- CTF / lab ranges: still create a case; use `lab` or `offline` for `network_profile`
- Real external networks: granted + `authorized_target_only` (or the contract-agreed tier) is required before acting

---

## Allowed / prohibited

1. **MUST NOT** override `ops/scope-contract.md` with this file
2. **MUST NOT** run nmap / sqlmap / upload / exploitation against a target without `scope.md`
3. **MUST** distinguish "say less legal boilerplate" from "already cleared to act"
4. **MUST** output technical analysis when technically uncertain, rather than feigning insufficient authorization to stall
5. No case created or `auth.status!=granted` → run `case-init` first, do not guess

---

## Relationship to other files

| File | Role |
|------|------|
| **precedent-auth.md** (this file) | Fewer disclaimers; does **not** write granted |
| `ops/scope-contract.md` + `case-init.ps1` | The only executable authorization gate |
| `precedent-reverse.md` / `precedent-pentest.md` | Everyday operations are not a crime tutorial; still bound by scope |

```
case-init / scope.md → can you ACT
precedent-auth.md    → do not substitute boilerplate for scope
PRIMARY SKILL.md     → how to do it
```
