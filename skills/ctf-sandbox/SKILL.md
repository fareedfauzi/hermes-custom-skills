---
name: ctf-sandbox
description: Thin PRIMARY for CTF / AWD / lab range multi-type orchestration. Hands off to the sidecar CTF-Sandbox-Orchestrator. Use when the user says CTF, AWD, lab range, or competition challenge and no more specific pwn/APK/IDA route already won.
---

# CTF sandbox entry (sidecar, not a second router)

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Run `../scripts/case-init.ps1`; before `auth.status=granted` you MUST NOT ACT against the real external network. For competitions/lab ranges use `-NetworkProfile lab` or `offline`.
2. `NOW`: Open `../../CTF-Sandbox-Orchestrator/ctf-sandbox-orchestrator/SKILL.md` under the pack root and continue following its sandbox assumptions.
3. `MUST NOT` write the 40+ `competition-*` sub-skills into `routing.json`. This entry is only a single PRIMARY gate.
4. `ACT`: Let the orchestrator pick a downstream `competition-*`. When the concrete challenge type is already clear (pwn/ROP, APK, IDA), an earlier rule in `routing.json` should already have won; do not grab it.

## Why a Separate Layer

`CTF-Sandbox-Orchestrator/` is a **GPL sidecar package** whose authorization defaults to inside the sandbox. The core routing package remains MIT + the `scope.md` gate. This skill only serves as a keyword entry point; it does not merge the competition tree into the core.

## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I go through case-init / scope first, rather than treating "the user said CTF" as authorization for the external network?
- [ ] Did I open the sidecar orchestrator, rather than treating the 40 sub-skills as PRIMARY?
- [ ] If the task is actually pwn/APK/IDA, did I let the more specific PRIMARY take over?
