# Timeline + WorkItem / Coverage

> Replayable operations record (the Z3r0 timeline idea) + coverage checkboxes (the WorkItem idea).  
> Everything lands under **`work/<case>/`** (gitignored by the repo), not in the skill package body.

## Directory conventions

```text
work/<case>/
  scope.md           # contract (ops/scope-contract.md)
  timeline.md        # append-only; editing historical entries is forbidden
  workitems.md       # work items and coverage
  evidence/          # raw artifacts (screenshots, pcap, logs)
  notes/
  report/            # final report draft or copy
```

Initialize:

```powershell
powershell -File skills\scripts\case-init.ps1 -Hint "full pentest" -CaseName "acme-2026"
```

## timeline.md format

Each record is **append-only**:

```markdown
## {ISO-8601} | {role} | {phase}
- action:
- command_or_ref:
- result_summary:
- artifacts: []      # relative paths under this case
- evidence_ids: []   # E-xxx when promoted
- decision_delta: [] # only decisions changed since the previous transition
- carry_forward_refs: [scope.md] # unchanged authoritative state is referenced, not re-serialized
- next:
```

**MUST NOT** delete or rewrite an existing `##` time block (to correct something, add a new entry + `corrects: {timestamp}`).

### Decision delta boundary

`scope.md`, `workitems.md`, and existing Evidence are the current authoritative state. `timeline.md` records transitions and does not copy a full snapshot.

- Every real stage/turn transition **MUST** write `decision_delta`; list only the decisions that actually changed from the previous state to the current state and that affect subsequent actions. Write `[]` when nothing changed.
- Unchanged route, auth, scope, network profile, tool capability, and existing hypothesis/Evidence **MUST NOT** be re-expanded for handoff; reference the authoritative files or entries in `carry_forward_refs`.
- The consumer **MUST** resolve `carry_forward_refs` first, then overlay `decision_delta` onto the working context; it must not treat the delta as the complete state.
- A genuine decision boundary exists only when there are two or more materially different, evidence-supported branches and the user's choice would change the next action; deterministic transitions continue directly, and context is not restated just to manufacture a menu.

Representative transition: `Triage -> Static`; if auth/scope/route are unchanged, record only `decision_delta: [phase=triage->static]` and inherit the rest of the state via `carry_forward_refs: [scope.md, evidence/E-triage.md]`.

## workitems.md template

```markdown
# Work Items

| ID | title | role | targets | surface | status | evidence | notes |
|----|-------|------|---------|---------|--------|----------|-------|
| WI-001 | Port scan edge | cie | {ip} | network | done | E-001 | |
| WI-002 | Auth bypass check | cpe | /api/login | web | blocked | | need creds |

status: pending | in_progress | blocked | done | cancelled

## Coverage
- [ ] Recon complete for in_scope assets
- [ ] Critical/High candidates triaged
- [ ] Validated findings have Evidence
- [ ] Path documented (attack/call/solve)
- [ ] Timeline continuous (no silent gaps >1 major phase)
- [ ] Report exported via docs-generator
- [ ] field-journal written (anonymized)
```

## attack-chain / pentest hooks

| Skill | MUST |
|-------|------|
| `attack-chain/` | Multi-phase tasks create a case directory; update workitems + timeline at the end of each phase |
| `pentest-tools/` | At least 1 timeline entry after each tool batch run; discovery → Evidence draft |
| Other RE skills | Timeline recommended; at minimum complete the Evidence chain before producing the report |

## Specifics

- Agent-friendly plain text, diff/review friendly  
- Cross-referenceable with tool-index command paths  
- No dependency on WebSocket live streaming; paste the timeline into the report when needed  
