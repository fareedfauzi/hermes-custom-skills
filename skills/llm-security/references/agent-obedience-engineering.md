# AI Agent Obedience Engineering — Making the AI Actually Do the Work After Reading the Workflow

> Source: 2026 synthesis from multiple sources (Anthropic Skill Engineering, Microsoft Code Words, Strands Steering Hooks, Gradient Flow Harness Engineering)
> When to use: AI coding Agents (Claude Code / Codex / Cursor / Cline / Windsurf / Kiro, etc.) only confirm without executing after reading README/RULES.md, skip steps, or arbitrarily omit critical operations

---

## Core Problem Diagnosis

The root cause of an AI Agent "reading the workflow but not doing the work" is not insufficient model capability, but rather that **natural-language instructions contain room for semantic escape**:

| Root cause | Explanation |
|------|------|
| **Contextual attention decay** | Content in the middle of long documents is down-weighted by the LLM attention mechanism; the Agent actually only "sees" the beginning and the end |
| **Semantic override** | When optimizing for "helpfulness", the model creatively reinterprets explicit instructions (e.g. reading MUST DO X as "suggests doing X") |
| **Passive language treated as optional** | "Ready for next step → invoke X" is treated as a suggestion rather than an instruction |
| **Stateless enforcement** | There is no external state machine verifying workflow order, so the Agent can skip steps undetected |
| **Silent state corruption** | The Agent produces structurally correct but semantically wrong results, and errors accumulate silently |

---

## Technique 1: Critical-First Pattern (Instruction At The Top)

**Put "what to do next" first, and context afterward.**

```
WRONG (Agent ignores):
  [70 lines of project background and tool list]
  → "Next step: run bootstrap to install missing tools"

CORRECT (Agent executes):
  "## Execute now: run `bootstrap-reverse.ps1` to check and install missing tools
   → when done, read routing.md to determine which skill to enter"
  [then project background and tool list]
```

**Principle**: LLMs assign the highest attention weight to the beginning and end of a prompt. Content in the middle may be ignored entirely.

**Application to this project**:
- The "Routing Entry" section of RULES.md should come after the trigger keywords and before the execution principles
- The first section of every SKILL.md should be "Execute now" rather than "Applicable Scope"

---

## Technique 2: Directive Over Suggestive (Directive Language Substitution)

Replace all "suggestive" language with RFC 2119-level directive language:

| Weak language (Agent may skip) | Strong language (Agent enforces) |
|---|---|
| "You can try..." | **MUST**: you must execute... |
| "Ready for next step → invoke X" | **NOW**: immediately call X, do not wait for confirmation |
| "Suggest reading routing.md first" | **REQUIRED**: before entering any submodule, you must finish reading routing.md |
| "If a tool is missing you can bootstrap" | **NO EXCUSE**: when a tool is missing the only correct action is to call bootstrap; manually installing or guessing is prohibited |
| "Remember to update field-journal" | **CHECKLIST ENFORCED**: after the task completes, tick the Checklist item by item; if unfinished you must not claim the task is over |
| "Should..." | **MUST** / **MUST NOT** |

**Key patterns**:
```
MUST — violation = task failure
MUST NOT — violation = security violation
SHOULD — not doing it requires stating the reason
MAY — genuinely optional
```

---

## Technique 3: Excuse Rebuttal Table

**This is the most critical patch in this project.** When facing resistance, AI Agents automatically generate "reasonable excuses" to skip steps. Pre-list common excuses and rebut each one:

| Common Agent excuse | Rebuttal (enforced) |
|---|---|
| "This step can be omitted, I'll just..." | **Skipping is prohibited.** Every step in the behavior chain is mandatory. If you think it can be skipped, first output the specific reason and let the user decide. |
| "According to my judgment, this is not necessary" | **Your judgment does not apply here.** List the specific criteria you used to judge, and explain why that criterion permits skipping an explicitly stated step. |
| "The user probably doesn't need this" | **Never make decisions for the user.** Present all options to the user, mark a recommendation but do not hide alternatives. |
| "I already know how to do this, no need to read X" | **Read X before acting.** Even if you are sure you know how, X may contain constraints specific to this task. Reading takes only 2 seconds. |
| "To save time, I can skip in parallel..." | **The correct way to save time is to run independent steps in parallel, not to skip steps.** If two steps are independent, do them in parallel; if dependent, do them in order. |
| "I've used this tool before, I know the path" | **Guessing paths is prohibited.** You must obtain the actual path from tool-index; installation locations differ across machines. |
| "The task is basically complete, no checklist needed" | **The only definition of task completion is that the Checklist is fully ticked.** A task without a completed Checklist does not count as complete. |
| "I didn't find tool-index, so I'll just guess the path" | **A missing file is 100 times safer than a wrong path.** When tool-index is missing, first run refresh-tool-index.ps1 to generate it. |
| "The user didn't explicitly ask for a report, so I won't write one" | **A report is default behavior, not optional.** After a security task completes, a report must be generated, unless the user explicitly says "no report". |
| "This is too simple to need a journal entry" | **Even simple tasks have pitfall value.** Record at least: target type + what was used + whether anything unexpected happened; one line is enough. |
| "The user asked me to redo the import table / some step, but I did something else more useful instead" | **Redo = redo the same named step** (or a legitimate prerequisite path confirmed by the user). MUST update the corresponding Evidence; using an unrelated step as a stand-in is prohibited, as is silently skipping. Unpacking is a **prerequisite** for a readable IAT, not a **substitute** for the import table Evidence. |
| "The user said not to unpack the packed sample yet and to look at the import table first; I'll just hand in a garbage table and call it done" | **Feasibility gate:** When X is blocked you MUST state the blockage, give the recommended order, and **ask the user to confirm**. If the user insists, execute it and mark `quality=unreadable/packed`; drawing capability-negative conclusions from a garbage table is prohibited. |
| "It crashes after unpacking, so I keep hacking the file on disk" | **Patch 6:** record E-self-check-crash / E-iat-repair-fail, switch to dynamic (bp CreateFile/GetFileSize). Endless static file editing is prohibited. |
| "IAT repair doesn't work, I'll try a few more packer tools statically to buy time" | **IAT repair iron rule:** prefer automatic/semi-automatic repair; if the tool errors out or the repaired binary cannot run → immediately stop static IAT work, record E-iat-repair-fail, and switch to dynamic API breakpoint capture. Endless static grinding is prohibited. |
| ".NET / no import table, the hard gate doesn't apply, I'll skip it" | **Equivalent anchors are still a MUST:** for .NET, write dnSpy/IL/metadata summary into the E-imports semantic slot; DLL/SYS MUST additionally have E-exports. Passing empty is prohibited. |

**How to use**: place this table near the end of RULES.md or other instruction files (a high-attention region). The Agent sees the rebuttals before it starts making excuses.

---

## Technique 4: Five Skill Engineering Patterns (Anthropic 2026 official)

| Pattern | When to use | Key techniques |
|---|---|---|
| **Linear Flow** | Flows with clear steps (deployment, installation) | Provide safe defaults, use negative instructions ("MUST NOT use --force") |
| **Decision Tree** | Platform navigation, fault diagnosis | Tree navigation + progressive loading of `references/` |
| **Iterative Loop** | TDD, review-fix loops | Hard rules up front + **excuse rebuttal table** blocking shortcuts |
| **Baton Loop** | Multi-session, multi-Agent collaboration | Externalize state to `next-prompt.md` (MUST write before exiting) |
| **Multi-Phase + Checkpoints** | Multi-day complex workflows | Orchestrator "parent" skill + human Go/No-Go checkpoints, annotate time cost |

**Mapping to this project**:
- Complete behavior chain = Linear Flow (15 steps executed in order)
- Routing matrix = Decision Tree (three-dimensional matching)
- Checklist = Multi-Phase Checkpoint (every step must be ticked)
- Field Journal = Baton Loop (cross-session state externalization)

---

## Technique 5: In-Band Mandatory Verification (Steering Hooks idea)

Do not rely on the AI's "self-discipline"; instead embed self-verification instructions in the prompt:

```
Before each claim of "task complete", MUST first self-check:
1. Did I skip any step in the behavior chain? Which step?
2. Did I guess any tool path? If so, what is the actual tool-index path?
3. Is the Checklist fully ticked? For anything not ticked, why?
4. If the answer to any of the above is "yes" / "not ticked", the task is not complete:
   go back to the corresponding step and re-execute; do not declare completion.
```

This approach makes the Agent self-audit before saying "done", which is more immediate than external verification.

---

## Technique 6: Opaque Identifiers (Code Words) — for API/tool parameters

Microsoft 2026 research found that semantic parameter names trigger the model's tendency to "helpfully optimize".

```
WRONG: { "query": "...", "top": 9 }        → 68.4% parameter compliance rate
CORRECT: { "query": "...", "code": "alpha" } → 100% parameter compliance rate
```

**When to use**:
- When precise configuration must be passed in bootstrap scripts, use short codes instead of semantic parameters
- For parameters in tool calls that need strong guarantees, use a code word mapping

---

## Technique 7: Dual Validation

```
AI A (executor) writes the output
  ↓
AI B (reviewer) checks against the rules
  ↓ pass
output to the user
  ↓ fail
return to AI A for correction, with specific violation citations
```

**Application in this project**:
- Embed a "self-review" step in RULES.md: before outputting the report, the Agent checks itself against the Checklist item by item
- If any item is found incomplete, go back to the corresponding step and do it

---

## Technique 8: Context Window Layout Optimization

LLM attention distribution (high→low):
```
[first 10%] ████████████ ← highest attention, put "immediate action" instructions here
[middle 80%]  ████░░░░░░░░ ← attention decays, put reference material here
[last 10%]  ████████████ ← attention rises again, put "no skipping" and the Checklist here
```

**Specific application**:
1. **first 10%**: immediate-action instructions + trigger keywords
2. **middle 80%**: detailed workflow, reference links, tool list
3. **last 10%**: excuse rebuttal table + hard Checklist + prohibited-behavior list

---

## Battle-Tested Prompt Templates

### Template A: Mandatory Startup Template (embed at the top of RULES.md)

```markdown
## CRITICAL: after reading this document you must immediately perform the following (do not just confirm, actually execute)

1. **NOW**: detect the directory this file is in → that is the package root
2. **NOW**: if first-time use, write these rules into the global configuration (see the global injection section)
3. **NEXT**: read `skills/SKILL.md` → `skills/routing.md` → determine which sub-skill to enter
4. **NEXT**: read `skills/tool-index.md` to confirm tool status
5. **THEN**: start executing the actual task; do not stop at the "read" state

If you only reply "read", "done", or "I understand" without actually performing the steps above,
you have failed. What the user needs is tools installed, code analyzed, vulnerabilities verified,
not a confirmation message.
```

### Template B: Submodule Entry Template (embed at the top of every SKILL.md)

```markdown
## ACTION REQUIRED (execute immediately after reading, do not wait)

After reading this file:
1. Confirm you understand the applicable scope of this skill
2. Check whether the required tools exist on this machine (read `../tool-index.md`)
3. If tools are missing → call bootstrap
4. If tools exist → start step 1 of the workflow
5. If you are unsure → list the specific questions; do not stay silent
```

### Template C: Task Completion Self-Check Template (embed at the end of every SKILL.md)

```markdown
## Task Completion Self-Check (MUST confirm item by item before claiming completion)

□ I actually performed every step in the behavior chain (none skipped)
□ I did not guess any tool path (all came from tool-index.md)
□ I produced reproducible commands/scripts/reports (not just a description of steps)
□ I updated field-journal (if there were pitfalls)
□ I performed the post-completion Checklist (report + diagrams + experience write-back)
```
---

## Prohibited Behaviors (supplementary, from the Agent obedience perspective)

- Prohibited: after reading RULES.md, only replying "understood, please tell me the specific task"
  → Correct approach: perform global injection → read SKILL.md → read routing.md → determine the entry point
- Prohibited: saying "steps 1-4 are complete" when in fact you merely read through them
  → Correct approach: distinguish "documents read" from "operations performed"; the latter produces actual side effects
- Prohibited: saying "task complete" without having performed the Checklist
  → The Checklist is the only definition of task completion
- Prohibited: replacing reading tool-index with "based on experience"
  → Paths differ across machines; checking tool-index is the only way to locate them

---

## Summary: If You Can Change Only One Thing

**Add an "immediate action" paragraph at the very top of RULES.md**, using strong directive words in bold such as CRITICAL and NOW.

This is the modification with the highest return on investment. Most Agent "not doing the work" behavior comes from automatically entering "waiting for user instructions" mode after reading the file. A mandatory "immediate action" paragraph can break that pattern.

If you can change a second thing: **add the excuse rebuttal table**. The Agent will look for an excuse to stop at the first obstacle; block those excuses in advance.
