# Skill Routing (Windows DFIR)

## Triggers and PRIMARY selection

| User intent / evidence | PRIMARY | Supporting skills | Notes |
|---|---|---|---|
| Windows DFIR investigation planning, artifact triage, timeline, report | `windows-dfir` | `dfir-pc` (execution), `digital-forensics` | This hub |
| Execute/list/hash/copy on <DFIR_HOSTNAME> | `dfir-pc` | `windows-dfir` if forensic interpretation needed | Do not route execution through this hub |
| Prefetch / Amcache / Shimcache / LNK / JumpList / SRUM / registry / EVTX / browser / USB | `windows-dfir` | `dfir-pc`, `digital-forensics` | Select by `references/artifact-index.md` |
| Memory dump analysis | `windows-dfir` | `dfir-pc`, `digital-forensics` | Volatility/MemProcFS selection; no live acquisition unless approved |
| Disk image analysis / mount | `windows-dfir` | `dfir-pc`, `digital-forensics` | Mount requires explicit approval; no mount without it |
| Malware sample static/dynamic/behavioral, YARA/Sigma authoring | `reverse-skill-router/malware-analysis` | `reverse-engineering`, `ida-reverse` | Qualified name needed (bare `malware-analysis` is ambiguous) |
| Binary reverse engineering/disassembly | `reverse-engineering` or `reverse-skill-router/ida-reverse` | `malware-analysis` | Preserve existing malware RE environment |
| Phishing/email header review | `email-security` | `windows-dfir` (document tools), `malware-analysis` | Check headers manually; no live mailbox collection without authorization |
| Threat hunting hypothesis/Sigma/SIEM validation | `threat-hunting` | `threat-intelligence`, `windows-dfir` | Use hypothesis-first; avoid offensive simulation on production |
| Public OSINT/IOC enrichment | `threat-intelligence` | `threat-hunting` | Use lead/corroborated/confirmed statuses |
| Cloud/M365 logs | `windows-dfir` | `dfir-pc`, `threat-hunting` | No offensive cloud-k8s workflow; offline export first |
| Generic report/documentation export | `docs-generator` | `windows-dfir` | Use DFIR report contract |

## Offensive skills — do NOT route DFIR work here

`windows-ad`, `identity-federation`, `cloud-k8s`, `database-security`, `pentest-tools`, `attack-chain`, `pwn-chain`, `edr-bypass-re` are offensive/assessment skills. They must not be loaded for evidence analysis, log interpretation, or reporting. Use only with explicit authorized offensive testing request.

## Approval gates

1. **Evidence collection** (live memory/disk, KAPE/ORC/Triager/Velociraptor, network capture, cloud API): requires explicit user authorization in the case scope. Prefer existing offline evidence.
2. **Elevation** (17 tools flagged NEEDS_ELEVATION in Phase 4A): state why and obtain approval before running elevated; never silently change privileges.
3. **Disk image mount** (OSFMount, Arsenal Image Mounter, FTK): approval required; mounting is not validation; do not mount during read-only validation.
4. **Destructive/file operations** on the workstation: follow `dfir-pc` confirmation rules; timeout = do not proceed.
5. **Cloud credentials/API**: do not configure or use credentials without explicit approval; no secrets in command lines or logs.

## Routing dry-run expectations (Phase 4B planning checks; Phase 4H playbooks implemented)

| Scenario | Expected PRIMARY | First references to load | Playbook (Phase 4H) | Execution? |
|---|---|---|---|---|
| Prefetch analysis | windows-dfir | artifact-index → tool-index (Execution/PECmd) → playbook-index | `playbooks/suspicious-process-execution.md` (WORKFLOW_VALIDATED) | Via `scripts/workflow/dfir_workflow.py` or safe runner only on registered synthetic/authorized evidence |
| EVTX investigation | windows-dfir | artifact-index (Windows Event Logs) → tool-index (EvtxECmd/Hayabusa) → playbook-index | `playbooks/windows-event-log-investigation.md` (WORKFLOW_VALIDATED) | Same |
| Memory forensics | windows-dfir | artifact-index (Memory) → tool-index (Volatility 3/MemProcFS) → playbook-index | `playbooks/memory-forensic-investigation.md` (BLOCKED) | No automated memory adapter; manual/approval only |
| Registry persistence | windows-dfir | artifact-index (Registry) → tool-index (RECmd/RegRipper/PersistenceSniper) → playbook-index | `playbooks/persistence-investigation.md` (WORKFLOW_VALIDATED) | Same |
| Timeline reconstruction | windows-dfir | artifact-index (all groups) → playbook-index → schemas/contracts §3–4 | `playbooks/timeline-reconstruction.md` (PARTIALLY_AUTOMATED) | Bounded normalized queries only; Phase 4I correlation not implemented |
| Suspicious binary analysis | reverse-engineering / reverse-skill-router/malware-analysis | malware-analysis workflow; ida-reverse as needed | N/A (specialist) | No execution during dry run |

Phase 4H adds objective-to-playbook selection through `scripts/workflow/dfir_workflow.py select --objective ...` (26 playbooks, all routing-validated) and persistent investigation state (`notes`, `hypotheses`, step statuses, resume/pivot). The 6 dry runs above remain planning-only checks in `tests/routing_dry_run.py`; they do not invoke SSH/tools.

## Known conflicts (proposed resolutions — not applied in 4B)

- `malware-analysis`: top-level (`/root/.agents/skills/malware-analysis`) and nested (`reverse-skill-router/malware-analysis`) differ. Proposal: keep one canonical copy, add a forwarding note/alias in the other, or remove the top-level symlink after approval. Not deleted/renamed now.
- `ida-reverse`: same duplicate-name collision. Proposal: same as above; reference qualified `reverse-skill-router/ida-reverse` in the meantime.
- `digital-forensics`: identical duplicate in both trees; proposal: keep top-level, remove nested duplicate only after approval.
- `dfir-pc` layout reference: refreshed in this phase to current inventory.
- Missing `../field-journal/`/`../tool-index.md` from top-level malware-analysis: proposal: symlink/copy the router `field-journal`/`tool-index.md` at `/root/.agents/skills/` or make references router-relative; preserve malware RE environment, no deletions without approval.
