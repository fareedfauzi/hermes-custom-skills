---
name: apk-reverse
description: "SUPERSEDED (Phase 5A, 2026-12-18): consolidated into the central `malware-re` skill. Do not load this skill directly for analysis work - load `malware-re` instead. The references/ and scripts/ subdirectories below remain valid deep-link targets."
---

# apk-reverse - consolidated into `malware-re`

This skill was consolidated on 2026-12-18 (Phase 5A) into the central skill
`/root/.hermes/skills/malware-re/`. Load `malware-re` for all malware
analysis and reverse engineering work; it routes to the Phase 4 knowledge
base (`/opt/security-tools/knowledge/malware-re/`) and the bounded
recursive orchestrator `hermes-engine`.

- Unique content absorbed or preserved, and where each copy's material
  lives: `/root/.hermes/skills/malware-re/references/consolidation-map.md`
- Pre-consolidation backups (full trees, sha256-manifested):
  `/opt/security-tools/audits/malware-re-phase5-skill-backups/`
- `references/` and `scripts/` in this directory are UNCHANGED; nothing
  was deleted and every historical deep link still resolves.
- Where the two pre-consolidation copies disagreed on safety posture, the
  central skill prevails: static-only on this host, no MCP, no sandbox or
  dynamic execution without separate authorization, `hermes-ida` manual
  escalation only.
- This file intentionally contains no analysis instructions.

## Preserved contract fields (router coherence anchors)

`E-android-hidden-icon-manifest` `nonpe-format-cookbook`

(Anchors preserved via
`/root/.hermes/skills/malware-re/references/consolidation-map.md` and the
unchanged `references/` files in this directory.)
