# Consolidating overlapping skills in the shared tree

Procedure for merging duplicated or divergent skills in this deployment's
shared skill tree. Verified during a 16-skill, two-location consolidation.

1. **Resolve the physical topology before touching anything.** Entries
   under `/root/.hermes/skills/<name>` may be symlinks into
   `/root/.agents/skills/<name>` — one physical store behind per-name
   links. `ls -la` + `readlink` first: a tar of a symlinked path captures
   only the link, not the content. Back up the REAL directories with
   per-artifact sha256 manifests.
2. **Expect divergent copies.** Same-named skills at top level and under
   a router package usually diverge (and carry files present on only one
   side, sometimes disagreeing on safety posture) — diff every pair and
   record per-copy hashes before deciding what survives where.
3. **Replace only SKILL.md bodies with redirect stubs** (frontmatter
   description marked SUPERSEDED, absolute pointers to the central
   skill, backups, and the disposition map). Keep `references/`,
   `scripts/`, and nested skills byte-identical so deep links,
   tool-discovery scripts, and historical citations keep resolving —
   stubs must use absolute paths so they resolve from every location the
   name is reachable from.
4. **Keep the router SSOT unchanged** (`config/routing.json`): routing
   and coherence scripts hard-code names and paths. Add banner notes to
   the router's SKILL.md / MASTER-ROUTING.md instead of editing rule
   rows.
5. **Regenerate the generated index, never hand-edit it.**
   `pwsh -NoProfile -File scripts/extract-summaries.ps1` is
   PowerShell-only but Linux-runnable where pwsh is installed; `-Check`
   is the sync gate. Its "not a git repository" stderr is the by-design
   filesystem-scan fallback, not a failure.
6. **Satisfy grep-based coherence gates without restoring
   instructions.** Gates assert template fields inside SKILL.mds; add a
   "Preserved contract fields" section to the stub listing the expected
   anchor strings with pointers to the content's new home. Re-run the
   gate and classify every remaining failure as consolidation-caused or
   pre-existing; report pre-existing failures verbatim instead of
   "fixing" unrelated layout assumptions.
7. **Verify the live effect, not just the files.** The installed skill
   index should show SUPERSEDED descriptions and stop listing colliding
   duplicate names; load the central skill with skill_view to confirm
   discovery, description routing, and linked references.
8. **Record everything**: pre-change backups, before/after hashes, and
   a per-skill disposition map inside the central skill's references/.
