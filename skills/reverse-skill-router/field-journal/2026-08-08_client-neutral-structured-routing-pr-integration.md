# 2026-08-08 Platform-neutral structured routing PR integration

## Scenario classification

Code audit / toolchain maintenance / multi-platform routing

## Goal overview

Perform incremental-value review on multiple high-conflict PRs, then refactor the valuable parts into a platform-neutral core and integrate them.

## Scope summary (redacted)

- auth_basis: repository_owner_authorized
- network_profile: authorized_upstream_only
- asset_types: [source_repository, pull_request_refs, local_tests]

## Roles

- lead_role: lead
- specialists: [cae, doc]

## Full execution chain

1. Fetch PR refs from the remote and compare each PR against the current mainline in an isolated worktree.
2. First judge by incremental value, then use merge parents to preserve provenance, and resolve conflicts semantically.
3. Decouple structured routing from client integration, using JSON as the single source of truth shared by PowerShell/Bash.
4. For large PRs, take only the authorization gate and Bash parity, excluding client-specific and generated assets.
5. Run full routing, structural gates, language unit tests, syntax and manifest validation.

## Evidence chain summary (redacted)

| E-id | source_type | Reusable command pattern | Related Finding |
|------|-------------|----------------|--------------|
| E-001 | git diff | `git diff <main>...<pr-ref>` | F-001 |
| E-002 | regression | `test-routing.ps1` + coherence + smoke | F-001 |
| E-003 | unit tests | Python unittest + Node test + Bash parity | F-002 |

## Finding / Path summary

- top_finding: Client integration is not the core value of structured routing; a single source of truth and automated gates are.
- path_type: callflow
- path_one_liner: Any host → optional adapter → routing.json → cross-platform router → unified regression gate

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| Large PR mixes client manifests, GIFs, scripts and docs | concerns not separated | merge only the minimal cross-platform subset | medium |
| Bash router and PowerShell each hardcode their own data | two sources of truth inevitably drift | Bash reads the same JSON via Python | medium |
| New pin gate failed on first run | Kali manifest kept floating sources | pin the manifest and make the actual install command use the pin | medium |
| Gradle wrapper download interrupted by TLS | external network handshake anomaly | record it and retry in the final verification | low |
| Bash CaseName could write outside the work root | selective merge missed path constraints already present in PowerShell | add cross-platform equivalence checks and negative CI | medium |
| Authorization URL marked as offline | Bash default not aligned with PowerShell | network targets default to authorized_target_only; offline only for local samples | low |
| INDEX passed on dev machine, failed on clean clone | generator scanned gitignored local private modules | enumerate only Git-tracked SKILL.md | medium |

## Toolchain findings

Git merge parents preserve PR provenance while still allowing semantic deletion inside the merge commit. A supply-chain gate is only effective when manifest metadata and the actual install command are pinned together.

## Key code/commands

```text
git merge --no-ff --no-commit <pr-ref>
powershell -File skills/scripts/test-routing.ps1
powershell -File skills/scripts/verify-routing-coherence.ps1
bash skills/scripts/master-route.sh --hint "case review evidence graph"
```

## Improvement suggestions for this package

All client adapters live behind a separate boundary; writing client configuration into the core routing PR is forbidden. Large PRs MUST be split into core, adapters, demo assets and documentation.

## Reusable patterns/script snippets

Structured routing parity tests should cover at least ordinary routing, conflict-priority routing, and the most recently added routes, to prevent any platform entry point from lagging behind.

Run an old/new A/B on the same 163 benchmark cases: the old hardcoded implementation scored 137/163 (84.05%), the structured implementation 163/163 (100%). Only this kind of quantitative same-input comparison proves the refactor is a substantive improvement rather than mere file-count growth.

## Evolution actions

- [x] Updated the routing matrix
- [ ] Updated tool-index
- [x] Updated bootstrap-manifest
- [x] Updated sub-skill documentation
- [x] Added pitfalls entries
- [ ] No update needed

## Environment information

- OS: Windows (primary verification) + Linux CI definitions
- Tool versions: Git / PowerShell / Python 3 / Node.js / Bash
- Target platform/version: client-neutral repository core

## Redaction requirements

This entry does not contain real targets, credentials, internal addresses, or personally identifying information.

---
<!-- [Community contribution] Ready to push to mainline as instructed by the repository owner. -->
