# 2026-08-14 Windows PowerShell native command exit code PR review

## Scenario classification

Other (toolchain, supply-chain bootstrap script, open PR review)

## Goal overview

Evaluate a bootstrap-script PR pinned to a source and commit, and verify whether it stays fail-closed under Windows PowerShell 5.1 without falsely rejecting a legitimate checkout.

## Scope summary (redacted)

- auth_basis: repository maintainer authorized to review public PR and submit review
- network_profile: public code hosting platform; read-only during the evidence phase, submit review after conclusion is confirmed
- asset_types: [public source code, CI results, Windows PowerShell bootstrap script]

## Roles

- lead_role: lead
- specialists: [supply-chain-reviewer, windows-compatibility-reviewer]

## Full execution chain

1. Pin the PR head commit, read the diff, discussion, CI, and target script, to avoid reviewing a moving target.
2. Split the security goals into six items: pinned source, pinned commit, atomic replacement, dirty-directory rejection, lockfile install, and platform compatibility.
3. Confirm the design direction is sound: single-source manifest, staged checkout, dirty-tree fail-closed, and frozen lockfile.
4. Locate the checkout verification function and run both the native command and the piped version with `Select-Object` under Windows PowerShell 5.1.
5. Observe that both executions return the same commit text, but the piped version reads a `$LASTEXITCODE` of `-1`, causing a legitimate checkout to be falsely rejected.
6. Run the supply-chain test script and confirm the failure occurs before entering the expected dirty-tree assertion, ruling out a problem in the test fixture itself.
7. Submit a changes-requested review on the PR, requiring that the native command exit code be saved before processing the output, plus Windows PowerShell 5.1 verification.
8. Write back the reproduction method and review criteria in redacted form for reuse in future PowerShell bootstrap-script reviews.

## Evidence chain summary (redacted)

| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-001 | info | observed | command | `powershell.exe -NoProfile -Command "& git -C {install_dir} rev-parse HEAD; $LASTEXITCODE"` | F-001 |
| E-002 | medium | validated | command | `powershell.exe -NoProfile -Command "& git -C {install_dir} rev-parse HEAD \| Select-Object -First 1; $LASTEXITCODE"` | F-001 |
| E-003 | medium | validated | command | `powershell.exe -NoProfile -File skills/scripts/tests/test-bootstrap-supply-chain.ps1` | F-001 |

## Finding / Path summary

- top_finding: In Windows PowerShell 5.1, piping native command output into an object pipeline and then reading `$LASTEXITCODE` may yield `-1`, triggering a false checkout verification failure even when the output commit exactly matches the pinned value.
- path_type: callflow
- path_one_liner: `git rev-parse` succeeds → output enters `Select-Object` → `$LASTEXITCODE` is rewritten → legitimate checkout falsely rejected by the fail-closed branch

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| All existing CI passes but Windows still regresses | CI covers newer PowerShell and Bash, not the native-command pipeline semantics of Windows PowerShell 5.1 | run a minimal reproduction and the full supply-chain test with `powershell.exe` | about 20 minutes |
| Commit text identical yet judged inconsistent | verification logic relies on both the output and a deferred read of `$LASTEXITCODE` | save the exit code immediately after the native command returns, then normalize the output separately | about 10 minutes |
| PR shows clean and is easily assumed mergeable | mergeable only indicates Git merge status, not runtime compatibility of the target | treat base freshness, platform matrix, and local reproduction as independent gates | about 5 minutes |

## Toolchain findings

- The GitHub API is suitable for pinning the PR head, reading CI, and commit status; review records should be bound to the verified commit.
- `powershell.exe` and `pwsh` are not interchangeable test entry points. Scripts targeting Windows PowerShell 5.1 must be tested by the corresponding host.
- `$LASTEXITCODE` is mutable session state; any subsequent pipeline or command can invalidate a deferred read's native-command semantics.

## Key code/commands

```powershell
# Capture the native command's output first, and save the exit code immediately.
$output = & git -C $CheckoutPath rev-parse HEAD 2>$null
$gitExitCode = $LASTEXITCODE
$resolvedCommit = [string]($output | Select-Object -First 1)

if ($gitExitCode -ne 0 -or $resolvedCommit.Trim() -ne $PinnedCommit) {
    throw "Checkout verification failed"
}
```

## Improvement suggestions for this package

- Add a `powershell.exe` 5.1 test job for PRs that modify PowerShell bootstrap scripts, so coverage does not come only from `pwsh`.
- Add "is the native command exit code saved before the next command" to the supply-chain review checklist.
- Before merging, check the PR head, the diff against latest main, and target-platform tests together; do not substitute GitHub's clean status for runtime verification.

## Reusable patterns/script snippets

Use a three-stage pattern for every PowerShell native command: execute and capture output, immediately save `$LASTEXITCODE`, and only then parse the output with PowerShell pipelines. Error determination may only use the saved exit code.

## Evolution actions

- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill documentation
- [x] Added pitfalls entries
- [ ] No update needed

## Environment information

- OS: Windows
- Tool versions: Windows PowerShell 5.1, Git 2.x
- Target platform/version: PowerShell-compatible bootstrap script, public PR head commit

## Redaction check

- [x] No real domains, IPs, credentials, tokens, cookies, or PII
- [x] Local install paths replaced with `{install_dir}`
- [x] No user project files or private repository content included

---
<!-- [Evolution stats] Cumulative items completed in this package: 18 | New patterns this time: 1 | Toolchain issues fixed this time: 0 -->
<!-- [Community contribution] The user has authorized writing back this redacted experience via a standalone PR. -->
