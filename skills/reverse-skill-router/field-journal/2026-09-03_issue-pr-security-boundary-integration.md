# 2026-09-03 Multi-Issue/PR security-boundary integration

## Scenario

Maintaining a public security skill-routing repository: the local main working tree contains extensive user changes and lags behind the remote, and it is necessary to review multiple open PRs at once, resolve historical Issues, add features, publish security re-reviews, and ensure GitHub status and cross-platform CI close the loop.

## Reusable patterns

1. **Dirty working-tree isolation:** fetch the remote first, then create a separate worktree from `origin/main`; all PR merges, conflict resolution, tests, and commits happen in the isolated directory.
2. **Preserve PR attribution:** merge the accepted PR heads into the integration branch as merge-commit parents; after fast-forward pushing to main, GitHub automatically marks the corresponding PRs as merged/closed.
3. **State freeze:** record each PR's head SHA before merging; re-fetch before pushing, require the remote main to still equal the review baseline, and verify that all accepted PR heads are ancestors of the final HEAD.
4. **Review under AV isolation:** for payload documents that may be quarantined by Defender, do not depend on working-tree files; use `git show :path` / Git index blobs for hash, link, and content-boundary checks.
5. **Reference/executable layering:** passive Markdown/JSON payloads may be retained, but executable scripts must not reference them; CI pins the corpus hash, binary allowlist, symlinks, dangerous patterns, and GitHub Action full-SHA.
6. **Do not merge feature PRs blindly:** besides running the original PR tests, check cross-instance state, path/port isolation, and new mainline constraints. This time, the IDA keepalive file was found not isolated by port and was fixed in the merge commit.
7. **Issue clearing must be justified:** first post a traceable conclusion on each Issue, then close it as completed / duplicate / not_planned; do not omit explanations on the grounds of "bulk cleanup".

## Pitfalls

| Problem | Cause | Handling |
|---|---|---|
| PR shows mergeable on GitHub, but merging into latest mainline still has a semantic conflict | the PR base lags behind, and multiple PRs modify the same CI/routing files | simulate the merge locally, resolve against the latest SSoT, then re-run the full test suite |
| AV deletes payload working-tree files, so ordinary scans miss them | Markdown-extension files also match signature patterns | read from Git index blobs; forbidden to "skip if unreadable" |
| Binary Ninja MCP source is easily mistaken for official | the MCP project is a community GPL plugin, not an official Vector 35 component | state the source, reviewed commit, bridge version, and loopback binding explicitly in the skill |
| Git Bash cannot equivalently simulate Linux Python→bash subprocesses | Windows CreateProcess preferentially resolves the system `bash.exe`/WSL | run Bash syntax and direct contract checks locally; Ubuntu/macOS CI is authoritative |

## Verification

- Routing regression: 175/175
- Windows PowerShell 5.1 and PowerShell 7: P0, encoding, Evidence, IDA, smoke all pass
- Python: case-review, documentation links, repository security all pass
- Bash: syntax, case workflow, new Binary Ninja routing pass
- GitHub: Windows, Ubuntu, macOS, Gradle Wrapper Validation all pass
- Remote open Issues / PRs: both 0

## Environment

- OS: Windows
- Git: isolated worktree + PR head ancestor verification
- CI: Windows, Ubuntu, macOS
- Data handling: public repository metadata and redacted methodology notes only
