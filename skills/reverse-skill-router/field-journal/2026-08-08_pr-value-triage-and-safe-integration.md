# 2026-08-08 Open PR value triage and safe integration

## Scenario classification

Other / repository maintenance / contribution review

## Goal overview

Synchronize the upstream mainline while preserving uncommitted working-tree content, review multiple open PRs, and safely integrate low-risk, high-reuse-value contributions into the local mainline.

## Full execution chain

1. Check remotes, branch lag, and working-tree modifications.
2. Use stash to isolate user changes, fast-forward to the latest mainline, then restore and verify.
3. Fetch open PR refs and compare commits, file scope, and three-way merge results.
4. Classify contributions containing only redacted field-journal entries as low-risk candidates.
5. For core-script PRs, check conflicting files, change size, and duplicate implementations in the mainline.
6. Merge 4 journal PRs, correct the index uniformly, and run smoke plus routing coherence.

## Pitfall log

| Problem | Cause | Solution |
|---|---|---|
| Pulling the mainline overwrites local index edits | upstream and working tree both modify `_index.md` | isolate with stash, restore after fast-forward |
| Index statistics from old PRs overwrite each other | multiple PRs are based on the same old baseline | merge the content files first, then recompute the index uniformly |
| Large PR looks high-value but cannot be merged directly | mainline has evolved, core scripts conflict by content | defer, require rebase and dedicated tests |

## Reusable patterns

- First layer by "documentation vs. executable code", then rank by reuse value, conflict surface, and test evidence.
- For journal-only PRs, content merge and index coordination can be handled separately.
- For core infrastructure PRs, conflicts are not a simple text problem; behavioral equivalence should be re-verified.

## Verification results

- smoke: all passed.
- routing coherence: all passed.
- User working-tree content: fully restored, no conflicts.

## Redaction review

Contains no credentials, private targets, user identities, or internal URLs.
