---
name: filesystem-cleanup-audit
description: "Use when auditing files for safe space reclamation."
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [filesystem, cleanup, disk-space, audit, safety]
    related_skills: []
---

# Filesystem Cleanup Audit

## When to Use

Use this for application, toolchain, build, or environment directories where reclaiming space must not break working installations. It covers read-only audits, approval-gated cleanup, dependency tracing, and post-cleanup verification.

## Non-destructive gate

- Audit read-only first. Do not delete, truncate, move, relink, deduplicate, or regenerate files before explicit approval.
- Restrict any eventual mutation to the user-authorized root. Reading outside it is allowed only to discover references and dependencies.
- Preserve working tools, environments, licences, signatures, configurations, rules, installation scripts, installation logs, and inventories.
- Treat an installer as removable only after its installed counterpart is present and functional. If licensing, credentials, or incomplete integration prevents a functional test, put the installer in a **held** section rather than the safe-removal total.

## Procedure

### 1. Establish the baseline

Record filesystem free space and allocated size of the target tree before analysis:

```bash
df -B1 "$ROOT"
du -x -B1 --max-depth=2 "$ROOT" | sort -n
```

Use allocated bytes for recoverable-space estimates. `stat().st_blocks * 512` or `du -B1` reflects blocks that deletion can return; logical file size can seriously understate trees containing many tiny or sparse files.

Inventory top-level files, directories, symlinks, file counts, and candidate extensions. Keep the audit read-only and do not create temporary probes inside the target.

### 2. Classify candidates conservatively

Look for:

- Top-level downloaded archives and installers after extraction.
- `__MACOSX`, AppleDouble metadata, temporary/partial files, empty failed-install directories, and abandoned staging trees.
- Regenerable caches such as `__pycache__`, after verifying their sources and owning environments.
- Build outputs only when no installed command or library points into the build/source tree.
- Exact duplicates, but classify ownership before proposing removal.

Use [references/candidate-classification.md](references/candidate-classification.md) for the decision rules.

### 3. Verify extraction and installed functionality

For ZIP-based installers, validate both archive integrity and extraction completeness without extracting again:

```python
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    missing = [n for n in z.namelist()
               if not n.endswith('/') and not os.path.lexists(os.path.join(destination, n))]
```

Then run the installed tool's cheapest meaningful smoke test: version/help command, import test, headless startup, or a read-only analysis. Do not count “binary exists” as functional verification.

For Python cache cleanup:

1. Enumerate every `__pycache__` tree and its allocated size.
2. Map `.pyc` files back with `importlib.util.source_from_cache()`.
3. Hold any source-less bytecode instead of deleting it.
4. Run representative imports or entry points in every affected environment.
5. Warn that first launch may be slower while bytecode is regenerated.

A tool that emits a non-fatal optional-backend warning but exits successfully can pass, but record the warning separately from cleanup safety.

### 4. Trace references before proposing removal

Check all relevant reference classes:

- Symlinks in command directories such as `/usr/local/bin`, `/usr/bin`, and user-local bin directories.
- Environment launchers, shebangs, package metadata, and shared-library paths.
- Service units, profile scripts, PATH/environment exports, and application configuration.
- MCP server configurations and commands.
- Hermes skills/plugins and other automation that names the candidate path.
- Preserved installation scripts that require the archive for offline reruns.

Resolve symlinks to their final targets. Preserve a source/build repository when installed commands point directly into its build tree, even if much of the tree resembles disposable build output.

An installer referenced only by a preserved setup script is not automatically unsafe, but raise its risk and state that removal sacrifices an offline rerun. If the installed tool cannot pass its smoke test, hold it.

### 5. Handle duplicates without breaking isolation

Hash only same-size groups, preferably starting above a size threshold to avoid wasting time. Never remove one copy merely because hashes match.

- Copies inside separate virtual environments, pipx environments, browser bundles, or packaged runtimes belong to separate owners; preserve them.
- Do not replace files with hardlinks unless the user explicitly requests deduplication and package-manager mutation risks have been evaluated.
- Count duplicate space as recoverable only when one owner is demonstrably unused and removable as a whole.

### 6. Report before deletion

Separate the report into:

1. **Safe cleanup candidates**
2. **Held pending remediation or verification**
3. **Deliberately preserved items**

For every candidate include:

- Exact path or clearly scoped path pattern
- Allocated size
- Reason for removal
- Functional and reference checks performed
- Risk level

Give one total for immediately recoverable space. Do not mix held or conditional items into that total; show their potential recovery separately. State explicitly that nothing was modified, then request approval for an exact scope.

### 7. Execute only the approved scope

After approval:

1. Re-read the approval and construct an exact allowlist under the authorized root.
2. Capture pre-cleanup `df` and allocated sizes.
3. Delete only allowlisted paths; reject path traversal, symlink escapes, and resolved paths outside the root.
4. Re-run every affected smoke test and reference check.
5. Measure actual recovery from both deleted allocated sizes and filesystem free-space change; explain normal filesystem variance.
6. Report deleted paths, verification results, actual recovery, and anything skipped.

Never broaden approval from a category label such as “caches” to unrelated cache-like directories.