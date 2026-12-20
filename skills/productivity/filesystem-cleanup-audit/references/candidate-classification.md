# Cleanup Candidate Classification

Use this table after inventory and reference tracing.

## Usually safe after verification

- Download archive whose extraction is complete and whose installed tool passes a smoke test.
- `__MACOSX`, `._*`, Finder metadata, and resource-fork artifacts outside a required macOS bundle.
- `__pycache__` when corresponding source exists and affected environments pass imports/entry points.
- Empty directory from a failed installation when no configuration, symlink, service, or script uses it.
- Partial downloads (`.part`, `.partial`) proven inactive and unreferenced.

## Hold or raise risk

- Installer for a tool blocked by licence activation, missing credentials, or incomplete plugin integration: existence is not functional verification.
- Archive explicitly required by a preserved setup script: removing it breaks offline replay even when the live install works.
- Cache containing source-less bytecode or generated assets that cannot be reproduced.
- Build directory with executables, libraries, or headers targeted by live symlinks.
- Staged plugin not yet copied into its runtime location or exercised in the host application.

## Preserve by default

- Licences, signatures, detection rules, configuration, logs, inventories, lockfiles, and installation scripts.
- Source repositories used directly by installed binaries or update workflows.
- Internal archives shipped as part of an application distribution, including extension bundles, source attachments, wheels, debugger payloads, and architecture-specific resources.
- Duplicate files in independent virtual environments, pipx environments, browser/runtime bundles, or package-owned directories.
- Test fixtures named `.tmp`, `.orig`, or similar unless repository context proves they are accidental leftovers.
- `.git` data unless the user explicitly requests repository-history cleanup and update/recovery requirements are understood.

## Size accounting

Report allocated bytes, not just logical bytes:

```python
allocated = os.lstat(path).st_blocks * 512
```

For directory totals, walk without following symlinks and sum regular-file allocated blocks. Avoid double-counting nested candidate directories by selecting topmost matched roots or maintaining an inode/path allowlist.

## Risk labels

- **Low:** Regenerable or redundant data; live functionality verified; no references.
- **Medium:** Live install works, but removal affects offline reinstall, rollback, package repair, or a preserved setup script.
- **High:** Functional verification is incomplete, references exist, ownership is unclear, or the candidate may contain unique generated/runtime data. Hold rather than recommend deletion.