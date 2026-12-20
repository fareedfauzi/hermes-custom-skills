# Windows DFIR skill / tool capability audit (read-only)

Use when the user asks to audit existing Hermes skills against the Windows DFIR tool inventory, or to
re-check readiness before a new skill/playbook phase. Strictly read-only: do not modify/create/rename
skills, install/run tools, or create case directories unless the user asks.

## Skill discovery (read files, don't trust skills_list alone)
1. Inspect real locations: `~/.hermes/skills/<name>/SKILL.md` (local dirs) and symlinks into
   `/root/.agents/skills/<name>/`. Check `readlink -f` and `config.yaml` `skills.external_dirs`
   (may be commented out — discovery then relies on symlinks).
2. Nested skills inside a symlinked router directory (e.g. `reverse-skill-router/*`) are discovered
   as `<router>/<name>`. Duplicate names at top level and inside the router cause `skill_view(name)`
   to refuse with an ambiguity error; use the qualified `<router>/<name>` when it exists. Compare
   `sha256sum` of the SKILL.md copies to distinguish true duplicates from divergent copies.
3. For each relevant skill record: path, description, lines, chars, ~tokens, files, supporting
   references/scripts, load status, overlaps. Read SKILL.md and references directly; note broken
   relative links such as `../field-journal/` and `../tool-index.md` that only resolve inside the
   router tree.

## Inventory verification
- Pull/copy `D:\DFIR-Tools\TOOL-INVENTORY.json` and compare SHA256 with the remote file
  (`certutil -hashfile ... SHA256`) to prove the audit copy matches the workstation.
- Read-only filesystem count over category dirs (exclude `_*`): PowerShell `Get-ChildItem -Directory`
  + recursive file count/size. Report category dir count, file count and MB.
- Remember inventory **entries ≠ standalone executables**: installed apps, suite entries, bundled
  utilities, Python libraries, HTML apps, containers, excluded/duplicate items are all entries.
- Preserve status vocabulary exactly (INSTALLED_AND_VERIFIED, INSTALLED_NOT_GUI_TESTED,
  ALREADY_ORGANIZED, AVAILABLE, INSTALLED, EXCLUDED_BY_USER, LEGACY_DEPENDENCY_REQUIRED,
  ARTIFACT_STAGED, CONTAINER_RUNNING, DUPLICATE, REVIEW_REQUIRED, DEFERRED_TO_PHASE_3).

## Capability matrix classifications
Use primary classification per tool plus secondary flags (tools can carry several):
`READY_FOR_AUTOMATION`, `NEEDS_COMMAND_DOCUMENTATION`, `NEEDS_OUTPUT_PARSER`,
`NEEDS_DEPENDENCY_RESOLUTION`, `NEEDS_MANUAL_GUI`, `NEEDS_ELEVATION`, `STAGED_ONLY`,
`NOT_INSTALLED`, `EXCLUDED`, `DEFERRED`, `DUPLICATE`, `UNKNOWN`.
- CLI tools whose `--help`/existence is validated and that run over SSH = READY primary, but nearly
  all still need command documentation/output parsers because skills lack verified invocations.
- GUI apps and offline HTML = NEEDS_MANUAL_GUI; do not execute them during audit.
- Mark unknown fields `UNKNOWN` instead of inventing arguments, versions, paths or capabilities.
- Build artifact coverage (filesystem / execution / registry / EVTX / browser / user activity /
  memory / network / email+docs / cloud) and workflow coverage tables; distinguish offline-capable
  artifacts from live-collection-only ones and default to offline evidence when available.

## Safe installed-help verification (tool knowledge refresh)

When the task is to document or refresh installed tool CLI syntax, verify safely rather than
trusting online docs:

1. **Path/version metadata in one pass.** Build a JSON list of every inventory path and run one
   uploaded PowerShell script over SSH that reports `exists`, file/directory type, size, `FileVersion`
   and `ProductVersion`. Do not spawn PowerShell once per tool.
2. **Help probes from a deployed Python script, not inline SSH quoting.** Upload a small Python
   probe script plus a JSON spec (`tool`, `path`, `args`, `timeout`) to a temp folder (e.g.
   `C:\Users\<USER>\p4c\`), run it with the explicit Python311 interpreter, then scp the JSON result back.
   Use `subprocess.run([path]+args, stdin=DEVNULL, capture_output=True, timeout=..)`,
   `creationflags=0x08000000` (`CREATE_NO_WINDOW`) and `cwd=exe.parent`; kill on timeout; cap stored
   output per probe (e.g. 6000 chars) and record stdout/stderr lengths, return code and elapsed time.
   Write results to JSON so partial failures survive; never attempt to parse help from a terminal
   transcript by hand.
3. **Capture both streams.** Many Windows tools print help to stderr or exit non-zero while printing
   valid usage (observed: Velociraptor help on stderr, OSFMount.com `-h` on stderr, WinPmem/DFIR ORC/
   aim_cli/Autorunsc non-zero with usage). Treat nonzero + usage output as help captured, not as a
   failed probe; strip NUL bytes (`\x00`) from UTF-16 output before storing. Also strip ANSI escape
   (`\x1b`) sequences and replacement characters when writing captured help into Markdown.
4. **Help token varies by family; confirm, don't guess.** Safe patterns observed: Zimmerman tools
   `-h`; Hayabusa `help` or `<subcommand> --help` (`--help` alone failed); RegRipper `rip.exe -h`
   (`rr.exe -h` can hang — use the CLI `rip.exe`); PE-sieve/HollowsHunter `/help`; Sysinternals
   `-?`; TestDisk/PhotoRec `/?`; bmc-tools via `python bmc-tools.py -h`; Python script tools via
   their bundled `.venv\Scripts\python.exe`. Volatility plugins: `vol.exe <plugin> --help`.
5. **Never probe GUI tools, no-arg collectors or scanners.** GUI/manual tools are path/version
   verified only — do not launch them over SSH and do not invent CLI flags. Never run a tool that
   could collect/scan/mount/start a service during a documentation pass. Restrict synthetic-file
   checks to explicitly synthetic, non-evidence files and label the verification level accordingly;
   an expected nonzero on the wrong container type (e.g. 7z listing a non-archive, ExifTool on an
   unknown binary type) is an invocation check, not synthetic-processing validation.
6. **Record verification level per tool**: synthetic-processing-validated (actually processed a
   synthetic file), invocation-verified (installed help/version captured), path/version verified
   only (metadata checked, not launched), source-inspected (script params read from source),
   dependency-blocked/excluded/deferred/staged. Never let help verification stand in for real
   evidence processing.

### Classification gotcha

A capability matrix may put secondary flags (`NEEDS_COMMAND_DOCUMENTATION`, `NEEDS_OUTPUT_PARSER`,
`NEEDS_ELEVATION`) in the same `classifications` array as `READY_FOR_AUTOMATION`. Decide primary
readiness with an explicit priority order and check `EXCLUDED/DEFERRED/DUPLICATE/STAGED_ONLY/UNKNOWN/
NEEDS_MANUAL_GUI/NEEDS_DEPENDENCY_RESOLUTION` first, then `READY_FOR_AUTOMATION`, then
`NEEDS_COMMAND_DOCUMENTATION` — otherwise every ready CLI tool is mislabeled as needing command
documentation.

### Generated Markdown / Windows-path gotchas

- When generating docs/cards from Python, put Windows paths in raw strings or double the
  backslashes. A single-backslash sequence like `\20261215` is parsed as an octal escape and
  `\n` as a newline — this silently corrupts output paths (e.g. `output\mftecmd\20261215-01`
  becomes control bytes) and Markdown code spans. Scan generated files for control characters
  (`ord(c) < 32` except newline/tab) and unexpected non-ASCII before delivering.
- Validate cross-references programmatically: every card link in indexes must resolve relative to
  the index file (`tools/<category>/<file>` from `references/`, not `references/tools/...`), every
  required card section must exist, and artifact rows must keep their column count.
- When a component becomes implemented, grep the whole skill (SKILL.md and all `references/`) for
  stale "not implemented"/"Phase 4B" statements and fix them in place; the status table alone is
  not the only copy.

## Deliverables
- Write the audit report and supporting JSON on the **Hermes server** (e.g. a durable `/root/dfir-audit/`
  directory, not the scratch dir), never on the Windows workstation.
- Report separates VERIFIED facts from assumptions/UNKNOWN; includes actual skill paths and counts.
- Do not edit skills as part of the audit; list proposed improvements in the report and wait for
  approval before implementing.
