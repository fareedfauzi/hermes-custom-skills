---
name: dfir-pc
description: "Use when acting on the user's Windows DFIR PC via SSH."
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [windows, ssh, dfir, remote, forensics]
---

# DFIR PC (remote Windows host over SSH)

Use this skill whenever the user asks for anything involving their personal Windows DFIR PC
(hostname <DFIR_HOSTNAME>, Tailscale IP <DFIR_TAILSCALE_IP>). Run commands remotely through plain
SSH/SCP — no gateways, API servers, plugins, or agents on the remote machine.

## When to Use

Load and use this skill whenever the user asks to check, list, search, hash, run a tool on,
copy files to/from, or troubleshoot the user's Windows DFIR PC (`<DFIR_HOSTNAME>`).

## Connection

- Host: `<DFIR_TAILSCALE_IP>` (Tailscale), hostname `<DFIR_HOSTNAME>`
- User: `<USER>`
- Private key file: `/root/.ssh/hermes_dfir` (reference the path only — NEVER print, cat, copy, or paste key contents or passphrase)
- User profile dir: `C:\Users\<USER>`
- Default remote shell: `cmd.exe` (OpenSSH on Windows). PowerShell 5.1 is available via `powershell -NoProfile -NonInteractive -Command "..."`.

Base SSH command (always use these options so it never hangs or prompts):

```bash
ssh -i /root/.ssh/hermes_dfir -o BatchMode=yes -o IdentitiesOnly=yes \
    -o ConnectTimeout=15 -o ServerAliveInterval=15 <USER>@<DFIR_TAILSCALE_IP> '<REMOTE COMMAND>'
```

Also set a tool timeout (60–120s for normal commands, 600s for long forensic jobs) so a hung
remote process cannot block the session.

## Quoting rules (important)

- The remote command runs in `cmd.exe`. Wrap the whole command in single quotes in the local shell.
- Inside cmd, use double quotes for paths: `dir "C:\Users\<USER>\Downloads"`.
- To run PowerShell, wrap the script in single quotes inside the cmd double-quoted argument is
  fragile — prefer writing the script to a local temp file and sending it, or use
  `powershell -NoProfile -NonInteractive -EncodedCommand <base64-utf16le>` for anything
  non-trivial:

```bash
ENC=$(printf '%s' 'Get-ChildItem C:\Users\<USER>\Downloads -File | Measure-Object | Select-Object -ExpandProperty Count' \
  | iconv -f UTF-8 -t UTF-16LE | base64 -w0)
ssh ... <USER>@<DFIR_TAILSCALE_IP> "powershell -NoProfile -NonInteractive -EncodedCommand $ENC"
```

Pitfall: `-EncodedCommand` writes a `#< CLIXML` progress blob to stderr when modules load; it is
noise, not an error. Prefix the script with `$ProgressPreference='SilentlyContinue';` or add
`-OutputFormat Text` to keep output clean.

- Avoid single quotes inside the remote cmd command (they are literal in cmd and break parsing).
- **Default for any non-trivial PowerShell** (pipes, nested quotes, loops, `$` vars): write the
  script locally, `scp` it to `C:/Users/<USER>/<name>.ps1`, run
  `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Users\<USER>\<name>.ps1"`,
  then `del /q` it. Trying to cram pipes/quotes into `-Command "..."` through SSH/cmd gets
  re-parsed by cmd (`'x' is not recognized...` / exit 255) — the ps1-file route always works and
  prints one clean line per action.
- For pure read-only one-liners, `-Command` is fine.
- PowerShell pitfall: `diff` is an alias for `Compare-Object` and aliases outrank functions, so a
  helper named `Diff` silently runs `Compare-Object` (outputs `SideIndicator` tables). Give custom
  helpers unique verb-noun names (e.g. `Show-Cmp`, `Move-Safe`) and avoid alias names — single-letter
  functions like `H` are shadowed by built-in aliases (`h` = `Get-History`).
- PowerShell pitfall: `Split-Path -LiteralPath $p -Parent` throws `Parameter set cannot be resolved`
  in PS 5.1; use `[IO.Path]::GetDirectoryName($p)` (or `Split-Path -Parent $p` without `-LiteralPath`).
- PowerShell pitfall: `$Matches` is an automatic regex variable. Naming a collector `$matches` and
  doing `$matches += @{...}` gets silently clobbered by every `-match` in the pipeline, and the
  later `ConvertTo-Json` dies with `System.Collections.Hashtable is not supported for serialization
  ... Keys must be strings`. Use `$fmatches`/`$items` and initialize `@()`.
- PowerShell 5.1 `ConvertTo-Json` serializes a one-item collection as a bare object, not an array —
  wrap `@(...)` when the consumer expects a list. If one big object tree fails or is unwieldy,
  write each top-level section to `C:\Users\<USER>\<tag>_<key>.json` and scp the set back.
- PowerShell 5.1 pitfall: `Measure-Object -Property <key>` does not read keys from pipeline
  `[ordered]@{}` hashtables (`property "bytes" cannot be found in the input...`). Build manifest
  rows as `[pscustomobject]@{path=...; bytes=...; ok=$true}` or accumulate the byte total in a
  numeric variable while deleting, not with `Measure-Object` over hashtables.
- PS 5.1 (`Out-File -Encoding UTF8`) writes a BOM; when parsing pulled JSON on this Linux host use
  `open(..., encoding='utf-8-sig')`.
- PowerShell pitfall: `Join-Path` requires both path and child (`Join-Path $dir $child`); a
  one-argument `Join-Path 'D:\...'` fails with `MissingMandatoryParameter` and leaves `$d` null,
  so the following `Set-Location $d` also errors. Use a literal string or pass both arguments.
- PowerShell pitfall: `Move-Item -LiteralPath <dir> -Destination <newpath>` renames the directory when
  `<newpath>` does not already exist instead of moving it into a container; moving its children
  afterwards then scatters files into the parent. Create the destination directory first
  (`New-Item -ItemType Directory -Path <newpath> -Force`) and verify the listing after cleanup moves.
- Python invocation: bare `python`/`py` on this workstation can resolve to an unsupported alias
  (prints usage text or `'py' is not recognized`). Use the installed interpreter explicitly:
  `C:\Users\<USER>\AppData\Local\Programs\Python\Python311\python.exe`.
- Windows Python stdout uses cp1252 when redirected; printing JSON/text with non-ASCII can crash with `UnicodeEncodeError: 'charmap' codec can't encode...`. Add `sys.stdout.reconfigure(encoding='utf-8', errors='replace')` at script start, or write result JSON with explicit `encoding='utf-8'` and scp it back.
- Windows Python 3.11 can be much slower than the local host on large streaming/parsing tests (e.g. a
  120k-row CSV test can take minutes); set a generous timeout or run it as a background process rather
  than assuming the script hung, and verify progress from its output/result file.
- When a remote validation script prints PASS lines before a JSON summary, capture stdout to a file and
  extract the JSON object from the first opening brace; do not pass the whole stdout to `json.loads`.
- PowerShell pitfall: `FileInfo` objects have no settable `Hash` property; assigning
  `$_.Hash = (Get-FileHash ...)` silently drops all output. Hash a set with
  `Get-ChildItem ... -Filter *.py | Get-FileHash -Algorithm SHA256 | ForEach-Object { $_.Hash.ToLower() + ' ' + $_.Path }`
  and compare against local `sha256sum`.
- Passing structured arguments to a Windows Python CLI: base64-encode JSON argv locally and pass a single token to a fixed `_dispatch`-style entrypoint rather than interpolating option/path values into the remote cmd string (cmd expands `%`, `&`, quotes and semicolons). Deploy the script with scp, invoke the explicit Python 3.11 path, and never read or embed key contents.

## Tool library layout and bulk file operations

The DFIR tools live in `D:\DFIR-Tools`, split into numbered category folders, numbered in typical
DFIR flow order (acquire/triage → disk → memory → artifacts → event logs → persistence → timeline
→ compromise assessment → Linux → cloud → case management → supporting categories):
`01-Evidence-Collection-and-Triage`, `02-Disk-Forensics`, `03-Memory-Analysis`,
`04-Windows-Forensic-Artifact-Analysis`, `05-Windows-Event-Log-Analysis`, `06-Persistence`,
`07-Forensic-Timeline-Analysis`, `08-Compromise-Assessment`, `09-Linux-Forensics`,
`10-Cloud-Forensics`, `11-Investigation-and-Case-Management`, `12-Network-Forensics`,
`14-Email-and-Document-Forensics`, `15-File-Analysis-and-Data-Recovery`,
`17-Utilities-and-Dependencies` (13 and 16 intentionally unused — preserve the user's numbering
exactly, never renumber on your own). `D:\Tools` and `C:\dfir_training\Tools` were emptied into
it. See `references/dfir-tools-layout.md` for current contents and consolidation conventions, and
`references/dfir-tools-inventory.md` for full tool-inventory / Phase-1 discovery and organizing
runs (deliverable files, status vocabulary, shortcut rules, discovery script template), and
`references/dfir-tool-installation.md` for Phase-2/3 install/validation runs (GitHub-release asset
selection, checksum verification, portable extraction, offline Python wheelhouse on Windows,
Windows installer installs over SSH, Docker Desktop/Compose deployments, legacy-Python tool
triage, validation, download/cleanup manifests, report set), and
`references/dfir-capability-audit.md` for read-only skill/tool capability audits and safe
installed-help verification probes (tool-card refreshes).

**Source of truth:** `D:\DFIR-Tools\TOOL-INVENTORY.json` is authoritative for installed tools,
paths and statuses; `references/dfir-tools-layout.md` is a historical Phase-1 snapshot and goes
stale after later install phases — read the live inventory or re-list `D:\DFIR-Tools` rather than
trusting that file.

Folder-naming convention: `NN-Category-Name-Kebab-Case`, numbered sequentially from 01. When the
user supplies a list of categories, use their wording verbatim, hyphenated, in the order given and
do not invent extra folders. Categories may legitimately be empty (e.g. Cloud/Linux have no tools);
leave them and say so rather than padding them.

Re-organizing rule: re-list the live directory right before any bulk move/re-sort — the tree can
change between turns (the user or another session edits it concurrently, leaving staging folders
like `temp`, renamed categories, or folders parked on `D:\`). Build the move map from that fresh
listing, never from an earlier turn's snapshot, and report anything that vanished or moved
unexpectedly (e.g. installers deleted by someone else) instead of reconstructing it.

When moving or deduping tools on the PC:
- Verify duplicates by content before deleting: compare `FileVersion` of the main exe and hash each
  folder's `(relative path, size, SHA256)` manifest — same tool, different version is the common
  case, so keep the newest and report what was removed.
- Treat extracted folder + its ZIP/MSI as duplicates (keep the folder); keep installers only when
  there is no extracted copy.
- Same tool across versions/brands (e.g. THOR full vs lite, hayabusa 3.x vs 2.x, aarch64 builds):
  keep the newest x64 full build.
- Containers that hold a multi-GB evidence file (memory dumps) move with the folder; flag it to the
  user afterwards rather than silently relocating or deleting it.
- After batch moves, list each destination folder and per-folder size to verify nothing was lost and
  no top-level stragglers remain.
- Drive the batch from an uploaded `.ps1` with a `Move-Safe` helper that refuses to overwrite a
  destination (prints `COLLISION: ...` instead), prints one `MOVED:`/`FAIL:` line per item, then
  removes the old category dirs only if they are empty (`Remove-Item` only after a zero-item count).
  `Move-Item` works across volumes (C: → D:); same-volume moves are instant.
- When re-sorting into a new taxonomy the user asked for, resolve source/target by live listing,
  move every item from the old category folders and staging dirs, then delete the emptied old dirs
  (including stray folders parked directly on `D:\`).
- Renumbering existing folders (e.g. to DFIR flow order) needs two passes: rename every folder to a
  unique temp name (`zz_tmp_0`, `zz_tmp_1`, …) first, then temp → final — direct renames collide
  because old and new numbers overlap.
- Folder edits follow the wording literally: "add <topic>" appends the next free number (`09-…`,
  `10-…`) and moves the matching tools in; "replace the taxonomy" moves contents into the new
  folders and removes emptied old ones; "rename X to Y" changes only the folder name; "split X and
  create Y" keeps matching items in the renamed folder and moves the rest to the new number.
- Installed applications and multi-tool suites are never split up: leave them in `Program Files` /
  their suite folder and create `.lnk` shortcuts in the category instead (see inventory reference
  for the `WScript.Shell` snippet).

## Common operations

All examples below take the base SSH flags for granted (`SSH="ssh -i /root/.ssh/hermes_dfir -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 <USER>@<DFIR_TAILSCALE_IP>"`).

```bash
# System info
$SSH 'hostname & whoami & ver'
$SSH 'powershell -NoProfile -NonInteractive -Command "(Get-CimInstance Win32_OperatingSystem).Caption"'

# List files (non-recursive, names only)
$SSH 'dir /a /b "C:\Users\<USER>\Downloads"'
# List with details, newest first
$SSH 'powershell -NoProfile -NonInteractive -Command "Get-ChildItem -Force C:\Users\<USER>\Downloads | Sort-Object LastWriteTime -Descending | Format-Table -AutoSize"'

# Count files directly inside a folder (files only, not subdirectories)
$SSH 'dir /a-d /b "C:\Users\<USER>\Downloads" | find /c /v ""'

# Recursive search by name
$SSH 'dir /s /b "C:\Users\<USER>\evidence\*.evtx"'
$SSH 'where /r "C:\Users\<USER>" agenda.exe'

# Search file contents (findstr / PowerShell Select-String)
$SSH 'findstr /s /i /m "password" "C:\Users\<USER>\Downloads\*.txt"'

# Hash a file (MD5/SHA1/SHA256)
$SSH 'certutil -hashfile "C:\Users\<USER>\Downloads\sample.bin" SHA256'
# Hash a whole folder with PowerShell
$SSH 'powershell -NoProfile -NonInteractive -Command "Get-ChildItem C:\Users\<USER>\Downloads -File -Recurse | Get-FileHash -Algorithm SHA256 | Format-Table Hash,Path -AutoSize"'

# Running processes / network / services / scheduled tasks
$SSH 'tasklist'
$SSH 'netstat -ano'
$SSH 'net user'

# Run a forensic tool (whatever is installed on the PC, e.g. Volatility, Plaso, Eric Zimmerman tools, Sysinternals)
$SSH 'cd /d "C:\Tools" && tool.exe --help'
# Prefer full paths and capture exit code: cmd appends nothing, so check output and append & echo RC=%ERRORLEVEL%
$SSH 'cd /d C:\Tools && tool.exe args & echo RC=%ERRORLEVEL%'
```

## File transfers (only when explicitly needed)

```bash
# Download from PC to local
scp -i /root/.ssh/hermes_dfir -o BatchMode=yes -o IdentitiesOnly=yes \
    <USER>@<DFIR_TAILSCALE_IP>:'C:/Users/<USER>/Downloads/result.txt' /root/dfir-evidence/

# Upload local -> PC
scp -i /root/.ssh/hermes_dfir -o BatchMode=yes -o IdentitiesOnly=yes \
    /local/path/script.ps1 <USER>@<DFIR_TAILSCALE_IP>:'C:/Users/<USER>/Desktop/script.ps1'

# sftp works the same way for interactive/batch transfers
```

For Windows paths in scp, forward slashes (`C:/Users/<USER>/...`) are the safest form. Quote the remote
path so the local shell does not mangle it. When building remote paths in bash variables, do not
interpolate backslashed Windows JSON/paths through too many quoting layers — backslashes in a
double-quoted variable can collapse and `scp`/Python receives a broken path. Prefer hardcoded
forward-slash constants, or construct remote CLI arguments as JSON and pass one base64 token to a
fixed `_dispatch` entrypoint.

## Error handling

Classify failures rather than guessing:

| Symptom | Meaning | Action |
|---|---|---|
| ssh exit 255, `Connection timed out` / `No route to host` | PC offline, asleep, or Tailscale down | Tell the user; do not retry in a loop; optionally retry once after a short wait |
| ssh exit 255, `Connection refused` on port 22 while `tailscale status` shows the peer active and ping succeeds | Host is online but sshd is not listening (OpenSSH Server stopped/disabled) | Do not loop retries; tell the user to enable/start OpenSSH Server on the PC; confirm port 22 with `nc -vz -w 5 <DFIR_TAILSCALE_IP> 22` before resuming |
| ssh exit 255, `Permission denied (publickey)` | Key/auth problem | Check `/root/.ssh/hermes_dfir` exists with `stat` (never cat it); ask user to verify key on PC |
| ssh exit 255, `Host key verification failed` / host key changed | Host identity changed | Stop and report; do not blindly delete known_hosts entries without user consent |
| Tool command times out | Remote command still running or hung | Report timeout; shorten scope, add remote timeouts (e.g. PowerShell `Wait-Job -Timeout`), or split the job. **The remote PowerShell/pip process usually keeps running after the local ssh is killed** — before re-running, check `Get-CimInstance Win32_Process -Filter "name='powershell.exe' or name like 'python%'" | Select ProcessId,CreationDate,CommandLine` and kill only the stale PID matching your script (it can hold open log files, causing `Add-Content: file is being used by another process`) |
| Exit 0 but empty output | Command produced nothing / wrong quoting | Re-check path and quoting; retry with `dir` or `Test-Path` to confirm existence |
| `The system cannot find the path specified` | Bad path | Verify with `if exist "path" echo YES` |

Always check the ssh exit code and report it. Never fabricate remote output.

## Safety rules

- **Never expose, print, embed, or copy the SSH private key.** Refer only to its path.
- **Confirm with the user before destructive operations** on the remote PC: deleting/moving files
  (`del`, `Remove-Item`, `rmdir`), formatting, shutting down/rebuilding, stopping services,
  modifying registry, killing processes, changing permissions, or writing over evidence. State
  exactly what will be run and wait for explicit approval. When a confirmation prompt times out
  with no answer, do NOT proceed: leave the files untouched, mark the cleanup manifest
  `pending_confirmation`, and say so in the report; the user can approve in a later turn. Before a
  cleanup deletion, write a manifest of every path+size to delete and confirm nothing outside the
  session's own temp/output files is listed. For post-validation cleanup, scope to session-created
  staging dirs, tarballs, probe scripts and `%TEMP%\dfir-*` fixtures; preserve `*_backups`,
  `D:\DFIR-Tools`, `D:\DFIR-Cases`, `C:\dfir_training` and unrelated pre-existing user files.
  See `references/dfir-tool-installation.md`.
- Preserve evidence integrity: prefer read-only commands; do not modify files in evidence folders;
  copy before analysis when possible. Use SHA256 hashes to document collected artifacts.
- Do not install gateways, API servers, plugins, services, scheduled tasks, or remote agents on the
  PC. Do not change SSH/server config unless the user explicitly asks. Exception: a **temporary**
  scheduled task is the only reliable way to launch Docker Desktop / long Docker builds so they
  survive SSH disconnect; create it with `schtasks /Create … /SC ONCE /ST 23:59`, run it, then delete
  it with `schtasks /Delete … /F` and say so in the report.
- Keep the implementation simple: `ssh`/`scp`/`sftp` and standard local terminal tools only.
- Do not log or persist secrets or key material in files or chat output.
