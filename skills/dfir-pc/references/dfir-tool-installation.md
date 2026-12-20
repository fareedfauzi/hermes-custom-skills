# DFIR PC — tool installation & validation (Phase-2 style runs)

Use when the user asks to download/install missing forensic tools on the Windows PC, validate them,
update inventory/manifests, and clean up temp files. Same SSH setup as SKILL.md; drive long work
from local files: download locally → `scp` → run uploaded `.ps1`.

## Workflow

1. **Read current inventory** (`TOOL-INVENTORY.json`) and verify free space (`(Get-PSDrive D).Free/1GB`).
   Record free-space-before for the final report.
2. **Create** `D:\DFIR-Tools\_downloads` and `D:\DFIR-Tools\_logs\phase-2`.
3. **Resolve latest assets** via `https://api.github.com/repos/{owner}/{repo}/releases/latest`.
   Assets are in `.assets[]` with `name`, `size`, `browser_download_url`. Prefer portable x64:
   single `.exe`, `.zip`, or `.exe.gz` (gunzip locally/remotely). Skip `.msi`/installers when a
   portable build exists.
4. **Download locally** (curl with retries/`-o <filename>`), compute SHA-256 of every file, record
   tool/category/version/repo/url/filename/size/hash into `DOWNLOAD-MANIFEST.json`.
   - Release checksum assets (`SHA256SUMS`) arrive under the **same filename for every repo** — save
     each as `SHA256SUMS_<project>` or the later download overwrites/caches the earlier one. Verify
     the matching line (`MATCH`) and record it.
   - `*.asc`/`*.sig` assets: save alongside and note 'present, not GPG-verified' unless a keyring is configured.
5. **Check the archive before extracting**: list entries (top-level dir, single-file exe, or nested
   folder). Electron-builder traps: `*-x64.zip` may be a macOS `Zui.app` bundle (look at top dirs),
   and Windows builds are sometimes installer-only (`*-Setup-*.exe`) → defer those to Phase 3 rather
   than installing system-wide. For installer-only apps note the exact asset filename in the deferral.
6. **Upload** archives with `scp` into `_downloads`, run an uploaded PS script that extracts with
   `Expand-Archive` to a temp dir then moves contents flat into the tool's own folder (strip the
   single top-level dir when present, skip `__MACOSX`). Copy single-file tools with `Copy-Item`.
   Keep sibling DLLs/rules/configs with the exe. For `.gz` use `GZipStream`. Handle multi-part
   sources explicitly (e.g. Chainsaw zip + SigmaHQ `sigma` repo zip → copy `sigma-master\rules`
   into `Chainsaw\rules\sigma`).
7. **Python tools** — dedicated `.venv` inside the tool folder (existing Python 3.11).
   - If remote `pip install` is slow/stalls or original pins are yanked, build the wheelhouse
     **locally** with `/usr/bin/python3 -m pip download -r req.txt -d wheelhouse --only-binary=:all:
     --platform win_amd64 --python-version 3.11 --implementation cp --abi cp311` and upload a zip.
   - Cross-platform download skips Windows-only marker deps: download and add `pywin32-ctypes`,
     `colorama`, `backports.tarfile`, `pywin32` explicitly, and `wheel`+`packaging` for editable
     installs (`error: invalid command 'bdist_wheel'` without them).
   - Yanked pins (`fire==0.7.0`, `lazr.uri==1.0.6` are gone from PyPI) → substitute the nearest
     available version, keep all other pins, record the substitution in the manifest/notes.
   - Install offline: `.venv\Scripts\python.exe -m pip install --no-index --find-links <wh> -r <req>`,
     then editable GUI tool: `pip install --no-index --no-deps --no-build-isolation -e .`,
     verify `pip check` and entry point `--help`.
   - Script-only tools with stdlib deps (bmc-tools) can run on existing Python with no venv.
8. **PowerShell modules**: `Install-Module -Name X -Scope CurrentUser -Force -AllowClobber
   -Confirm:$false` after ensuring TLS1.2 and NuGet provider; verify with `Get-Module -ListAvailable`.
9. **Validate non-invasively**: run `--version`/`-h`/usage only. GUI apps and offline HTML get
   `INSTALLED_NOT_GUI_TESTED` (hash + FileVersion only, never launched). PowerShell scripts
   (MemProcFS-Analyzer, WELA) get parser-only validation via
   `[Management.Automation.Language.Parser]::ParseFile`. Wrap external exe runs in a bounded
   runner: `ProcessStartInfo` with redirected stdout/stderr, `WaitForExit(ms)`, kill on timeout;
   record exit code + first ~700 chars output. Native tools often exit 1 on `-h`/no-args — that is
   still a valid validation if usage text is printed.
10. **Update deliverables** on `D:\DFIR-Tools`:
    `TOOL-INVENTORY.md`/`.json` (add package/executable SHA-256, URLs, dirs, invocation, statuses,
    SSH compatibility), `DOWNLOAD-MANIFEST.json`, `CLEANUP-MANIFEST.json`, `PHASE-2-REPORT.md`,
    `PHASE-3-INSTALLATION-LIST.md`, updated `PHASE-2-INSTALLATION-LIST.md`, logs in `_logs\phase-2\`.
    Statuses: `INSTALLED_AND_VERIFIED`, `INSTALLED_NOT_GUI_TESTED`, `ALREADY_INSTALLED`,
    `DEFERRED_TO_PHASE_3`, `DOWNLOAD_FAILED`, `INSTALLATION_FAILED`, `VALIDATION_FAILED`,
    `SOURCE_NOT_VERIFIED`.
11. **Cleanup**: list every path+size under `_downloads` plus temp scripts/zips in `C:\Users\<USER>`
    and duplicate archives left inside tool dirs; write `CLEANUP-MANIFEST.json` (`pending_confirmation`),
    ask user; on approval delete only manifest paths, remove `_downloads` if empty, then update the
    manifest status to `completed` with reclaimed bytes and report disk before/after.

## Post-validation staging cleanup (SSH work areas)

- Cleanup scope is only files created by the current skill/validation work: staging dirs (e.g.
  `p5b`…`p5f`, `phase5*`), deployed tarballs/zips, probe scripts, validation JSON copies, and
  `C:\Users\<USER>\AppData\Local\Temp\dfir-*` fixtures. Preserve `phase5*_backups`,
  `D:\DFIR-Tools`, `D:\DFIR-Cases`, `C:\dfir_training`, and pre-existing user files not created by
  the session (check timestamps/names before including any regex match, e.g.
  `cleanup_candidates.json` belongs to the user).
- List first, delete exact paths, then verify with `dir /b /a "C:\Users\<USER>\p5*"
  "C:\Users\<USER>\phase5*"` (adjust patterns to the session) and the temp glob. Record path+bytes for
  every removed item in a cleanup manifest.
- Any regex filter containing alternation `|` must run from an uploaded `.ps1`; through ssh/cmd,
  `-Command "Where-Object { $_.Name -match '^(p5|phase5)' }"` lets cmd split `phase5` into a
  command (`'phase5' is not recognized`). The ps1-file route avoids cmd re-parsing.
- Build manifest rows with `[pscustomobject]@{path=...; bytes=...; ok=$true}`; PS 5.1 cannot read
  `bytes` keys from `[ordered]@{}` hashtables via `Measure-Object`. If JSON writing fails after
  deletion, reconstruct the manifest from captured `REMOVED<TAB>bytes<TAB>path` stdout, scp it back,
  then delete the remote helper script and verify `if exist ...` reports it gone.
- Mirror the principle on the Hermes VPS: remove only explicit staging/log/probe files under
  `/tmp` and `/root/dfir-audit`; never touch skill files, reports, manifests, backups,
  `~/.hermes/cache`, or other skills' temp files. Record a combined VPS+PC cleanup manifest under
  `/root/dfir-audit/` and report removed counts and bytes per host.

## Report numbers to capture

- Requested / installed / validated / GUI-untested / deferred counts
- Disk free before install, after install, (after cleanup)
- Every package SHA-256 + source URL; executable SHA-256 from validation step
- Blockers as concrete facts (yanked pins + substitution; installer-only Windows build; GPG not verified)

## Phase-3 style runs (approved list, upgrades, containers)

- **Check existing installs before downloading**: if the approved tool is already present, hash it
  against the expected SHA-256; on match record `ALREADY_INSTALLED`/`INSTALLED_AND_VERIFIED` and skip.
  If the approved list adds a second binary to an existing tool (e.g. Hindsight CLI already present,
  GUI newly approved), add the new file to the same tool folder and update the existing inventory
  entry — never create a duplicate entry.
- **Expected hashes**: compare every supplied SHA-256 on the remote file too (`Get-FileHash`), and
  record expected vs actual vs result. Do not execute a file whose hash mismatches.
- **Excluded tools**: set status `EXCLUDED_BY_USER` in the inventory (not MISSING/DEFERRED), keep any
  existing copy, and list them in the report.
- **Legacy Python tools**: read the repo README for platform support and requirements *before*
  creating a venv. Repos whose README says Windows support was removed / Python 2.7-era deps /
  `-e git+git://...` / native libs (`libregf-python`) will fail with `ERROR: Cannot find command 'git'`
  or missing build tools. Create the venv, attempt the documented `pip install -r requirements.txt`
  once to capture the exact error, then mark `LEGACY_DEPENDENCY_REQUIRED` and report the compatibility
  issue in the report/remaining-tools file instead of installing obsolete runtimes.
- **GUI tools still get validated by file evidence**: locate the exe + any bundled `_internal` dir
  (PyInstaller) and keep them together; record `FileVersion` (Electron apps may report the Electron
  runtime version — record the release version from the release tag and note this). Do not run
  `--version` on unknown GUI PyInstaller apps: it often launches the GUI and hangs; bounded runner
  will kill it after timeout → mark `INSTALLED_NOT_GUI_TESTED`.
- **Staged non-binary artifacts**: when a repo is source/definitions only (e.g. reg_hunter has Rust
  source and no Velociraptor YAML), stage repo + release exe, validate the CLI `--help`, and record
  `ARTIFACT_STAGED` with the mismatch noted; do not claim Velociraptor artifacts exist.

## Windows installer installs over SSH (Inno Setup / OSFMount pattern)

1. Verify the installer before running: `Get-AuthenticodeSignature` (record `Status` + signer `Subject`)
   and SHA-256.
2. Identify the installer type/switch without guessing: `strings -el -n 6 installer.exe | grep -iE
   'silent|inno'` and `strings -n 6 installer.exe | grep -iE 'inno|nsis'`. Inno Setup embeds
   `/SILENT`, `/VERYSILENT`; standard documented switches `/VERYSILENT /SUPPRESSMSGBOXES /
   NORESTART /SP- /LOG="..."`.
3. Install from an uploaded `.ps1` using `Start-Process -FilePath installer.exe -ArgumentList ... -Wait
   -PassThru`. **Pitfall:** Inno installers often launch the app at the end; `Start-Process -Wait`
   then waits on that child app and hangs past the ssh timeout. When that happens kill the spawned app
   process (e.g. `Stop-Process -Name OSFMount -Force`); installer returns exit 0 and the script
   continues. Better: run without `-Wait` and poll `Test-Path` of the install dir.
4. Confirm actual install dir and binaries (`Get-ChildItem 'C:\Program Files\<App>'` — OSFMount:
   `OSFMount.exe` GUI, `OSFMount.com` CLI, `unins000.exe`), validate CLI usage only (never mount/act),
   and create `WScript.Shell` `.lnk` references in the category folder. Record installer SHA-256 and
   signature in the inventory note.
5. Admin over SSH is available (`IsInRole(Administrator)` true) but elevated driver installs are
   still user-visible system changes: the phase prompt's explicit install instruction covers the
   installer; mention in the report that a driver was installed.

## Docker Desktop / Docker Compose over SSH

- **The Docker engine does not survive an SSH-launched process exiting.** `Start-Process 'Docker
  Desktop.exe'` works for one command (~60 s, `docker info` succeeds) then the whole desktop/backend
  process tree dies when that SSH job closes. To start it persistently:
  ```powershell
  Start-Service com.docker.service
  schtasks /Create /TN "HermesStartDocker" /TR "\"C:\Program Files\Docker\Docker\Docker Desktop.exe\"" /SC ONCE /ST 23:59 /F /RL HIGHEST
  schtasks /Run /TN "HermesStartDocker"
  # wait ~45 s, verify: docker version --format {{.Server.Version}}; then delete the task
  schtasks /Delete /TN "HermesStartDocker" /F
  ```
  Run long `docker compose up -d --build` the same way (scheduled task running a `.ps1` that
  redirects output to a log file in `_logs\phase-N\`) so it survives SSH disconnects; poll the log
  and `docker ps` with short ssh calls. Check `docker info` right before starting compose — the
  daemon may have stopped between turns.
- Quoting: `docker ps --format '{{.Names}}'` or `docker info --format "{{.ServerVersion}}"` chained
  with another command (`; docker ps -a`) through ssh gets re-parsed by cmd (e.g. `unknown shorthand
  flag: 'a' in -a`). Use one simple docker command per ssh call (no `{{...}}` when chaining) or put
  the whole sequence in a `.ps1`.
- Compose deployments: copy `.env.example` → `.env`, generate secrets with PowerShell random bytes
  → base64 (never log the value), build once (`up -d --build`), inspect `docker ps -a` incl. health.
  Transient init-container segfault (exit 139) may succeed on a simple `docker compose up -d` retry.
  A reader service can be "unhealthy"/HTTP 500 when the database is empty because ingestion is
  intentionally not run during validation — record it as partial, not failed. Never run
  `docker system prune` / `volume prune` / `image prune -a` and never touch unrelated containers
  (list them in the report as untouched).
- Record for the report: Docker + Compose versions, container names/status/ports, image IDs and
  digests, HTTP checks (`Invoke-WebRequest -UseBasicParsing`), compose dir, `.env` storage paths,
  and exact start/stop/restart/log commands.

## Pitfalls that cost time

- Old remote PowerShell keeps running after local ssh timeout: it holds `install-log.txt` open
  (`Add-Content` IOException) and can wipe/overwrite files your new script just staged. Check
  `Get-CimInstance Win32_Process` CommandLine and kill the stale PID first.
- Re-extracting a wheelhouse zip from C:\Users\<USER> wipes extra wheels you scp'd into the expanded
  folder afterwards. Extract once, copy additions into the live folder, don't re-extract.
- `Expand-Archive`/dest helpers should never overwrite a populated tool dir; check `Test-Path` and
  log `DEST EXISTS` instead.
- `$LASTEXITCODE` after `| Out-File` still reflects the native exe, but a stale pip still running
  can make the new run exit 1 in one second — read the log tail before concluding a dependency failed.
