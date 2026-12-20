# 2026-08-17 reverse-skill

## Scenario classification
Toolchain and environment (bootstrap-phase defect fixes)

## Goal overview
Fix three layers of masked defects in the local bootstrap process: tool-index falsely reports radare2's main analyzer `r2` as no; several test scripts hardcode `powershell` subprocess calls that fail on a machine with only PowerShell 7+ installed; and a pin gate StrictMode property-access bug masked by that failure.

## Scope summary (redacted)
- auth_basis: own_system (this repository itself)
- network_profile: offline / no external target ACT
- asset_types: [local scripts and tool index]

## Roles
- lead_role: lead
- specialists: [bootstrap, test-infra]

## Full execution chain

1. Run the bootstrap per `README_AI.md` section 0: `refresh-tool-index.ps1` generates tool-index.md (37 tools).
2. Read `tool-index.md` and spot an anomaly: `r2` (radare2 main analyzer) = no, while `rabin2/rasm2/radiff2/rahash2/rax2/r2pm` in the same directory are all = yes.
3. List `C:\Users\{username}\Tools\radare2\bin` and confirm: `r2.bat` exists (21 bytes, content `@"%~dp0\radare2" %*`) along with `radare2.exe`, but **there is no `r2.exe`**.
4. Read `lib/ToolDiscovery.ps1:131-141`: the Fallbacks for `r2` only look for `r2.exe`, missing `r2.bat`/`radare2.exe`. By contrast `jadx`/`apktool`/`analyzeHeadless` all have fallbacks configured for `.bat` tools.
5. Fix: add `r2.bat` and `radare2.exe` paths to the `r2` Fallbacks (covering `%USERPROFILE%\Tools\radare2\bin`, the root directory, and the three locations under `C:\Tools\`), keeping the original `r2.exe` fallback for other machines.
6. Re-run `refresh-tool-index.ps1`: `r2` turns yes, path `r2.bat`, version `radare2 6.2.0`, source `FallbackPath`.
7. Run `smoke.ps1` and it still FAILs: `verify-routing-coherence exit 1`. Run verify directly to see the error, and locate `verify-routing-coherence.ps1:257` hardcoding `& powershell`; this machine has no `powershell` (only `pwsh` 7.6.4).
8. grep the whole repo's `.ps1` files for `powershell\s(-NoProfile|-ExecutionPolicy|-File|-Command)` and find 5 scripts with 20+ hardcoded `& powershell` subprocess calls in total (verify 7 places / test-p0-friction 18 places / test-routing 1 place / case-init 1 place; the rest are comment examples).
9. Note that `smoke.ps1:31-46` already correctly uses `$SmokeHostExe` (current process path first → pwsh → Windows PowerShell path as fallback). Extract that validated logic into a shared function `Resolve-ReverseHostExe`, create `lib/HostRuntime.ps1`, with resolution order: current process → `pwsh` → `powershell` → `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`.
10. The 4 sub-scripts dot-source `HostRuntime.ps1` and define `$HostExe`; `replaceAll` turns `& powershell -NoProfile -ExecutionPolicy Bypass -File` → `& $HostExe -NoProfile -ExecutionPolicy Bypass -File`; the `cmd /c "powershell ..."` at `test-p0-friction.ps1:244` is changed separately to `cmd /c "`"$HostExe`" ..."` (the path may contain spaces so it needs quoting).
11. Re-run smoke: verify gets past 257, but exposes that the pin gate at `verify-routing-coherence.ps1:414` errors under `Set-StrictMode -Version Latest` when accessing non-existent properties such as `$cap.pinnedVersion` — a pre-existing bug masked until now by the powershell bug.
12. Fix 414: convert `$cap` to a hashtable (`$capMap`); index access to a missing key returns `$null` without error, and the pin gate semantics are unchanged.
13. Re-run smoke → ALL PASS (VERIFY_EXIT=0 / PARSE 11/11 / ROUTE 9/9).
14. Run `test-routing.ps1` → 166/166 ALL PASS.
15. Run `test-p0-friction.ps1` → mostly passes, but `:343` and `:364` hit `Start-Process -FilePath 'powershell.exe'` again (the earlier grep pattern `powershell\s+(-NoProfile...)` missed the `powershell.exe` literal).
16. grep `powershell\.exe` and confirm only the two places 343/364 in test-p0-friction are hardcoded Start-Process calls (the rest are compatibility lookups or fallback paths); `replaceAll` to `Start-Process -FilePath $HostExe`.
17. Re-run `test-p0-friction.ps1` → ALL PASS (FAIL_COUNT=0). All three suites green.

## Evidence chain summary (redacted)
> This is a bootstrap fix for this repository itself, with no external target ACT, so no evidence files are produced under the case directory. The following are reproducible verification commands (equivalent Evidence).

| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-r2 | info | validated | command | after `pwsh -File skills/scripts/refresh-tool-index.ps1`, the `r2` row in tool-index.md = yes | F-r2 |
| E-smoke | info | validated | command | `pwsh -File skills/scripts/smoke.ps1` → `OVERALL: ALL PASS` | F-host |
| E-route | info | validated | command | `pwsh -File skills/scripts/test-routing.ps1` → `166/166 ALL PASS` | F-host |
| E-p0 | info | validated | command | `pwsh -File skills/scripts/test-p0-friction.ps1` → `OVERALL: ALL PASS` | F-host |

## Finding / Path summary
- top_finding: Three defects masked one another in layers — `r2` fallback missing the `.bat` entry → `verify` hardcoded `powershell` and failed/aborted → masking the pin gate StrictMode property-access bug; the grep compatibility scan also missed the `powershell.exe` literal.
- path_type: solve
- path_one_liner: unify subprocess entry points with a shared `Resolve-ReverseHostExe` (current process first), add `.bat`/`radare2.exe` fallbacks for `r2`, and access optional PSCustomObject properties safely via a hashtable.

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| tool-index marks `r2` as no, but other r2* tools in the same directory are yes | the `r2` Fallbacks in `ToolDiscovery.ps1` only look for `r2.exe`, while the radare2 Windows distribution uses `r2.bat` to wrap `radare2.exe` and has no `r2.exe` | add `r2.bat` and `radare2.exe` path fallbacks | short |
| smoke still FAILs: verify exit 1 | verify hardcodes `& powershell` internally, and this machine only has pwsh 7+ with no `powershell` | create `Resolve-ReverseHostExe` in `lib/HostRuntime.ps1` and replace with `& $HostExe` in 4 scripts | medium |
| After fixing powershell, verify fails at 414 | a pre-existing bug masked by the 257 powershell bug: under StrictMode, accessing non-existent properties such as `$cap.pinnedVersion` errors | convert `$cap` to hashtable `$capMap`; index access does not error | short |
| test-p0-friction fails again at 343/364 | `Start-Process -FilePath 'powershell.exe'` is hardcoded; the earlier grep pattern `powershell\s+(-NoProfile...)` missed the `powershell.exe` literal | grep `powershell\.exe` to complete the sweep, switch to `$HostExe` | short |
| test-p0-friction prints many `Exception: case-init.ps1:54` | test 14b deliberately uses an invalid CaseName to trigger a case-init exception; this is expected | no action needed; a final FAIL_COUNT=0 means pass | — |

## Toolchain findings
- **radare2 Windows distribution layout**: the main program is `radare2.exe`, and `r2.bat` (`@"%~dp0\radare2" %*`) is its batch wrapper; **there is no `r2.exe`**. Any tool scan that probes for `r2.exe` will report a false negative. In the same directory `rabin2.exe`/`rasm2.exe` etc. are standalone `.exe` files and probe normally.
- **PowerShell 7+ only environment**: this machine has `pwsh` 7.6.4 (path `C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.4.0_x64__8wekyb3d8bbwe\pwsh.exe`), and **no `powershell` / `powershell.exe`**. Every `& powershell ...` subprocess call fails immediately in this environment.
- **StrictMode property access**: under `Set-StrictMode -Version Latest`, accessing a non-existent property on a `PSCustomObject` throws; index access to a missing key on a hashtable returns `$null`, making it the safe idiom for "many optional properties" checks such as the pin gate.
- **grep compatibility scan blind spot**: `powershell\s+(-NoProfile...)` only catches the `& powershell -File` form, missing `Start-Process -FilePath 'powershell.exe'` and `cmd /c "powershell ..."`. A compatibility scan should cover both `powershell\s` and `powershell\.exe`.

## Key code/commands

```powershell
# lib/HostRuntime.ps1 -- unified subprocess PowerShell entry point (current process first)
function Resolve-ReverseHostExe {
    [CmdletBinding()] [OutputType([string])] param()
    $hostExe = $null
    try { $p = (Get-Process -Id $PID -ErrorAction Stop).Path; if ($p -and (Test-Path -LiteralPath $p)) { $hostExe = $p } } catch { }
    if (-not $hostExe) { $c = Get-Command pwsh -ErrorAction SilentlyContinue; if ($c -and $c.Source) { $hostExe = $c.Source } }
    if (-not $hostExe) { $c = Get-Command powershell -ErrorAction SilentlyContinue; if ($c -and $c.Source) { $hostExe = $c.Source } }
    if (-not $hostExe -and $env:SystemRoot) { $f = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'; if (Test-Path -LiteralPath $f) { $hostExe = $f } }
    if (-not $hostExe) { throw 'No usable PowerShell host executable found.' }
    return $hostExe
}

# ToolDiscovery.ps1 r2 Fallbacks -- add .bat/.exe entry points
Fallbacks = @(
    @{ Type = 'command'; Value = 'r2' },
    @{ Type = 'command'; Value = 'radare2' },
    @{ Type = 'path'; Value = (Join-Path $userProfile 'Tools\radare2\bin\r2.bat') },
    @{ Type = 'path'; Value = (Join-Path $userProfile 'Tools\radare2\bin\radare2.exe') },
    @{ Type = 'path'; Value = (Join-Path $userProfile 'Tools\radare2\bin\r2.exe') }
    # ... root directory and C:\Tools mirrors
)

# verify-routing-coherence.ps1:412 -- pin gate safe property access
foreach ($cap in $mc.capabilities) {
    $capMap = @{}
    foreach ($prop in $cap.PSObject.Properties) { $capMap[$prop.Name] = $prop.Value }
    if (-not $capMap['canAutoInstall']) { continue }
    $hasPin = ($capMap['pinnedVersion'] -or $capMap['pinnedCommit'] -or $capMap['pinPolicy'])
    # ... switch ($capMap['bootstrapKind']) ...
}
```

## Improvement suggestions for this package
- **Script the compatibility scan**: in `verify-routing-coherence.ps1` or a standalone lint, scan all `.ps1` subprocess calls, forbid bare `powershell` / `powershell.exe`, and require everything to go through `Resolve-ReverseHostExe`. This time it was manual grep, which is easy to miss (the `powershell.exe` blind spot was hit).
- **`.bat` convention for the tool catalog**: on Windows, `jadx`/`apktool`/`r2`/`analyzeHeadless` are all `.bat` wrapping `.exe`; the catalog should configure both a `.bat` and the corresponding `.exe` fallback for each such tool, to avoid tripping over them one by one.
- **CI should include a "pwsh-only" matrix**: on GitHub Actions `windows-latest`, this class of bug would surface if Windows PowerShell 5.1 is not preinstalled. `smoke.ps1` already does this correctly with `$SmokeHostExe`, but the sub-scripts do not reuse it.
- **Iterating PSCustomObject under StrictMode**: for checks like the pin gate where the "object schema is loose", uniformly convert to hashtable for access, or provide a `Get-SafeProp` helper.

## Reusable patterns/script snippets
- `Resolve-ReverseHostExe`: whenever a script needs to launch a child PowerShell process, dot-source `lib/HostRuntime.ps1` then use `& $HostExe -NoProfile -ExecutionPolicy Bypass -File <script> ...`, compatible with pwsh-only / powershell-only / mixed environments.
- `$capMap` conversion: copy the properties of a `PSCustomObject` into a hashtable and use index access, avoiding StrictMode exceptions for missing properties.
- `r2.bat` → `radare2.exe` passthrough: version detection `r2.bat -v` correctly returns `radare2 6.2.0`, proving the `.bat` wrapper passes arguments through, so it is safe to use as the catalog entry point.

## Evolution actions
- [x] Updated tool-index (r2 now yes, path r2.bat)
- [x] Added `skills/scripts/lib/HostRuntime.ps1`
- [x] Fixed `ToolDiscovery.ps1` r2 Fallbacks
- [x] Fixed `verify-routing-coherence.ps1` hardcoded powershell + pin gate StrictMode
- [x] Fixed hardcoded powershell in `case-init.ps1` / `test-routing.ps1` / `test-p0-friction.ps1`
- [ ] Updated the routing matrix (none)
- [ ] Updated bootstrap-manifest (none)
- [ ] Added pitfalls entries (this entry is it)

## Environment information
- OS: Windows (win32)
- Shell/Host: pwsh 7.6.4 (`C:\Program Files\WindowsApps\Microsoft.PowerShell_7.6.4.0_x64__8wekyb3d8bbwe\pwsh.exe`); no `powershell` / `powershell.exe` on this machine
- radare2: 6.2.0 +1 abi:132 @ windows-x86_64 (installed at `C:\Users\{username}\Tools\radare2\bin\`)
- Repository root: `D:\Sources\reverse-skill`

## Redaction requirements
This is a script fix for this repository itself; no real target domains/IPs/credentials, so no redaction needed.

## Index synchronization (final step before commit)

After writing this log, synchronize `_index.md`:
1. Add a new row to the "Toolchain and Environment" section ✓
2. Append this file name to "High-frequency success patterns" (unified PowerShell subprocess entry point) ✓
3. Append this file name to "Entity inverted index" (reverse-skill bootstrap scripts) ✓
4. Update the "Statistics" total and latest update date ✓

---
<!-- [Evolution stats] Cumulative items completed in this package: 19 | New patterns this time: 1 (Resolve-ReverseHostExe subprocess entry unification) | Toolchain issues fixed this time: 3 (r2 fallback / hardcoded powershell / pin gate StrictMode) -->
<!-- [Community contribution] This fix addresses a bootstrap defect in the repository itself and qualifies as a fix-type PR under CONTRIBUTING.md; ask the user whether to submit after completion. -->
