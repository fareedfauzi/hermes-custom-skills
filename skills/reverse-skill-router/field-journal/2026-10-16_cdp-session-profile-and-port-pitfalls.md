---
name: cdp-session-profile-and-port-pitfalls
description: Two operational pitfalls of a CDP debug session: the temp-directory profile gets cleaned by the OS, losing login state; an open LISTENING port does not mean it is CDP
metadata:
  type: project
---

# Two operational pitfalls of a CDP debug session

**Date**: 2026-10-16
**Scenario classification**: Other (browser forensics environment operations)

## Background

Digging into "post-login functionality" relies on a Chrome with a debugging port. Midway, CDP disconnected, and the investigation exposed two pitfalls,
neither of which is a code problem but rather a **environment criterion** problem.

## Pitfall 1: The debug Chrome's profile lives in the system temp directory → it gets cleaned, and login state disappears with it

This project's existing launch logic uses `path.join(os.tmpdir(), "rea-chrome-cdp")`.
**Once the system cleans the temp directory, that profile is gone** — taking **the user's login state in that window with it**.

**Symptom**: the CDP port disappears → relaunch → the page is redirected to the login page → `me_status: 401`.

**Fix**:
- A debug profile that needs **long-term login-state retention** must not go in `%TEMP%`; put it in a **stable directory** (such as `data/` in the project or `%LOCALAPPDATA%`).
- If a temp profile is unavoidable, accept that "every restart requires logging in again", and **explicitly confirm login state** in the workflow before starting work.

**Criterion**: before starting, run `GET /api/me` (or an equivalent identity endpoint) — `401` means login state is gone, don't rush into the digging.

## Pitfall 2: A port being in LISTENING **does not mean** it is a CDP endpoint

Measured: **9222 was in LISTENING**, so it was misjudged as "a debug port is already running" and reused directly —
result: `/json/version` **returned empty**, and the CDP call failed with `Unexpected end of JSON input`.

**Cause**: 9222 was occupied by the **regularly used Chrome main process** (which does not expose a debugging interface).

**Criteria (both must hold)**:
```bash
# 1) the port is listening
netstat -ano | grep ":9222.*LISTENING"
# 2) and it really is CDP -- check whether there is a Browser field
curl -s http://127.0.0.1:9222/json/version     # expected: {"Browser":"Chrome/...","Protocol-Version":"1.3",...}
```
**Checking only 1 leads to a misjudgment**. If 2 returns empty / non-JSON ⇒ it is not CDP.

**Why not just switch ports**: you cannot only look at the default port — when the debug port is taken, Chrome **shifts forward** (9222→9223…),
so the right approach is to **scan a range to find the one that actually responds to CDP**, rather than fixating on 9222.

## Appendix: the right way to launch a debug Chrome with login state

```bash
chrome.exe --remote-debugging-port=<port> \
           --user-data-dir=<stable directory, not %TEMP%> \
           --no-first-run --no-default-browser-check \
           --new-window <target URL>
```
- **A separate `--user-data-dir` is required**: an already running Chrome swallows the debugging arguments and the port does not take effect.
- **Launching from the Windows command line** should use `cmd /c start "" "chrome.exe" ...`; using `Start-Process` from certain shells
  or commands containing backticks easily goes wrong on paths/arguments (shell syntax errors were reported in testing).

## Collaboration discipline (observation in cooperation with the user)

"Open the window first, then ask the person to act": the observation window is **real-time**, so operations that already happened cannot be captured retroactively.
Therefore you must **open the window first**, then in the same reply tell the user "starting now, please act within the same tab",
and only read the results in one pass after the user replies that they are done. The reverse (tell first, open later) makes the user's actions fall outside the window and wastes a round.

## Evolution actions

- [x] Added pitfalls entries

## Environment information

- OS: win32 x64 ｜ Browser: Chrome 155

---

<!-- [Evolution stats] New patterns this time: 2 (profile persistence criterion / CDP port dual criterion) | Toolchain issues fixed this time: 2 -->
