# IDA ↔ reverse-skill Integration (portable)

This page contains generic steps and no absolute paths for any particular machine. The machine-specific readiness report stays in `LOCAL-READINESS.md` at the repository root (already gitignored).

## Target configuration

| Item | Convention |
|----|------|
| IDA installation directory | environment variable `IDADIR` (the directory contains `ida.exe` or `ida.dll`) |
| HTTP MCP | `http://127.0.0.1:13337/mcp` |
| Client server name | keep only **`idapro`** (do not also register `ida-pro-mcp`) |
| Startup | `scripts/start.ps1` (`--unsafe`, no `?ext=dbg`) |
| Opening a database | for large files prefer `scripts/open.ps1`; do not call `idb_open` directly through some clients |

Two MCP names pointing at the same 13337 registers the tools twice and fights the idalib worker for the port.

## Installation

```powershell
setx IDADIR "<your IDA installation directory>"

# MUST use mrexodia/ida-pro-mcp, not the PyPI ida-mcp
python -m pip install "git+https://github.com/mrexodia/ida-pro-mcp.git"

# Activate idalib (adjust the path to the local IDA)
python "<IDADIR>\idalib\python\py-activate-idalib.py" -d "<IDADIR>"

# Install the plugin + client configuration
python -m ida_pro_mcp --install --transport streamable-http --scope global
```

## Startup and keep-alive

A `type: http` MCP entry does not spawn the process on its behalf. When 13337 is not listening, all clients report error.

| Script | Purpose |
|------|------|
| `scripts/start.ps1` | if healthy, `OK:<n>:reuse` and refresh last-healthy; a port that is listening but whose RPC times out counts as busy and is not killed; replace the managed supervisor only when nobody is listening, `py_eval` is missing, or tools/list keeps failing for more than 3 minutes (and there is no `opening.lock`); never kill `ida.exe` |
| `scripts/watchdog.ps1` | checks every minute; reuse when healthy; GUI / `open.ps1` database-open lock / last-healthy less than 3 minutes old → reuse; **only `-Force` after tools/list has failed continuously for more than 3 minutes** |
| `scripts/recover.ps1` | immediately `-Force` restarts the supervisor (without killing `ida.exe`). Use this when an HTTP client marks `idapro` as error |
| `scripts/install-autostart.ps1` | registers the scheduled task `reverse-skill-ida-mcp` (at logon + every minute) |
| `scripts/start-gui.ps1` | starts the GUI plugin when idalib license fails |
| `scripts/open.ps1` | calls `idb_open` directly over HTTP, bypassing the schema validation of some clients |

Logs: `%LOCALAPPDATA%\reverse-skill\ida-mcp\supervisor.log` and `watchdog.log`.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "skills\ida-reverse\scripts\start.ps1"
powershell -NoProfile -ExecutionPolicy Bypass -File "skills\ida-reverse\scripts\open.ps1" -Path "C:\path\to\target.exe" -TimeoutSeconds 600
powershell -NoProfile -ExecutionPolicy Bypass -File "skills\ida-reverse\scripts\install-autostart.ps1"
```

When the GUI occupies 13337 but has not replied for the moment, `start.ps1` prints `WARN:gui_busy` and exits, to avoid killing an IDA that is in the middle of analysis.

## Clients

All point at Streamable HTTP: `http://127.0.0.1:13337/mcp`, with server name `idapro`.

After changing the configuration you must start a new session. If the port is not listening when Cursor starts, starting the service afterwards still **will not reconnect automatically**; you need to refresh manually in the MCP panel.

## Known caveats

1. System32 files: `open.ps1` copies them to a temporary path (the output carries `(temp copy)`)
2. Do not call `idb_open` directly through some clients' MCP
3. `start.ps1` prefers `python -m ida_pro_mcp.idalib_supervisor`, which is more stable than the `.cmd` wrapper
4. When a formal installation and a desktop portable package coexist, `IDADIR` takes precedence
5. Do not add `?ext=dbg` (debugger tools are not exposed by default)
