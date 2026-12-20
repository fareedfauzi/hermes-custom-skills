# Red Team Sharp* Tool Analysis & Tool Installation Matrix & dnSpy MCP

## Red Team Sharp* Tool Analysis

Red team tools are largely written in C# (the Sharp* family); reverse engineering them is a common scenario: understanding detection logic, changing signatures, and extracting embedded configuration.

### Quick reference of common Sharp* tools

| Tool | Function | Reverse engineering focus |
|------|------|-----------|
| **Rubeus** | Kerberos attacks (AS-REP roast / Kerberoast / S4U / pass-the-ticket) | Rubeus's project structure is fixed; look at the `Interop.*` P/Invoke sections for native calls |
| **SharpHound** | BloodHound data collector | LDAP query logic, the set of collected properties |
| **SharpShell / SharpWS** | Remote execution, lateral movement | WMI / WinRM calls, command obfuscation |
| **Seatbelt** | Information gathering | the list of collected items, decision logic |
| **SharpRoast** | Kerberoasting | ticket requests/parsing |
| **Inveigh / SharpSploit** | man-in-the-middle / general exploitation framework | reflective loading, API call chains |

### General analysis routine

```text
1. Open in dnSpyEx (usually unobfuscated; a few teams add ConfuserEx)
2. Look at Program.Main or the entry command dispatch (Rubeus uses a switch(command) structure)
3. Find the implementation class/method of the target command
4. Look at the P/Invoke sections (Interop.* namespace) —— native API calls live here
5. Extract embedded resources (some tools embed configuration/templates)
6. To change signatures (EDR evasion): change command strings, API calls, string constants
```

### Rubeus structure example

Rubeus dispatches by command, with one class per subcommand. To find the Kerberoasting logic:

```text
Entry: Rubeus.CommandLineParser → parse args
Dispatch: switch(command) → "kerberoast" → execute Ask.TGS(...)
P/Invoke: Rubeus.Interop.Lsa* / Native.cs → native Kerberos API
Key: LsaCallAuthenticationPackage (KERB_RETRIEVE_TKT_REQUEST)
```

Changing signatures (evasion): rename the command string `"kerberoast"` to a custom name, change the `Rubeus` banner string, change the P/Invoke call order.

### Embedded configuration extraction

Many loaders/tools embed C2, keys, and certificates encrypted in resources or fields:

```powershell
# View Resources (the resource tree) in dnSpyEx
# or from the command line
powershell -c "[System.Reflection.Assembly]::LoadFile('target.exe').GetManifestResourceNames()"
# Once the resource is found, right-click in dnSpyEx → Extract / Save
```

For configuration decrypted at runtime → break dynamically at the return point of the decryption method and dump the plaintext (see `common-workflow.md`).

---

## Tool installation matrix

### Windows (preferred; dnSpyEx is a GUI)

```powershell
# Option A: Chocolatey
choco install dnspy ilspy de4dot detect-it-easy

# Option B: download releases manually (recommended, version-controllable)
# dnSpyEx:    https://github.com/dnSpyEx/dnSpy/releases
# de4dot:     https://github.com/de4dot/de4dot/releases
# ILSpy:      https://github.com/icsharpcode/ILSpy/releases
# DIE:        https://github.com/horsicq/Detect-It-Easy/releases
# dnlib:      dotnet add package dnlib  (NuGet)
```

### Linux / macOS (no dnSpyEx GUI; use CLI)

```bash
# ILSpy CLI decompilation
dotnet tool install -g ilspycmd
ilspycmd target.exe -p -o outdir/         # decompile into a directory

# de4dot cross-platform (needs mono or dotnet)
# download the de4dot .dll from a release and run it with dotnet
dotnet de4dot.dll target.exe -o target-clean.exe

# dnlib (scripted, needs the dotnet SDK)
dotnet new console -o dnclean && cd dnclean
dotnet add package dnlib

# DIE CLI (diec)
# Linux: install from https://github.com/horsicq/Detect-It-Easy
diec target.exe
```

### .NET runtime prerequisite

```bash
# Linux
sudo apt install dotnet-runtime-8.0        # or 6.0/7.0 depending on the target
# macOS
brew install --cask dotnet-sdk
```

> dnSpyEx (with an IL editor + debugger) exists only as a Windows GUI. On Linux/macOS, .NET reverse engineering is limited to `ilspycmd` decompilation + `dnlib` script patching — there is no equivalent interactive debugging GUI. When patching is needed, prefer Windows.

---

## dnSpy MCP (non-default path)

MCP is not part of the Linux static analysis baseline. Evaluate dnSpy MCP only when the user explicitly requests it, the connection is authorized, and the task permits a long-running service; installing or starting MCP/HTTP services for ordinary static evidence export is prohibited.

### Mainstream dnSpy MCP projects

| Project | Features | Fit |
|------|------|------|
| **soufianetahiri/dnspy-mcp** | core MCP Server, exposing decompile, IL inspection, and other tools | Claude Code / Cursor |
| **AgentSmithers/DnSpy-MCPserver-Extension** | runs as a dnSpyEx extension, deeply integrated with the GUI | loaded inside dnSpyEx |
| **malwarecakefactory/dnspy-mcp-extension** | 33 tools covering the full triage → deobfuscation flow | full-flow automation |

### Registering in the Claude MCP configuration

After installing the dnSpyEx extension per the project's README, register it in `~/.claude/mcp.json` (the exact command/args follow the project README):

```json
{
  "mcpServers": {
    "dnspy": {
      "command": "dotnet",
      "args": ["path/to/dnspy-mcp.dll"]
    }
  }
}
```

After registration, this skill's AI integration path is: the user says "analyze this .NET" → route to `dotnet-reverse/` → prefer calling the `dnspy_decompile` / `dnspy_inspect_il` tool surface → fall back to the GUI if that fails.

> dnSpy MCP is not a built-in bootstrap capability of reverse-skill; the user must manually install the extension per the project README and register it. It may be added to `bootstrap-manifest.json` later.

---

## Community resource index

### Strongly recommended

- **Washi's blog** — a .NET reverse engineering expert: https://blog.washi.dev/posts/misconceptions-about-dotnet/
  - Core point: **do not over-rely on dnSpy's C# decompiler; be familiar with the IL editor** (consistent with this project's IL-first principle)
- **dnSpyEx** — the actively maintained fork of dnSpy: https://github.com/dnSpyEx/dnSpy
- **de4dot** — .NET deobfuscation: https://github.com/de4dot/de4dot
- **dnlib** — metadata programming: https://github.com/dnlib/dnlib

### Hands-on tutorials

- Medium "De-obfuscating and reversing a .NET/C# spyware" — hands-on dnSpy + de4dot deobfuscation of an info-stealer
- YouTube "dnSpy Patch .NET EXEs & DLLs" — step-by-step patching + keygen
- Kanxue forum .NET reverse engineering board — searching ".net reverse" / "dnSpy" / "ConfuserEx" yields many hands-on posts, Nuitka reverse engineering, and AV evasion discussions
- Guided Hacking "Top 5 .NET Reverse Engineering Tools" — dnSpy still ranks first
- StackExchange / Reverse Engineering — advanced topics such as `DynamicMethod` debugging

### Existing .NET resources in this repository (cross-links)

- `reverse-engineering/tools.md` `.NET Analysis` section — dnSpy/ILSpy tool quick reference + Codegate 2013 two-stage XOR+AES-CBC pattern
- `reverse-engineering/field-notes.md` `.NET` section — tool notes
- `reverse-engineering/awesome-re-resources.md` — de4dot is included
- `field-journal/seed-014_unity-il2cpp-reverse.md` — Unity IL2CPP (native side, complementary to the .NET managed layer)

In-depth .NET reverse engineering content converges in this module; keeping a quick-reference index in `reverse-engineering/` is sufficient.
