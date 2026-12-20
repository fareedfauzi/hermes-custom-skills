# Red-Team Sharp* Tool Analysis & Tool Install Matrix & dnSpy MCP

## Red-team Sharp* tool analysis

Red-team tools are largely written in C# (the Sharp* family); reverse engineering them is a common scenario: understanding detection logic, changing signatures, extracting embedded configuration.

### Common Sharp* tools quick reference

| Tool | Function | Reverse engineering focus |
|------|------|-----------|
| **Rubeus** | Kerberos attacks (AS-REP roast / Kerberoast / S4U / pass-the-ticket) | Rubeus's project structure is fixed; look at the `Interop.*` P/Invoke sections for native calls |
| **SharpHound** | BloodHound data collector | LDAP query logic, the set of collected attributes |
| **SharpShell / SharpWS** | Remote execution, lateral movement | WMI / WinRM calls, command obfuscation |
| **Seatbelt** | Information gathering | List of collected items, decision logic |
| **SharpRoast** | Kerberoasting | Ticket request/parsing |
| **Inveigh / SharpSploit** | Man-in-the-middle / general exploitation framework | Reflective loading, API call chains |

### General analysis routine

```text
1. Open in dnSpyEx (usually unobfuscated; a few teams add ConfuserEx)
2. Look at Program.Main or the entry command dispatch (Rubeus uses a switch(command) structure)
3. Find the implementation class/method of the target command
4. Look at the P/Invoke section (Interop.* namespace) —— native API calls are here
5. Extract embedded resources (some tools embed configuration/templates)
6. If signatures need changing (EDR evasion): change command strings, API calls, string constants
```

### Rubeus structure example

Rubeus dispatches by command, one class per subcommand. To find the Kerberoasting logic:

```text
Entry: Rubeus.CommandLineParser → parses args
Dispatch: switch(command) → "kerberoast" → executes Ask.TGS(...)
P/Invoke: Rubeus.Interop.Lsa* / Native.cs → native Kerberos API
Key: LsaCallAuthenticationPackage (KERB_RETRIEVE_TKT_REQUEST)
```

Changing signatures (evasion): change the command string `"kerberoast"` to a custom name, change the `Rubeus` banner string, change the P/Invoke call order.

### Embedded configuration extraction

Many loaders/tools embed C2, keys, and certificates encrypted in resources or fields:

```powershell
# Look at Resources (resource tree) in dnSpyEx
# or from the command line
powershell -c "[System.Reflection.Assembly]::LoadFile('target.exe').GetManifestResourceNames()"
# Once the resource is found: right-click in dnSpyEx → Extract / Save
```

Configuration decrypted at runtime → break dynamically at the return point of the decryption method and dump the plaintext (see `common-workflow.md`).

---

## Tool install matrix

### Windows (preferred; dnSpyEx is a GUI)

```powershell
# Option A: Chocolatey
choco install dnspy ilspy de4dot detect-it-easy

# Option B: download releases manually (recommended, version controllable)
# dnSpyEx:    https://github.com/dnSpyEx/dnSpy/releases
# de4dot:     https://github.com/de4dot/de4dot/releases
# ILSpy:      https://github.com/icsharpcode/ILSpy/releases
# DIE:        https://github.com/horsicq/Detect-It-Easy/releases
# dnlib:      dotnet add package dnlib  (NuGet)
```

### Linux / macOS (no dnSpyEx GUI; use the CLI)

```bash
# ILSpy CLI decompilation
dotnet tool install -g ilspycmd
ilspycmd target.exe -p -o outdir/         # decompile to a directory

# cross-platform de4dot (needs mono or dotnet)
# download the de4dot release .dll and run it with dotnet
dotnet de4dot.dll target.exe -o target-clean.exe

# dnlib (scripting, needs the dotnet SDK)
dotnet new console -o dnclean && cd dnclean
dotnet add package dnlib

# DIE CLI (diec)
# Linux: install from https://github.com/horsicq/Detect-It-Easy
diec target.exe
```

### .NET runtime prerequisites

```bash
# Linux
sudo apt install dotnet-runtime-8.0        # or 6.0/7.0 depending on the target
# macOS
brew install --cask dotnet-sdk
```

> dnSpyEx (with IL editor + debugger) only exists as a Windows GUI. On Linux/macOS, .NET reverse engineering can only use `ilspycmd` decompilation + `dnlib` script patching; there is no equivalent interactive debugging GUI. When patching is needed, prefer Windows.

---

## dnSpy MCP integration

There are already several dnSpy MCP projects in the community that expose dnSpy's decompilation/IL inspection as MCP tools the AI can call directly — fully consistent with reverse-skill's MCP philosophy.

### Mainstream dnSpy MCP projects

| Project | Features | Integration |
|------|------|------|
| **soufianetahiri/dnspy-mcp** | core MCP server exposing decompile, IL inspection, etc. | Claude Code / Cursor |
| **AgentSmithers/DnSpy-MCPserver-Extension** | runs as a dnSpyEx extension, deep GUI integration | loaded inside dnSpyEx |
| **malwarecakefactory/dnspy-mcp-extension** | 33 tools covering the whole triage → deobfuscation flow | end-to-end automation |

### Registering in the Claude MCP config

After installing the dnSpyEx extension per the corresponding project README, register it in `~/.claude/mcp.json` (command/args per the project README):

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

After registration, this skill's AI linkage path: the user says "analyze this .NET" → routed to `dotnet-reverse/` → prefer the `dnspy_decompile` / `dnspy_inspect_il` tool surface → fall back to the GUI if that fails.

> dnSpy MCP is not a built-in bootstrap capability of reverse-skill; the user must manually install the extension per the project README and register it. It could be added to `bootstrap-manifest.json` later.

---

## Community resource index

### Strongly recommended

- **Washi blog** — .NET reverse engineering expert: https://blog.washi.dev/posts/misconceptions-about-dotnet/
  - Core point: **do not over-rely on dnSpy's C# decompiler; get familiar with the IL editor** (consistent with this project's IL-first principle)
- **dnSpyEx** — the actively maintained fork of dnSpy: https://github.com/dnSpyEx/dnSpy
- **de4dot** — .NET deobfuscation: https://github.com/de4dot/de4dot
- **dnlib** — metadata programming: https://github.com/dnlib/dnlib

### Hands-on tutorials

- Medium "De-obfuscating and reversing a .NET/C# spyware" — dnSpy + de4dot hands-on info-stealer deobfuscation
- YouTube "dnSpy Patch .NET EXEs & DLLs" — step-by-step patching + keygen
- Kanxue forum .NET reverse engineering section — search ".net reverse" / "dnSpy" / "ConfuserEx" for many hands-on threads, Nuitka reverse engineering, AV evasion discussions
- Guided Hacking "Top 5 .NET Reverse Engineering Tools" — dnSpy is still ranked first
- StackExchange / Reverse Engineering — advanced questions such as `DynamicMethod` debugging

### Existing .NET resources in this repository (cross-links)

- `reverse-engineering/tools.md` `.NET Analysis` section — dnSpy/ILSpy tool quick reference + the Codegate 2013 two-stage XOR+AES-CBC pattern
- `reverse-engineering/field-notes.md` `.NET` section — tool notes
- `reverse-engineering/awesome-re-resources.md` — de4dot included
- `field-journal/seed-014_unity-il2cpp-reverse.md` — Unity IL2CPP (native side, complementary to the .NET managed layer)

In-depth .NET reverse engineering content converges on this module; keeping a quick-reference index in `reverse-engineering/` is enough.