# Optional Sandbox Tool Profile (compared against bootstrap-manifest)

> Z3r0's default image ships a full set of tools; reverse-skill **does not bundle images** — use this table as a "coverage comparison" and for optional Docker suggestions.

## Capabilities reverse-skill can bootstrap automatically

Source: `skills/scripts/bootstrap-manifest.json` (the file is authoritative):

| Capability | Typical scenario |
|------|----------|
| jadx / apktool / adb / frida / frida-ps | Android |
| r2 / rabin2 | Binary CLI |
| idalib-mcp / idapro | IDA MCP |
| jeb-pro | Commercial Android / ARM decompiler (manual licensed install) |
| jshookmcp / reqable-mcp / anything-analyzer / agent-browser | Web/JS/packet capture/browser |
| ghidra-mcp | Ghidra |
| nmap / seclists / proxycat / burpsuite-mcp / pentestswarm | Pentesting |
| binwalk / pwntools / yara | Firmware/pwn/malware |

```powershell
powershell -File skills\scripts\bootstrap-reverse.ps1 -Capability @('jadx','nmap','yara') -StartServices
powershell -File skills\scripts\refresh-tool-index.ps1
```

## Common in the Z3r0 sandbox but not auto-installed by this package's manifest

| Tool | reverse-skill policy |
|------|-------------------|
| subfinder / amass / httpx / ffuf / nuclei / sqlmap | Documented install / Kali scripts / external MCP; **do not pretend bootstrap already has them** |
| Full Ghidra GUI | ghidra-mcp capability + manual plugin steps |
| gdb / pwndbg | Manual per platform docs; pwntools can be bootstrapped |
| hydra / hashcat | Manual or Kali |
| JEB Pro | Manual install after the user holds a license; any third-party MCP bridge MUST complete supply-chain review first |
| Reqable desktop client | User installs manually; `reqable-mcp` only registers the MCP runtime at the official pinned version |
| SecLists | seclists capability |

## Recommended "lightweight Docker operations" profile (optional, not a dependency)

Only when the user **themselves** has Docker and an authorized lab:

```text
Minimal: nmap + nuclei + sqlmap containers or a pentestMCP-like image
Mobile: jadx + apktool + frida on the host
Reverse: IDA/r2 on the host + tool-index
```

**MUST NOT** require the user to install Z3r0 in order to use reverse-skill.

## network_profile linkage

Scanning inside the sandbox is still constrained by the case `scope.md`'s `network_profile`:

- `offline` → do not start containers that scan externally  
- `authorized_target_only` → containers may only hit in_scope  
