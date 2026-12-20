# Static Analysis and Deobfuscation of .NET Obfuscators

First preserve the original assembly and complete the static evidence export, then decide whether rewriting is needed. For the Linux static baseline, use DIE for heuristic identification and ILSpy/IL to verify logic; when rewriting is needed, prefer maintained cross-platform tools. Do not execute the assembly by default, invoke string decryptors, dump at runtime, use Wine/Windows dynamic paths, or enable MCP/HTTP services.

## Master decision table

| Obfuscator | de4dot type | Typical characteristics | Automatic unpacking | Manual points |
|--------|-------------|---------|---------|---------|
| ConfuserEx 1.x/2.x | `cfze` | anti-tamper, control-flow mangling, string encryption, anti-debug | ✅ mostly automatic | newer versions need anti-tamper patched first |
| ConfuserEx 3.x / private forks | `cfze` | same as above + custom protector | ⚠️ partial | runtime dump / dnlib |
| SmartAssembly | `sa` | string encoding, resource compression, method call hiding | ✅ automatic | resource decompression |
| Babel.NET | `babel` | method body encryption, control flow, strings | ✅ automatic | — |
| Eazfuscator.NET | `eaz` | string/resource encryption, expression obfuscation | ⚠️ partial | string decryptor |
| .NET Reactor | `reactor` | necrobit (code section encryption) + anti-tamper | ⚠️ hard on new versions | dump + rebuild metadata |
| Themida .NET | — | packer shell + virtualization | ❌ de4dot cannot handle it | dump memory, take the native approach |
| Agile.NET / CliSecure | `agile` | method body encryption | ✅ automatic | — |

## Static rewrite safety gate

Before running any deobfuscator:

1. Save the original SHA-256 and a read-only evidence workspace.
2. Confirm the tool version is still maintained and check whether it has a code-execution path on the input assembly.
3. Write only to a new file; record the output hash and the IL/metadata diff.
4. Tools like de4dotEx MUST keep unsafe execution off; `--unsafe-code-execution`, dynamic string decryption, load-new-process, Wine/Windows, MCP, and HTTP modes are prohibited.
5. If recovery depends on executing target code, stop at detection-only / partial recovery and record the limitation in the report.

Original de4dot and old forks serve only as algorithm references, not as default production dependencies. For new custom static cleanup, prefer AsmResolver; choose dnlib when reusing existing de4dot/dnlib algorithms.

---

## ConfuserEx (most common)

### Identifying it

- The entry module `<module>` class has an anti-tamper check carrying `[MethodImpl(NoInlining)]`
- Heavy use of `Dictionary<string, T>` string decryptor calls
- Control-flow flattening (switch dispatch + state variables)
- `.cmp` compressed resources embedded in resources
- dnSpyEx C# view: class/method names are gibberish (`\uXXXX` or meaningless characters), and method bodies are full of `int num = ...; switch(num)`

### Unpacking procedure

```powershell
# 1. Standard unpacking
de4dot target.exe -o target-clean.exe

# 2. If de4dot reports "unknown" or the unpacked binary will not open → newer/private-fork ConfuserEx
#    check anti-tamper first:
Open in dnSpyEx → find the integrity check in Module .cctor or Main
```

### anti-tamper bypass (common in newer ConfuserEx)

ConfuserEx's `anti tamper` verifies method body hashes at runtime and crashes if they are modified. de4dot usually handles old versions; new versions need manual work:

```text
Method A — patch the check function directly in dnSpyEx:
  1. Find the anti-tamper check method (usually called from the static constructor of <module>)
  2. IL edit: change the check method body to ret (return directly)
  3. Save → feed to de4dot again

Method B — runtime dump:
  1. Run it with MegaDumper / ExtremeDumper and dump the assembly from memory
  2. The dump is already decrypted; use de4dot to clean up the residue
```

### After control flow is restored

de4dot restores flattened switch dispatch back to normal if/while. If it is not fully restored (you still see a residual state machine), run de4dot again or follow the IL manually.

---

## SmartAssembly

```powershell
de4dot --type sa target.exe -o target-clean.exe
```

Characteristics:
- Strings are encoded with the `SmartAssembly.Runtime.Strong` family
- Resource compression (`{assembly}.Resources`)
- Method call hiding (`ProcessCaller` / indirect call)

de4dot has the best compatibility with SmartAssembly — basically one-shot.

---

## .NET Reactor (necrobit)

`.NET Reactor`'s **necrobit** encrypts real method bodies into resources and decrypts/injects them at runtime; the original method body is an empty shell. de4dot works on older versions but often fails on newer ones (4.x+).

```text
When de4dot fails:
1. Let the program run (dotnet target.exe or just double-click)
2. Dump process memory with MegaDumper / ExtremeDumper → export the decrypted assembly
3. Use de4dot to clean the residual obfuscation in the dump output
4. If metadata is damaged, rebuild it with dnlib (see common-workflow.md)
```

---

## Manual string decryptor extraction

Obfuscators encrypt strings and call a decryption method at runtime to restore them. de4dot can usually identify the decryptor automatically; when it fails, do it manually:

```text
1. Find the decryption method in dnSpyEx (signature is usually fixed: static string Decrypt(int) or Decrypt(string, int))
   - characteristics: called very often, arguments are numeric constants, returns string
2. Note the method token (e.g. 0x06000012)
3. Point de4dot at the decryptor:
   de4dot --strtyp delegate --strtok 0x06000012 target.exe -o target-clean.exe
```

If even the decryption method itself is obfuscated (control-flow flattening), you need to remove the control-flow obfuscation before locating the decryptor.

## Common anti-debug techniques

| Technique | Location | Bypass |
|------|------|------|
| `Debugger.IsAttached` check | any method | IL change to `ldc.i4.0; ret` or patch the getter |
| `Debugger.IsLogging` | — | same as above |
| Timing check (`DateTime.Now` delta) | method entry | patch out the delta comparison |
| `CheckRemoteDebuggerPresent` P/Invoke | — | nop out the call |
| Exception-driven control flow (try/catch path selection) | main logic | cannot simply nop; you must analyze the real path through the catch block |

> .NET anti-debug is simpler than native — mostly managed API calls, one line of IL edit in dnSpyEx.

## Fallbacks when de4dot fails

1. **de4dot --detect** to see the identification result and compare with the table above
2. **Runtime dump** (MegaDumper / ExtremeDumper / Process Hacker module export)
3. **dnlib script** to decrypt manually (see the dnlib section of common-workflow.md)
4. **Dynamic first**: run it, break at the decryption point, look at the plaintext directly — you get intelligence without unpacking

Community references: Washi's blog "misconceptions-about-dotnet" (common misconceptions about IL analysis), the Kanxue .NET reverse engineering board, Guided Hacking "Top 5 .NET RE Tools".
