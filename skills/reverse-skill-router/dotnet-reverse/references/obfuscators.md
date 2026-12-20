# .NET Obfuscator Deobfuscation in Depth

Identification, unpacking, and anti-tamper bypass for mainstream .NET obfuscators. Core tools: **de4dot** (automatically identifies most protectors) + **dnSpyEx** (manual patching) + **dnlib** (scripting).

## Master decision table

| Obfuscator | de4dot type | Typical characteristics | Auto unpack | Manual key points |
|--------|-------------|---------|---------|---------|
| ConfuserEx 1.x/2.x | `cfze` | anti-tamper, control-flow mangling, string encryption, anti-debug | ✅ mostly automatic | newer versions need the anti-tamper patched first |
| ConfuserEx 3.x / private modifications | `cfze` | same as above + custom protector | ⚠️ partial | runtime dump / dnlib |
| SmartAssembly | `sa` | string encoding, resource compression, hidden method calls | ✅ automatic | resource decompression |
| Babel.NET | `babel` | method body encryption, control flow, strings | ✅ automatic | — |
| Eazfuscator.NET | `eaz` | string/resource encryption, expression obfuscation | ⚠️ partial | string decryptor |
| .NET Reactor | `reactor` | necrobit (code section encryption) + anti-tamper | ⚠️ newer versions are hard | dump + rebuild metadata |
| Themida .NET | — | wrapper + virtualization | ❌ de4dot cannot | dump memory, take the native approach |
| Agile.NET / CliSecure | `agile` | method body encryption | ✅ automatic | — |

## Standard de4dot usage

```powershell
# Automatic identification (enough in most cases)
de4dot target.exe -o target-clean.exe

# Explicitly specify the type (when auto-detection fails)
de4dot --type cfze target.exe -o target-clean.exe

# Probe the protector type first
de4dot --detect target.exe

# Batch
de4dot *.exe

# Decrypt strings only, leave control flow alone (minimal intervention)
de4dot --strtyp delegate --strtok METHOD_TOKEN target.exe
```

de4dot's `--strtyp` / `strtok` mode: only decrypt the string decryptor (specify the decryption method token) and keep the original control flow. Suited to "just want to read the plaintext strings but do not want to touch anti-tamper" scenarios.

---

## ConfuserEx (the most common)

### Characteristic identification

- The entry module's `<module>` class carries an anti-tamper check with `[MethodImpl(NoInlining)]`
- Many `Dictionary<string, T>` string decryptor calls
- Control-flow flattening (switch dispatch + state variable)
- `.cmp` compressed resources embedded in resources
- dnSpyEx C# view: class/method names are garbage (`\uXXXX` or meaningless characters), and method bodies are full of `int num = ...; switch(num)`

### Unpacking procedure

```powershell
# 1. Standard unpacking
de4dot target.exe -o target-clean.exe

# 2. If de4dot reports "unknown" or the unpacked file will not open → newer/privately modified ConfuserEx
#    First confirm anti-tamper:
Open in dnSpyEx → look for the integrity check in Module .cctor or Main
```

### anti-tamper bypass (common in newer ConfuserEx)

ConfuserEx's `anti tamper` verifies method body hashes at runtime and crashes if they were modified. de4dot usually handles older versions; newer ones must be done manually:

```text
Method A — patch the verification function directly in dnSpyEx:
  1. Find the anti-tamper verification method (usually called in <module>'s static constructor)
  2. IL edit: change the verification method body to ret (return immediately)
  3. Save → then feed it to de4dot

Method B — runtime dump:
  1. Run it with MegaDumper / ExtremeDumper and dump the assembly from memory
  2. The dump is already decrypted; then use de4dot to clean up leftovers
```

### After control-flow recovery

de4dot restores flattened switch dispatch back into normal if/while. If it is not fully restored (you still see a leftover state machine), run de4dot again or follow the IL manually.

---

## SmartAssembly

```powershell
de4dot --type sa target.exe -o target-clean.exe
```

Characteristics:
- Strings encoded with the `SmartAssembly.Runtime.Strong` family
- Resource compression (`{assembly}.Resources`)
- Hidden method calls (`ProcessCaller` / indirect calls)

de4dot has the best compatibility with SmartAssembly — basically one command does it.

---

## .NET Reactor (necrobit)

`.NET Reactor`'s **necrobit** encrypts the real method bodies and stores them in resources, decrypting and injecting them at runtime; the original method body is an empty shell. de4dot works on older versions and often fails on newer ones (4.x+).

```text
When de4dot fails:
1. Get the program running (dotnet target.exe or just double-click)
2. MegaDumper / ExtremeDumper dump the process memory → export the decrypted assembly
3. Use de4dot to clean residual obfuscation from the dump
4. If metadata is corrupted, rebuild it with dnlib (see common-workflow.md)
```

---

## Manual string decryptor extraction

Obfuscators encrypt strings and call a decryption method at runtime to restore them. de4dot can usually identify the decryptor automatically; when it fails, do it manually:

```text
1. Find the decryption method in dnSpyEx (the signature is usually fixed: static string Decrypt(int) or Decrypt(string, int))
   - Characteristics: called in large numbers, argument is a numeric constant, returns string
2. Note the method token (e.g. 0x06000012)
3. Point de4dot at the decryptor:
   de4dot --strtyp delegate --strtok 0x06000012 target.exe -o target-clean.exe
```

If even the decryption method itself is obfuscated (control-flow flattening), you need to deobfuscate the control flow first and then locate the decryptor.

## Common anti-debug techniques

| Technique | Location | Bypass |
|------|------|------|
| `Debugger.IsAttached` check | any method | IL change to `ldc.i4.0; ret` or patch the getter |
| `Debugger.IsLogging` | — | same as above |
| Timing check (`DateTime.Now` delta) | method entry | patch out the delta comparison |
| `CheckRemoteDebuggerPresent` P/Invoke | — | nop out the call |
| Exception-driven control flow (try/catch path selection) | main logic | cannot simply nop; analyze the real path of the catch block |

> .NET anti-debug is simpler than native — most are managed API calls, a one-line IL change in dnSpyEx is enough.

## Fallbacks when de4dot fails

1. **de4dot --detect** to see the detection result, and compare against the table above
2. **Runtime dump** (MegaDumper / ExtremeDumper / Process Hacker module export)
3. **dnlib script** to decrypt manually (see the dnlib section of common-workflow.md)
4. **Dynamic first**: run it, break at the decryption point, and read the plaintext directly; you can get intelligence without unpacking

Community references: Washi blog "misconceptions-about-dotnet" (common misconceptions about IL analysis), the Kanxue .NET reverse engineering forum, Guided Hacking "Top 5 .NET RE Tools".