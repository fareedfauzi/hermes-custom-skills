# .NET Reverse Engineering Common Workflow

Complete workflow details, IL patch reliability, string decryptor extraction, state machine identification, dnlib scripting.

## Complete workflow (end to end)

```text
1. Identify  → use CLR header and metadata to confirm managed identity and determine mixed mode
2. Preserve  → hash the original sample, set up a read-only static evidence workspace
3. Detect    → DIE + metadata/name/control-flow heuristics to identify obfuscation
4. Static    → use C# for navigation, verify critical logic with IL/metadata tokens
5. Decide    → generate a static rewritten copy only when necessary and explicitly authorized
6. Verify    → hash the output, build a manifest, run an IL/metadata diff and integrity check
```

Dynamic debugging, target execution, and patching are separate explicitly authorized scopes, not default steps. When a static task ends, it should retain the original hash, the workspace, analysis gaps, and the before/after diff of any rewritten copy.

## IL patch vs C# patch reliability

**Core conclusion: use the IL editor for critical modifications, not the C# editor.**

| Dimension | C# editor (Edit Method C#) | IL editor (Edit IL) |
|------|---------------------------|---------------------|
| Compilation failure risk | High (missing references, syntax, lambda rewrite failures) | Essentially zero |
| Information fidelity | The compiler regenerates IL, which may differ from the original IL | Replaced verbatim, modified instruction by instruction |
| Applicable to | Changing a string, a constant, simple logic | Changing a check, removing a validation, changing control flow |
| async/await/state machines | Often fails to compile or distorts the logic | Directly edits state machine fields, reliable |

dnSpyEx's C# decompiler is based on read-only decompilation plus an attempt to recompile; recompiling compiler-generated code (state machines, closures, `yield`) fails very easily. The IL editor edits instruction by instruction — what you see is what you get.

### Typical IL patch patterns

```text
Change a check (if (check) → always true):
  Original: call bool Foo::Check()
      brfalse.s SKIP
  Change to: ldc.i4.1            ; push true
      brfalse.s SKIP      ; now it never jumps, so SKIP is not executed
  Or more directly:
      ldc.i4.1
      ret                 ; the method returns true directly

Change a check (if (check) → always false):
  ldc.i4.0
  ret

Delete an entire validation block:
  nop everything out, or change to ret + the correct return value

Change a string constant:
  Changing a string in the C# editor is usually OK (ldstr just swaps the token), but if the string lives in resources/encryption you must change the decryption logic

Change a numeric constant:
  Modify the operand of the ldarg / ldc instruction directly
```

## State machine identification (async/await / yield)

C# `async/await` and `IEnumerator` yield compile into a **state machine**: the compiler generates a nested class whose `MoveNext()` uses a `state` field for switch dispatch. The dnSpyEx C# view restores it back to async, but the decompilation may be distorted; the IL view of `MoveNext` is the most accurate.

```text
MoveNext structure for async/await:
  switch(this.<>1__state) {
    case 0: ... logic before the await; this.<>1__state = 1; await MoveNext;
    case 1: ... logic after the await;
  }

To patch async logic: change the state transitions in MoveNext or the checks in a specific case.
Editing async in the C# editor almost always fails → you MUST use IL.
```

## String decryptor extraction

See `obfuscators.md` for details. Here we add dnlib scripting for batch string decryption:

```csharp
// dnlib script: scan all string decryptor calls, restore them at runtime, then write back
// Usage: dotnet script decrypt.csproj target.exe 0x06000012
using System;
using System.Reflection;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using dnlib.DotNet.Emit;

var module = ModuleDefMD.Load(args[0]);
var decryptorToken = uint.Parse(args[1], System.Globalization.NumberStyles.HexNumber);

// Find the decryption method and invoke it via reflection (the assembly must be loaded into the AppDomain)
// Walk every method and replace call Decryptor(token) with ldstr "decrypted result"
foreach (var type in module.GetTypes())
    foreach (var method in type.Methods)
    {
        if (!method.HasBody) continue;
        var instrs = method.Body.Instructions;
        for (int i = 0; i < instrs.Count; i++)
        {
            // Recognize the call-to-decryptor pattern, invoke the decryptor to get the plaintext, and replace it with ldstr
            // (the reflection boilerplate for calling the decryptor is omitted here; the idea: load the original assembly →
            //   MethodInfo.Invoke to get the plaintext → instrs[i] = OpCodes.Ldstr + operand=plaintext)
        }
    }

var opts = new ModuleWriterOptions(module);
module.Write("target-decrypted.exe", opts);
```

dnlib is the de facto standard for .NET metadata programming; de4dot uses it internally. It is the first choice when writing custom deobfuscation scripts.

## Dynamic debugging notes

The dnSpyEx debugger is far friendlier to .NET programs than to native ones:

- **Breakpoint at method entry**: right-click the method → Add Breakpoint
- **Inspect object values**: once broken, the Locals / Watch windows show object fields and string contents directly
- **Memory writes**: you can modify runtime variable values directly (Edit Value)
- **Exception breakpoints**: Debug → Exceptions, tick the exception types you want to break on — obfuscators often drive control flow with exceptions, and breaking on exceptions reveals the real path

### Exception-driven control flow

Some obfuscators stuff normal logic into `try` and use `throw` + `catch` for jumps. Statically the IL looks like exception handling; in reality it is control flow:

```text
try { throw new CustomException(0x42); }
catch (CustomException e) {
    switch(e.Code) {
        case 0x42: real logic A; break;
        case 0x43: real logic B; break;
    }
}
```

Set an exception breakpoint (break on `CustomException`) and trace the flow of the `Code` value — that is faster than grinding through the IL.

## Module initializer (Module .cctor)

A `.NET` module's static constructor (`<module>`'s `.cctor`) runs first when the assembly loads; obfuscators often put anti-tamper / decryption initialization there. Analysis order:

```text
1. Look at <module>.cctor (Module .cctor) first —— decryption/anti-debug initialization
2. Then look at Program.Main / Startup
3. If anti-tamper is in .cctor → patch .cctor first, then unpack
```

## Common pattern for extracting configuration / C2 / Key

Red team tools and loaders often embed an encrypted configuration in resources or fields and decrypt it at runtime:

```text
Locating procedure:
1. Run strings to check for plaintext URLs/IPs (usually absent after obfuscation)
2. Find the byte[] field + decryption method (AES/XOR)
3. Dynamically break at the return point of the decryption method and dump the decrypted plaintext
4. Common: AES-256-CBC with Key==IV (Codegate 2013 pattern, see the .NET section of reverse-engineering/tools.md)
```

See the .NET section of `references/sharp-tools.md` for the specific configuration structures of red team tools.

## Boundary with reverse-engineering

- **IL2CPP / NativeAOT** → compiles to native with no CLR metadata → go to `reverse-engineering/` (IDA/r2); this skill only does identification
- **Managed .NET** (standard C# exe/dll, Mono/Unity managed layer, Xamarin) → this skill
- **Mixed (native loader + .NET payload)** → the loader part goes to `reverse-engineering/`; once the .NET payload is dumped, switch to this skill

## Deliverable checklist

Each .NET reverse engineering task should produce:
- `target-original.exe` (original sample, untouched)
- `target-clean.exe` (after de4dot unpacking)
- `notes.md` (identified obfuscator, decryptor token, key method addresses, configuration/C2/key)
- `target-patched.exe` (after patching, if needed)
- `il-diff.txt` (IL before/after comparison, if patching was done)
