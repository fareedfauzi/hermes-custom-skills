# .NET Reverse Engineering Common Workflow

Full workflow details, IL patch reliability, string decryptor extraction, state machine identification, dnlib scripting.

## Full workflow (end to end)

```text
1. Identify  → confirm it is a .NET managed program (not native)
2. Detect    → DIE / de4dot --detect identifies the obfuscator
3. Deobf     → de4dot deobfuscation (keep the original sample)
4. Static    → browse in dnSpyEx, locate in the C# view, read key logic in the IL view
5. Dynamic   → dnSpyEx debugger breakpoint on the key method, see runtime plaintext
6. Patch     → edit in the IL editor, Save Module
```

Each step's output must be written to disk: original sample `target.exe` → unpacked `target-clean.exe` → patched `target-patched.exe`.

## IL patch vs C# patch reliability

**Core conclusion: use the IL editor for critical modifications, not the C# editor.**

| Dimension | C# editor (Edit Method C#) | IL editor (Edit IL) |
|------|---------------------------|---------------------|
| Compilation failure risk | High (missing references, syntax, lambda rewrite failures) | Practically zero |
| Information fidelity | The compiler regenerates IL, which may differ from the original IL | Replace as-is, edit instruction by instruction |
| Suitable for | Changing a string, changing a constant, simple logic | Changing a condition, removing a check, changing control flow |
| async/await/state machines | Frequently fails to compile or distorts | Directly edit state machine fields, reliable |

dnSpyEx's C# decompiler is based on read-only decompilation plus an attempt to recompile; for compiler-generated code (state machines, closures, `yield`) recompilation very easily fails. The IL editor edits instruction by instruction — what you see is what you get.

### Typical IL patch patterns

```text
Change a condition (if (check) → always true):
  Original: call bool Foo::Check()
      brfalse.s SKIP
  Change: ldc.i4.1            ; push true
      brfalse.s SKIP      ; now it never jumps, SKIP is not executed
  Or more directly:
      ldc.i4.1
      ret                 ; the method returns true directly

Change a condition (if (check) → always false):
  ldc.i4.0
  ret

Remove an entire check block:
  nop everything, or change to ret + correct return value

Change a string constant:
  Changing strings in the C# editor is usually OK (ldstr just swaps the token), but if the string is in a resource/encrypted you must change the decryption logic

Change a numeric constant:
  Edit the operand directly in the ldarg / ldc instruction
```

## State machine identification (async/await / yield)

C#'s `async/await` and `IEnumerator` yield compile into a **state machine**: the compiler generates a nested class whose `MoveNext()` uses a `state` field for switch dispatch. The dnSpyEx C# view restores it to async, but the decompilation may be distorted; the IL view of `MoveNext` is the most accurate.

```text
The MoveNext structure of async/await:
  switch(this.<>1__state) {
    case 0: ... logic before await; this.<>1__state = 1; await MoveNext;
    case 1: ... logic after await;
  }

To patch async logic: change the state transitions in MoveNext or the conditions in the specific case.
Editing async in the C# editor almost always fails → you MUST use IL.
```

## String decryptor extraction

See `obfuscators.md`. Here we add dnlib scripting for batch string decryption:

```csharp
// dnlib script: scan all string decryptor calls, restore at runtime and write back
// Usage: dotnet script decrypt.csproj target.exe 0x06000012
using System;
using System.Reflection;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using dnlib.DotNet.Emit;

var module = ModuleDefMD.Load(args[0]);
var decryptorToken = uint.Parse(args[1], System.Globalization.NumberStyles.HexNumber);

// Find the decryption method and call it via reflection (the assembly must be loaded into the AppDomain)
// Walk all methods and replace call Decryptor(token) with ldstr "decrypted result"
foreach (var type in module.GetTypes())
    foreach (var method in type.Methods)
    {
        if (!method.HasBody) continue;
        var instrs = method.Body.Instructions;
        for (int i = 0; i < instrs.Count; i++)
        {
            // Identify the call decryptor pattern, call the decryptor to get plaintext, replace with ldstr
            // (the reflection boilerplate for calling the decryptor is omitted here; the idea: load the original assembly →
            //   MethodInfo.Invoke to get plaintext → instrs[i] = OpCodes.Ldstr + operand=plaintext)
        }
    }

var opts = new ModuleWriterOptions(module);
module.Write("target-decrypted.exe", opts);
```

dnlib is the de facto standard for .NET metadata programming; de4dot uses it internally. It is the first choice when writing custom deobfuscation scripts.

## Dynamic debugging notes

The dnSpyEx debugger is far friendlier to .NET programs than to native ones:

- **Breakpoint at the method entry**: right-click the method → Add Breakpoint
- **Inspect object values**: once broken, the Locals / Watch windows show object fields and string contents directly
- **Memory writing**: you can directly change runtime variable values (Edit Value)
- **Exception breakpoints**: Debug → Exceptions, tick the exception types you want to break on — obfuscators often use exception-driven control flow, and breaking on exceptions reveals the real path

### Exception-driven control flow

Some obfuscators stuff normal logic into `try` and use `throw` + `catch` for jumps. Statically the IL looks like exception handling, but it is actually control flow:

```text
try { throw new CustomException(0x42); }
catch (CustomException e) {
    switch(e.Code) {
        case 0x42: real logic A; break;
        case 0x43: real logic B; break;
    }
}
```

Set an exception breakpoint (break on `CustomException`) and track how the `Code` value flows; it is faster than grinding through the IL.

## Module initializer (Module .cctor)

The static constructor of a `.NET` module (the `.cctor` of `<module>`) executes first when the assembly is loaded; obfuscators often put anti-tamper / decryption initialization here. Analysis order:

```text
1. Look at <module>.cctor (Module .cctor) first —— decryption/anti-debug initialization
2. Then look at Program.Main / Startup
3. If anti-tamper is in .cctor → patch .cctor first, then unpack
```

## Common pattern for extracting configuration / C2 / keys

Red-team tools and loaders often embed encrypted configuration in resources or fields and decrypt it at runtime:

```text
Locating procedure:
1. strings to see whether there is a plaintext URL/IP (usually none after obfuscation)
2. Find the byte[] field + decryption method (AES/XOR)
3. Break dynamically at the return point of the decryption method and dump the decrypted plaintext
4. Common: AES-256-CBC with Key==IV (the Codegate 2013 pattern, see the .NET section of reverse-engineering/tools.md)
```

Refer to `references/sharp-tools.md` for the specific configuration structure of red-team tools.

## Boundary with reverse-engineering

- **IL2CPP / NativeAOT** → compiled to native, no CLR metadata → go to `reverse-engineering/` (IDA/r2); this skill only does identification
- **Managed .NET** (standard C# exe/dll, Mono/Unity managed layer, Xamarin) → this skill
- **Hybrid (native loader + .NET payload)** → the loader part goes to `reverse-engineering/`; once the .NET payload is dumped, switch to this skill

## Deliverable inventory on disk

For each .NET reverse engineering task it is recommended to produce:
- `target-original.exe` (the original sample, untouched)
- `target-clean.exe` (after de4dot unpacking)
- `notes.md` (identified obfuscator, decryptor token, key method addresses, configuration/C2/key)
- `target-patched.exe` (after patching, if needed)
- `il-diff.txt` (IL before/after comparison, if a patch was made)