# [Seed] Unity IL2CPP Game Reverse Engineering → Recover Metadata + Modify Logic

## Scenario category
Game security / mobile reverse engineering

## Objective overview
A Unity-packaged Android game (IL2CPP mode): the in-app purchase or core algorithm logic is written in C# but has been compiled to native. You need to recover method names, locate the key logic, and modify the implementation by patching / hooking.

## Full execution chain

1. Unpack the APK and confirm it is IL2CPP
   ```bash
   unzip target.apk -d apk
   ls apk/lib/arm64-v8a/        # seeing libil2cpp.so means IL2CPP
   ls apk/assets/bin/Data/Managed/Metadata/
   # key file: global-metadata.dat
   ```
2. Use **Il2CppDumper** to recover the metadata
   ```bash
   Il2CppDumper libil2cpp.so global-metadata.dat output/
   # outputs: DummyDll/ + script.json + il2cpp.h + dump.cs
   ```
3. Run the IDA IL2CPP script (`ida_with_struct.py`) once
   - Load libil2cpp.so → File → Script File → select ida_with_struct.py → select script.json
   - IDA can now see the C# method names, signatures, and strings
4. Search dump.cs by business keywords (`AddCoin` / `OnPurchase` / `Verify` / `IsVip` / `CheckSign`)
5. Take the offset of the key method → jump there in IDA to view the disassembly / decompilation
6. Choose the modification method:
   - **Static patch**: change the check directly in IDA to `mov w0, #1; ret`
   - **Dynamic hook**: Frida hooks the il2cpp method (with Frida-Il2CppBridge)
7. Verify by repacking / verify by injection

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Il2CppDumper reports an unsupported metadata version | newer Unity changed the metadata format | upgrade Il2CppDumper to the latest / use Il2CppInspectorRedux instead | 30min |
| global-metadata.dat is encrypted | AntiCheatToolkit / custom encryption was used | find the decryption function at game initialization (usually around il2cpp_init) → Frida dump after mmap | 2h |
| dump.cs shows method names but IDA does not match them | script.json and the so are inconsistent | must use outputs from the same dump; clear the cache when switching IDA | 20min |
| Frida hooking an IL2CPP method errors out | IL2CPP methods are not standard Java/ObjC; you must compute the method offset | use the frida-il2cpp-bridge library; do not hand-write Interceptor.attach | 1h |
| The game crashes after patching | file hash verification or anti-tamper | find and patch the hash check too, or use a hook so the file is not modified | 2h |
| The app crashes on launch after repacking | apksigner v2 signing cannot re-sign after bytes are modified | delete META-INF + apktool b + apksigner sign in one pass | 30min |

## Toolchain findings

- **Il2CppDumper** is old but still the default choice
- **Il2CppInspectorRedux** is more modern, supports newer Unity, and can output plugin scripts for IDA / Ghidra / Binary Ninja
- **frida-il2cpp-bridge** is the de facto standard for hooking on IL2CPP, N times stronger than raw Frida
- **DnSpy** / **dnSpyEx** to view DummyDll (the fake .NET assembly produced by the dump)
- **UnityCheat** family of helper tools (the GameGuardian family is out of scope here)

## Key code/commands

frida-il2cpp-bridge hook example:

```typescript
// hook.ts
import "frida-il2cpp-bridge";

Il2Cpp.perform(() => {
    const Assembly = Il2Cpp.domain.assembly("Assembly-CSharp").image;

    // hook static method
    const PlayerData = Assembly.class("PlayerData");
    PlayerData.method("AddCoin").implementation = function (n: number) {
        console.log("[+] AddCoin called with:", n);
        return this.method("AddCoin").invoke(99999); // change it to 99999
    };

    // hook instance method
    const Purchase = Assembly.class("Purchase");
    Purchase.method("VerifyReceipt").implementation = function () {
        console.log("[+] VerifyReceipt → always true");
        return true;
    };
});
```

```bash
# Compile + inject
npm install frida-il2cpp-bridge
frida-compile hook.ts -o hook.js
frida -U -f com.target.game -l hook.js --no-pause
```

IDA static patch:

```text
1. Open libil2cpp.so and run il2cpp_load_metadata.py
2. Jump to the offset corresponding to IsPurchaseValid in dump.cs
3. Change the function prologue to MOV W0, #1; RET (ARM64)
4. Apply Patches → Save → replace back into the APK → re-sign
```

## Improvement suggestions for this package

- `reverse-engineering/SKILL.md` already covers Unity, but lacks a case for the **complete IL2CPP workflow**
- Write `reverse-engineering/references/il2cpp-cheatsheet.md` as a standalone file: dump tool comparison, frida-bridge templates, handling encrypted metadata
- Add frida-il2cpp-bridge to the bootstrap manifest

## Reusable patterns/script snippets

**Standard IL2CPP workflow**:

```text
1. Confirm IL2CPP (check whether lib/abi contains libil2cpp.so)
2. Find the metadata (assets/bin/Data/Managed/Metadata/global-metadata.dat, or it is encrypted)
3. Recover with Il2CppDumper / Inspector
4. Bring the metadata back into IDA with the script
5. Search business keywords in dump.cs
6. Choose patch or hook
7. Verify (launch + real scenario)
```

**Handling encrypted metadata**:

```text
1. Frida hooks fopen/open family calls to see who reads global-metadata.dat
2. After mmap/read, dump the already-decrypted metadata from memory
3. Feed the memory dump as metadata to Il2CppDumper
```

## Evolution actions
- [ ] Add a complete il2cpp chapter to reverse-engineering/references
- [ ] Add frida-il2cpp-bridge / Il2CppInspectorRedux to bootstrap-manifest
- [x] The routing matrix already includes Unity / IL2CPP

## Environment info
- Windows / macOS (for running Il2CppDumper), target device Android arm64
- IDA Pro 7.7+ or Ghidra 11+
- frida-tools 16.x, frida-il2cpp-bridge 0.9+
- Unity versions: 2019.x - 2022.x (the metadata format differs slightly across versions)

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real game. The package name `com.target.game` is a placeholder.
