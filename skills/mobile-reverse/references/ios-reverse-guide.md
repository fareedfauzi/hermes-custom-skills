# iOS Reverse Engineering Specifics

## IPA Acquisition and Decryption

```bash
# download from the App Store
ipatool search "Target App"
ipatool purchase -b com.target.app
ipatool download -b com.target.app -o app.ipa

# extract an installed app from the device
# jailbroken device
scp root@device:/private/var/containers/Bundle/Application/*/Target.app .

# decrypt (the App Store binary is an encrypted FAT format)
# frida-ios-dump (recommended)
python3 dump.py com.target.app -o decrypted.ipa

# Clutch
Clutch -i  # list installed
Clutch -d 1  # decrypt the 1st one

# dumpdecrypted
DYLD_INSERT_LIBRARIES=dumpdecrypted.dylib /path/to/App
```

### Offline decryption: fairplay-decrypt (16-byte account credential)

Source <https://github.com/EthanArbuckle/fairplay-decrypt>, installed at `~/Developer/fairplay-decrypt` (built and self-checked on both Tom-MacM5 and M4-32G-001).

Difference from frida-ios-dump / Clutch: those two **must run on a jailbroken device and must load the target App on the device**; fairplay-decrypt is **offline unpacking** — as long as you have the 16-byte FairPlay credential of that App Store account, you can decrypt an encrypted IPA directly on macOS/Linux, with no device present and without loading the target App.

```bash
cd ~/Developer/fairplay-decrypt

# one-time setup (already done; only needed on a new machine)
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
make transform                     # builds only the C transformer; make all fails on machines with only CommandLineTools (see below)

# decrypt
.venv/bin/python decrypt.py /path/to/encrypted.ipa /path/to/decrypted.ipa \
  --credential /path/to/credential.bin
```

Key points:

- `credential.bin` is exactly 16 bytes and corresponds to **the account that owns the App**; one per account, reusable across Apps.
- The output path must not exist; the tool refuses to overwrite; the input and output cannot be the same file.
- Supports SUPF v3/v5, SINF `priv` 448 bytes and 440 bytes (440 must have its last 8 bytes all zero), and encrypted arm64 slices.
- `decrypt.py` relies on `transform` (the C transformer) + `transform_const_data.bin` in the same directory for page key derivation; **both must be in the project root**, otherwise it reports `build transform executable and keep constant-data file`.
- What it can decrypt are arm64 pages of the encrypted segment (`cryptid` non-zero); binaries that are already cryptid=0 are skipped, and when all are skipped it reports `no encrypted arm64 binaries`.

Credential retrieval (`credential-retrieval/`) requires **a jailbroken device that is already paired and reachable over root SSH**, plus `idevice_id` and `iproxy`:

```bash
python3 credential-retrieval/retrieve.py --output-dir /path/to/new-dir   # produces credential.bin
```

This submodule compiles iOS targets using `xcrun --sdk iphoneos`, and **requires a full Xcode install + `ldid`** (with only CommandLineTools you get `CommonCrypto/CommonCryptor.h not found`; Tom-MacM5 and M4-32G-001 are both currently in that state, so `make all` fails on both while `make transform` works). Therefore: **decryption is available anytime, but retrieving credentials requires a full Xcode + a jailbroken device**. If you obtained the credential elsewhere, just feed it to `--credential`.

## Mach-O Analysis

```bash
# basic information
otool -l TargetBinary | grep crypt    # encryption status
otool -L TargetBinary                 # dynamic library dependencies
otool -hv TargetBinary                # header information
jtool2 --pages TargetBinary           # memory page information

# Fat Binary thinning
lipo -info TargetBinary
lipo TargetBinary -thin arm64 -output TargetBinary_arm64

# symbol analysis
nm -g TargetBinary                    # exported symbols
nm -a TargetBinary                    # all symbols
swift-demangle <mangled_name>         # Swift symbol demangling

# class-dump
class-dump -H TargetBinary -o headers/
# export ObjC class and method declarations to the headers/ directory
```

## Objective-C Runtime Analysis

```text
Message-passing mechanism:
objc_msgSend(id self, SEL op, ...)  →  dynamic method dispatch
  ↓
Runtime lookup:
1. Class method list cache
2. Class method list
3. Superclass lookup level by level
4. +resolveInstanceMethod / +resolveClassMethod
5. forwardingTargetForSelector
6. methodSignatureForSelector + forwardInvocation
```

### Frida ObjC Hook

```javascript
// Hook an instance method
var hook = ObjC.classes.ClassName["- instanceMethod:"];
Interceptor.attach(hook.implementation, {
    onEnter: function(args) {
        // args[0] = self, args[1] = selector, args[2+] = method args
        console.log("self: " + new ObjC.Object(args[0]));
        console.log("arg: " + args[2].toInt32());
    }
});

// Hook a class method
var hook = ObjC.classes.ClassName["+ classMethod:"];
Interceptor.attach(hook.implementation, { ... });

// call an ObjC method
var NSString = ObjC.classes.NSString;
var str = NSString.stringWithString_("test");
console.log(str.UTF8String());
```

## Swift Reverse Engineering

```text
Swift name mangling:
$s10ModuleName5ClassC6method3argSi_tF
  │ │         │     │ │      │  │   └─ parameter type
  │ │         │     │ │      │  └───── return type  
  │ │         │     │ │      └──────── parameter name
  │ │         │     │ └─────────────── method name
  │ │         │     └──────────────── class name (length + name)
  │ │         └────────────────────── module name
  │ └──────────────────────────────── identifier marker
  └────────────────────────────────── global marker

Tools: swift-demangle, Hopper (automatic recovery)
```

## Jailbreak Detection Bypass

```text
Detection method categories:

1. Filesystem checks:
   □ /Applications/Cydia.app
   □ /var/lib/apt/
   □ /bin/bash
   □ /usr/sbin/sshd
   → Hook NSFileManager.fileExistsAtPath:

2. Sandbox escape detection:
   □ whether fork() succeeds (forbidden inside the sandbox)
   □ system() calls
   → Hook fork → return -1

3. Dyld injection detection:
   □ _dyld_get_image_count > limit value
   → clamp the return value to a reasonable range

4. Scheme detection:
   □ cydia:// URL Scheme
   → Hook UIApplication.canOpenURL:

5. sysctl checks:
   □ CTL_KERN/KERN_PROC/KERN_PROC_PID → kinfo_proc
   → Hook sysctl → clear the p_flag P_TRACED bit
```

### Unified Frida bypass script

```javascript
// file check bypass
var NSFileManager = ObjC.classes.NSFileManager;
var defaultManager = NSFileManager.defaultManager();
Interceptor.attach(defaultManager["- fileExistsAtPath:"].implementation, {
    onLeave: function(retval) {
        var path = ObjC.Object(args[2]).toString();
        if (path.includes("Cydia") || path.includes("apt") || 
            path.includes("sshd") || path.includes("bash")) {
            retval.replace(0); // false
        }
    }
});

// fork bypass
Interceptor.replace(Module.findExportByName(null, "fork"), 
    new NativeCallback(function() { return -1; }, 'int', []));

// dyld bypass
var _dyld_get_image_count = Module.findExportByName(null, "_dyld_get_image_count");
Interceptor.attach(_dyld_get_image_count, {
    onLeave: function(retval) {
        if (retval.toInt32() > 200) retval.replace(200);
    }
});
```

## Key Protection Bypass Checklist

| Protection | iOS bypass method |
|------|-------------|
| App Store encryption | frida-ios-dump / Clutch (device online) / fairplay-decrypt (offline, requires account credential) |
| SSL Pinning | Objection `ios sslpinning disable` / SSL Kill Switch 2 |
| Jailbreak detection | Objection `ios jailbreak disable` / custom Frida Hook |
| Anti-debugging (PT_DENY_ATTACH) | Inject after Frida startup / debugserver |
| Integrity checks | Hook MAC checks / code signature verification |
| Anti-injection | Modify Mach-O to remove the __RESTRICT segment |
| Swift obfuscation | swift-demangle + LLM-assisted semantic recovery |
| Screen-capture protection | Hook UIScreen.mainScreen.snapshotViewAfterScreenUpdates |

Source: OWASP MSTG, frida-ios-dump, The iPhone Wiki
