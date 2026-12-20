# [Seed] iOS Jailbreak Detection Bypass + Traffic Capture

## Scenario category
iOS reverse engineering / mobile security testing

## Objective overview
An iOS app crashes on launch or shows "environment anomaly" on a jailbroken device; jailbreak detection must be bypassed before its HTTP requests can be analyzed further.

## Full execution chain

1. Prepare the jailbroken device (Dopamine / palera1n / unc0ver) → install frida-server (Cydia repo `build.frida.re`)
2. Drag the IPA onto the machine, sign and install with AppSync Unified → launch and confirm `frida-ps -U` works
3. Launch the app → crashes or pops up "environment anomaly"
4. Use `frida-trace -U -i 'open' -i 'stat' -i 'access' -i 'fork' com.target.app` to see the detection calls
5. Common hits: probing `/Applications/Cydia.app`, `/private/var/lib/apt`, `/usr/sbin/sshd`, whether `fork()` succeeds, `/etc/apt`
6. One-shot bypass with objection: `objection --gadget com.target.app explore -s "ios jailbreak disable"`
7. After it launches successfully, hook NSURLSession with frida to capture traffic, or use mitmproxy with a system certificate installed

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Still crashes after the objection bypass | the app uses both SSL Pinning and jailbreak detection | enable both `ios sslpinning disable` and `ios jailbreak disable` | 15min |
| The app checks before launch; the hook is too late | the jailbreak check is in `+load` or `__attribute__((constructor))` | use `-f` spawn mode + `frida-trace --aux 'spawn=1'` | 20min |
| The app hangs after hooking stat | hooking stat also affects some system calls | only hook stat calls triggered by code inside the app bundle (filter by caller) | 30min |
| The app can still detect Frida after frida-server starts | the app checks port 27042 and frida strings | rename `frida-server` + change the default port (`-l 0.0.0.0:1234`), and use `-H ip:1234` on the client | 25min |
| Still SSL errors after installing the mitmproxy certificate | on iOS 14+ system certificates need an extra switch in "General → About → Certificate Trust Settings" | after installing the certificate, go to trust settings and enable it | 10min |

## Toolchain findings

- **objection** is the Swiss Army knife of iOS security testing, with built-in jailbreak / sslpin / clipboard / keychain dump modules
- **r2frida** connects radare2 to frida, enabling runtime disassembly + register modification; far stronger than plain frida
- **Hopper / IDA** to decompile iOS binaries (either IDA 7+ or Ghidra works for iOS Mach-O)
- **dumpdecrypted** is outdated; use **frida-ios-dump** for unpinning/decryption now

## Key code/commands

Generic jailbreak detection hook template:

```javascript
// Intercept NSFileManager fileExistsAtPath to detect jailbreak directories
var NSFileManager = ObjC.classes.NSFileManager;
Interceptor.attach(NSFileManager['- fileExistsAtPath:'].implementation, {
    onEnter: function (args) {
        var path = ObjC.Object(args[2]).toString();
        var jbPaths = [
            '/Applications/Cydia.app',
            '/Library/MobileSubstrate/MobileSubstrate.dylib',
            '/bin/bash', '/usr/sbin/sshd',
            '/etc/apt', '/private/var/lib/apt/'
        ];
        if (jbPaths.indexOf(path) !== -1) {
            this.shouldFake = true;
            console.log('[+] Hide JB path: ' + path);
        }
    },
    onLeave: function (retval) {
        if (this.shouldFake) retval.replace(0);
    }
});

// Intercept fork() — a jailbroken device can fork, a non-jailbroken one returns -1
var fork = Module.findExportByName(null, 'fork');
Interceptor.replace(fork, new NativeCallback(function () {
    return -1;
}, 'int', []));
```

One-shot decryption (for later decompilation with jadx etc.):

```bash
frida-ios-dump -l com.target.app
# outputs Payload/TargetApp.app + the decrypted Mach-O
```

## Improvement suggestions for this package

- Add a new sub-skill `ios-reverse/` (parallel to `apk-reverse/`) covering: decryption, jailbreak detection bypass, SSL Pin, Keychain dump, frida-ios-dump, `+load` timing
- The existing `apk-reverse/` should not carry iOS content, to avoid confusion

## Reusable patterns/script snippets

**iOS security testing quick reference**:

```text
1. Prepare the jailbreak environment (Dopamine 16.x / palera1n older versions)
2. frida-ios-dump decryption
3. otool / class-dump to view the class hierarchy
4. Start the objection console
5. ios jailbreak disable
6. ios sslpinning disable
7. mitmproxy traffic capture (system certificate + trust settings both enabled)
8. After finding the key logic, dig deeper statically with IDA / Hopper
```

## Evolution actions
- [ ] **Recommend adding an ios-reverse skill** (currently the routing matrix routes iOS through reverse-engineering/platforms.md, which is not detailed enough)
- [ ] Add frida-ios-dump to the bootstrap manifest
- [ ] Add an "iOS security testing Checklist" to references/

## Environment info
- Jailbroken device: iPhone X (iOS 16.5) + Dopamine 1.1.7
- Host: macOS 13+ / Kali (mitmproxy + frida-tools)
- frida-server-ios: 16.x

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real target. The Bundle ID `com.target.app` is a placeholder.
