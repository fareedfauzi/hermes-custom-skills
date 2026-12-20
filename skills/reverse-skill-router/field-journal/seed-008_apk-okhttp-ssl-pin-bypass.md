# [Seed] APK Frida Bypass of OkHttp SSL Pinning

## Scenario category
APK reverse engineering / mobile security testing

## Objective overview
For an Android app that uses OkHttp + a custom CertificatePinner, dynamically bypass certificate validation with Frida so that Burp can capture plaintext traffic.

## Full execution chain

1. Install Frida + frida-server, launch the target app, confirm the process name
   ```bash
   adb shell "ps -A | grep com.target.app"
   frida-ps -U | grep target
   ```
2. Try capturing traffic with Burp → get a certificate error, which means Pinning is enabled
3. Open the APK in jadx to decompile → search for `CertificatePinner` or `checkServerTrusted`
4. Determine whether it is OkHttp's built-in `CertificatePinner` or a custom `X509TrustManager`
5. Write a Frida script to hook the key validation points
6. Start Frida injection: `frida -U -f com.target.app -l bypass.js --no-pause`
7. Capture traffic again → Burp can now see plaintext HTTPS

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Frida fails to start with `unable to connect to remote frida-server` | the server is not started or the port is occupied | `adb forward tcp:27042 tcp:27042` + start the server | 10min |
| Hook does not take effect | the app starts too fast; Frida injects too late | use `-f` spawn mode together with `--no-pause` | 15min |
| Some requests still get SSL errors after hooking | the app uses both OkHttp and the native HttpsURLConnection | also hook `X509TrustManager.checkServerTrusted` and `HostnameVerifier.verify` | 20min |
| Anti-detection: the app exits after detecting Frida | the app self-checks the frida-server port / `/data/local/tmp/re.frida.server` | switch to frida-gadget (inject the .so into the APK) or magisk + zygisk-frida | 30min+ |
| Class names cannot be found after ProGuard obfuscation | class names become short names like `a.b.c` | use `Find Usages` in jadx to trace back who instantiates OkHttpClient.Builder | 25min |

## Toolchain findings

- **objection**'s built-in `android sslpinning disable` handles 80% of scenarios with one command; no need to write your own Frida script
- **frida-multiple-unpinning** (GitHub: WithSecureLabs) covers OkHttp 3/4, Retrofit, HttpsURLConnection, Conscrypt, Cordova — a universal script
- The **MEDUSA** framework ships with various Android bypass modules, quicker to get started than raw Frida

## Key code/commands

Minimal working OkHttp Pin bypass script:

```javascript
Java.perform(function () {
    // 1. OkHttp 3/4 built-in CertificatePinner
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function (host, peers) {
            console.log('[+] OkHttp CertificatePinner.check bypassed: ' + host);
            return;
        };
    } catch (e) {}

    // 2. Custom X509TrustManager.checkServerTrusted
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function (untrusted, holdHost, host, clientAuth, ocspData, tlsSctData) {
            console.log('[+] TrustManagerImpl.verifyChain bypassed: ' + host);
            return untrusted;
        };
    } catch (e) {}

    // 3. Let HostnameVerifier pass everything
    var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
    // complete it with objection's built-in template...
});
```

One-command approach (recommended):

```bash
objection --gadget com.target.app explore -s "android sslpinning disable"
```

## Improvement suggestions for this package

- `apk-reverse/references/` should have a dedicated `ssl-pinning-bypass.md` that consolidates the four mainstream cases — OkHttp 3/4, Conscrypt, custom TrustManager, Flutter (boringssl) — into a quick reference
- Add `objection` (pip package) to the bootstrap manifest

## Reusable patterns/script snippets

**Generic bypass flow**:

```text
1. Capture traffic → identify which kind of error (CertPin / Hostname / TrustManager)
2. Search jadx for the key classes (CertificatePinner / X509TrustManager / HostnameVerifier)
3. Try objection one-shot first → if it fails, frida-multiple-unpinning → if that fails, write it by hand
4. If there is anti-Frida detection → switch to frida-gadget or zygisk
5. Handle Flutter apps separately (hook ssl_verify_peer_cert in libflutter.so)
```

## Evolution actions
- [x] Routing matrix already covers this (apk-reverse + Frida)
- [x] frida status in tool-index has been checked
- [ ] Recommend adding the ssl-pinning-bypass.md quick reference

## Environment info
- Kali / Windows + adb + frida-tools 16.x
- Target Android: 8-14 (the TrustManagerImpl path differs across versions)
- Injection method: USB debugging + frida-server / or zygisk-frida for hiding

## Redaction requirements
This entry is seed data, written based on public technical patterns, and does not involve any real target. The package name `com.target.app` is a placeholder.
