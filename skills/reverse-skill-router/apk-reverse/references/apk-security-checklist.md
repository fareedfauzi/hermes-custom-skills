# APK Security Testing Cheat Sheet

> Compiled based on OWASP MASTG (Mobile Application Security Testing Guide).
> Covers six dimensions: static analysis, dynamic analysis, network communication, data storage, authentication and authorization, and code protection.

---

## Static Analysis Checklist

### Manifest Audit

```text
□ android:debuggable="true" → debuggable (should not appear in production)
□ android:allowBackup="true" → data can be backed up and extracted
□ components with android:exported="true" → exposed Activity/Service/Receiver/Provider
□ custom permission protectionLevel → is it normal (should be signature)
□ scheme in intent-filter → can the custom deeplink be hijacked
□ android:usesCleartextTraffic="true" → cleartext HTTP allowed
□ minSdkVersion too low → may lack security features
```

### Key Points for Code Audit

```text
□ Hardcoded keys/Token (search for "key", "secret", "password", "api_key")
□ Insecure randomness (java.util.Random instead of SecureRandom)
□ Insecure crypto (ECB mode, DES, MD5 used for passwords)
□ WebView configuration (setJavaScriptEnabled + addJavascriptInterface = RCE risk)
□ SQL injection (rawQuery concatenating user input)
□ Path traversal (ContentProvider's openFile without path validation)
□ Log leakage (Log.d/Log.i printing sensitive information)
□ Clipboard leakage (ClipboardManager storing sensitive data)
□ Implicit Intent leakage (sendBroadcast without specifying the package name)
```

### Third-Party Library Audit

```text
□ Outdated OkHttp/Retrofit versions (known vulnerabilities)
□ Outdated WebView engine
□ SDKs with known vulnerabilities (check CVEs)
□ Data collection scope of ad SDKs
□ Push SDK configuration (does it leak tokens)
```

---

## Dynamic Analysis Checklist

### Priority Frida Hook Targets

| Target | Hook point | Purpose |
|------|---------|------|
| Login authentication | `LoginActivity.login()` | Observe credential handling |
| Signature generation | `*Sign*`, `*sign*`, `*encrypt*` | Recover the signing algorithm |
| SSL Pinning | `CertificatePinner.check` | Bypass for traffic capture |
| Root detection | `*root*`, `*su*`, `*magisk*` | Bypass detection |
| Crypto operations | `javax.crypto.Cipher` | Extract keys/IV |
| Token storage | `SharedPreferences.getString` | Observe token reads and writes |
| Network requests | `OkHttpClient.newCall` | Observe request construction |

### Common Frida One-Liners

```bash
# Trace all crypto operations
frida-trace -U -f com.target.app -j '*Cipher*!*'

# Trace all HTTP requests
frida-trace -U -f com.target.app -j '*OkHttp*!*'

# Trace SharedPreferences reads and writes
frida-trace -U -f com.target.app -j '*SharedPreferences*!*'

# Trace all native function calls
frida-trace -U -f com.target.app -i 'Java_*'
```

### Objection Quick Commands

```bash
# Connect
objection -g com.target.app explore

# Common commands
android hooking list activities
android hooking list services
android sslpinning disable
android root disable
android clipboard monitor
env                              # list the app directory
sqlite connect <db_path>         # connect to the database
```

---

## Network Communication Security

### Traffic Capture Setup

```text
Method 1: System proxy + Burp/mitmproxy
- Set the WiFi proxy → Burp listener address
- Install the CA certificate on the device
- Android 7+ needs network_security_config or a Frida bypass

Method 2: VPN mode (recommended)
- Use HttpCanary / Packet Capture
- No root needed, no proxy configuration needed
- But cannot decrypt SSL Pinned traffic

Method 3: Frida + r2frida
- Intercept network calls directly inside the process
- Not subject to proxy/VPN restrictions
```

### Check Items

```text
□ Is HTTPS used (for all API calls)
□ Is there SSL Pinning (certificate pinning)
□ Is certificate validation correct (does not accept self-signed)
□ Is there Certificate Transparency (CT) checking
□ Are API keys sent in cleartext in requests
□ Do tokens have an expiry mechanism
□ Is there request signing for tamper protection
□ Is there replay protection (nonce/timestamp)
□ Is WebSocket encrypted
□ Is sensitive data in URL parameters (it gets logged)
```

---

## Data Storage Security

### Locations to Check

| Location | Risk | Check command |
|------|------|---------|
| SharedPreferences | token/password stored in cleartext | `adb shell cat /data/data/pkg/shared_prefs/*.xml` |
| SQLite database | unencrypted sensitive data | `adb pull /data/data/pkg/databases/` |
| External storage | readable by any app | `adb shell ls /sdcard/Android/data/pkg/` |
| App logs | leaks debugging information | `adb logcat \| grep pkg` |
| Backup files | allowBackup=true | `adb backup -f backup.ab pkg` |
| Keyboard cache | input history | check whether `inputType` is `textPassword` |
| Screenshot protection | sensitive screens can be captured | check `FLAG_SECURE` |

### Comparison of Encrypted Storage Options

| Option | Security | Notes |
|------|--------|------|
| SharedPreferences plaintext | ❌ | readable directly after root |
| EncryptedSharedPreferences | ✓ | AndroidX Security library |
| SQLCipher | ✓ | encrypted SQLite |
| Android Keystore | ✓✓ | hardware-level key protection |
| Custom AES encryption | ⚠️ | depends on key management |

---

## Authentication and Authorization

### Common Vulnerabilities

| Vulnerability | Test method |
|------|---------|
| Weak password policy | Try 123456, password, etc. |
| No lockout mechanism | Brute-force the login endpoint |
| Tokens never expire | Replay an old token after logout |
| Broken access control | Modify user_id in the request |
| SMS CAPTCHA brute-forceable | 4/6-digit code with no rate limiting |
| OAuth misconfiguration | redirect_uri is tamperable |
| Biometric auth bypass | Hook BiometricPrompt |
| Device binding bypass | Modify device_id |

### Test Payloads

```bash
# Broken access control test
curl -H "Authorization: Bearer ***" \
     "https://api.target.com/users/USER_B_ID/profile"

# Token replay
# 1. Log in normally to obtain a token
# 2. Log out
# 3. Request with the old token → should return 401

# SMS CAPTCHA brute-force
for code in $(seq 0000 9999); do
    curl -X POST "https://api.target.com/verify" \
         -d "phone=13800138000&code=$code"
done
```

---

## Code Protection Assessment

| Protection measure | Detection method | Bypass difficulty |
|---------|---------|---------|
| ProGuard obfuscation | Check in jadx whether class names are a/b/c | Low (renaming only) |
| String encryption | Search for the decrypt function, hook it to get cleartext | Medium |
| Anti-debugging | Try attaching a debugger | Medium (Frida can bypass) |
| Root detection | Run on a rooted device | Medium (generic scripts bypass) |
| Emulator detection | Run on an emulator | Low-medium |
| Integrity check | Install after modifying the APK | Medium (patch the check function) |
| Hardening/packer | Inspect the entry class and .so files | Medium-high (unpacking required) |
| Native protection | Core logic lives in .so | High (IDA analysis required) |
| VMP virtualization | Code is executed under virtualization | Extremely high |

---

## Quick Test Workflow (30 Minutes)

```text
1. [5min] Unpack + Manifest audit
   apktool d app.apk
   Check debuggable/allowBackup/exported/cleartext

2. [10min] Quick code audit
   jadx -d out app.apk
   Search: password, key, secret, token, http://

3. [5min] Network testing
   Configure proxy → use the app → check for cleartext/weak encryption

4. [5min] Storage inspection
   adb shell → check shared_prefs and databases

5. [5min] Dynamic verification
   Frida hook key functions → confirm findings
```
