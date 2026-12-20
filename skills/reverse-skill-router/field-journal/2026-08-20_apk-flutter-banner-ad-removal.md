# 2026-08-20 Flutter APK server-driven ad removal (third-party counterfeit package)

## Scenario classification
APK reverse engineering / Flutter AOT patching

## Goal overview
Remove server-driven banner/popup ads from a locally owned APK (`{target_app}` 1.0.8, third-party counterfeit package) and re-sign the output.

## Scope summary (redacted)
- auth_basis: user's locally owned file, personal-use modification
- network_profile: pure static analysis + local build, no external system ACT
- asset_types: [android_apk, flutter_aot_libapp.so]

## Roles
- lead_role: lead
- specialists: []

## Full execution chain

1. Target identification: `{target}.apk` — Flutter 3.4.4 (libapp.so 13MB) + 360 hardening shell (`com.frezrik.jiagu.StubApp`, real dex encrypted in a 2.58MB payload at the tail of classes.dex)
2. Static reconnaissance: apktool d / jadx → manifest has no third-party ad SDK; scan libapp.so strings → discover the server-driven ad system (`ad_slot_key`/`ad_show:`/`wcstream_*` slots, `system/banner/bannerListByMAcct` API)
3. Toolchain setup: the gitee prebuilt blutter is ARM64-Linux (unusable) → download the blutter-unmgr source → build on Windows with MSVC (VS2026 BuildTools + cmake + ninja) → compile the dartvm3.4.4_android_arm64 static library (~15min) → blutter.exe analyzes libapp.so → outputs pp.txt/objs.txt/asm/ + frida scripts
4. Ad system reconstruction: class `qya` (ad model, 11 fields), `pya` (banner list), `GBg` (Map<String,dynamic>→Map<String,List<qya>> parser), all slot keys and API endpoints
5. Patch design (v2 revision): **same-length string replacement** (31 ad strings × 2 ABIs): JSON keys → garbage strings (parsing yields null), slot keys → garbage strings (lookup fails), reporting labels → garbage strings. **API path strings are kept unreplaced** (the first version replaced them and the device hung at startup with 404, see the last pitfall entry). Client stays internally consistent while the server contract is broken.
6. String table format adaptation: arm64 packed table `[0x80|(len<<1)][chars]`; armv7 object table `[len*2 u32le][chars]`. Prefix validation + longest-first to avoid substring overlap (welfare_ad_top/welfare_ad, ad_click:/ad_click).
7. Repackaging: Python zipfile copies 1010 entries (replacing libapp.so×2, removing the old signature) → zipalign -p 4 → apksigner v1+v2+v3 (debug keystore)
8. Verification: Blutter re-analysis of the patched libapp.so passes (snapshots intact); apksigner verify passes; aapt badging identical; the zip diff contains only libapp.so + signature; 0 ad strings remain inside the APK
9. **On-device runtime verification (supplementary)**: installed on an arm64 device → enters the main UI normally, ads gone; logcat confirms zero Flutter exceptions (see pitfall log)

## Evidence chain summary
| E-id | source_type | Reusable command pattern | Related Finding |
|------|-------------|----------------|--------------|
| E-001 | blutter_out/pp.txt | `[pp+0x210a8] String: "wcstream_banner_top"` | F-001 |
| E-002 | patch script | `work/patch_libapp.py` | F-001 |
| E-003 | Blutter re-analysis | `python blutter.py <patched_dir> <out>` exit 0 | F-002 |

## Finding / Path summary
- top_finding: In a Flutter app with server-driven ads, removing ads requires no logic changes — replacing the JSON keys/slot keys in the string table with same-length strings suffices; the client stays internally consistent while the server contract fails; **but API path strings must not be replaced** (the startup flow requests a 404 → jsonDecode exception → startup hang)
- path_type: solve
- path_one_liner: locate the string table → same-length replace ad JSON keys/slot keys (keeping API paths) → repackage and sign → on-device logcat verification

## Pitfall log

| Problem | Cause | Solution | Time |
|------|------|---------|------|
| 360 hardening: real Java dex is encrypted | jadx only sees shell classes (com.frezrik.jiagu + a.*) | ad logic is in the Flutter Dart layer (libapp.so), no unpacking needed | 0.5h |
| gitee prebuilt blutter cannot run | the binary is ARM64-Linux (for Termux) | download the blutter-unmgr source and build x64 yourself | 1h |
| Windows build: cmake cannot find cl | `%PATH%` in cmd expands at parse time, overriding the vcvars environment | `cmd /V:ON` + `set PATH=...;!PATH!` deferred expansion | 0.2h |
| `string(REPLACE "/EHsc" ...)` errors in CMake | when CMAKE_CXX_FLAGS is empty, REPLACE has too few arguments (newer CMake) | patch in an `if(CMAKE_CXX_FLAGS)` guard (template + generated file) | 0.2h |
| Obfuscated app's ad functions missing asm (size=-1) | Blutter fails to analyze obfuscated/complex functions | abandon code-level patching, switch to string-table replacement | 0.5h |
| Manual pool-entry reference lookup fails | snapshot pool entries use compressed-pointer encoding, offsets relative to the pool base | abandon manual encoded-pointer reverse engineering, use Blutter pp.txt to locate string objects directly | 1h |
| substring false matches | "welfare_ad" matches inside "welfare_ad_top" | longest-first replacement + validate prefix bytes (arm64: 0x80\|len<<1; armv7: len*2) | 0.3h |
| ⚠️ **Device hangs on startup logo after replacing API paths** | the first version also replaced `system/banner/bannerListByMAcct` → the startup ad request hits a non-existent endpoint → server 404 (error body is not valid JSON) → startup `jsonDecode` throws `FormatException` (logcat `E flutter`) → the Future leading to the home page is interrupted and the UI stays on the splash screen forever | **Do not replace API path/URL strings**; only replace JSON keys/slot keys/reporting labels. Isolate the cause with a variable (re-signed control APK only) + `adb logcat -d \| grep "E flutter"`; MIUI install blocking requires `settings put global verifier_verify_adb_installs 0` | 1h |

## Toolchain findings
- blutter-unmgr (gitee.com/fest_1/blutter-unmgr): the prebuilt package is ARM64-Linux; the source includes `blutter.py` (auto-detects the Dart version + build + run in one)
- Blutter Windows build dependencies: VS BuildTools (with cl) + cmake (≥3.20) + ninja + ICU/capstone (downloaded automatically by init_env_win.py)
- The CMakeLists REPLACE bug needs patching (see above)

## Reusable pattern
**General workflow for removing server-driven ads** (Flutter or native):
1. Decompile to find ad API endpoint/model key/slot key strings
2. Confirm the string table format (arm64 packed / armv7 object / generic length-prefixed)
3. Same-length ASCII replacement of **JSON keys/slot keys/reporting labels** (offset-preserving) → server contract breaks; **keep API paths**
4. Repackage + zipalign + apksigner (note: remove the old signature first)
5. Install on a device + `adb logcat` verification (watch for `E flutter` uncaught exceptions, ensure the startup flow has no 404)
