# Non-PE / Multi-Format Agent Response Cookbook U–AV + AW–DN

> Sits alongside the PE anti-debugging cookbook A–T (../anti-analysis.md): per **file type**, gives "trigger → one-line action → Evidence".  
> It is **not** a second master workflow. After Triage identifies the type, jump to the corresponding skill + this table.  
> Defaults to an **authorized isolated lab / authorized samples and devices**. Device wiping, BYOVD, reflective injection, etc. are written as **detection and forensics**, not unauthorized destruction/exploitation tutorials.  
> Failed bypass or restoration MUST also be recorded as Evidence; silently treating it as "harmless" is forbidden.
>
> §1–§8 / U–AV = original rules (Issue #65). §9–§23 / AW–DN = extended rules (Issue #87, deduplicated + semantic enhancement + edge-case patches).

## 0. Routing Quick Reference

| Type clue | Primary skill | Section in this table |
|----------|----------|----------|
| .bat / .cmd / batch scripts | malware-analysis | §1, §19 |
| .ps1 / PowerShell | malware-analysis | §2, §20 |
| Office macros / VBA / XLM / .docm/.xlsm | malware-analysis | §3 (includes DD OLE extraction, DJ XLM macros) |
| .docx/.xlsx/.pptx OOXML external links / DDE / .rtf OLE | malware-analysis | §10 (includes DK RTF) |
| Web/front-end JS obfuscation, JSVMP | js-reverse | §4, §21 (includes DE/DF) |
| .sys / kernel driver | reverse-engineering/kernel-driver-reverse.md + cre | §5 |
| .dll focus | malware-analysis / re-agent-workflow | §6 (deduplicated with A–T) |
| APK / Magisk / hidden icons | apk-reverse | §7–§8, §23 |
| .pdf / PDF documents | malware-analysis | §9 |
| .wasm / WebAssembly | reverse-engineering | §11 |
| .jar/.class / Java bytecode | reverse-engineering | §12 |
| .exe(AutoIt) / .au3 | malware-analysis | §13 |
| .hta / HTML Application | malware-analysis | §14 |
| .wsf/.jse/.vbe | malware-analysis | §15 |
| .msi / Windows Installer | malware-analysis | §16 |
| .reg / registry scripts | malware-analysis | §17 |
| .vbs / VBScript | malware-analysis | §18 |
| Xposed/LSPosed modules | apk-reverse | §22 |
| ELF / Linux binaries | reverse-engineering | → elf-analysis.md, anti-analysis.md |
| Mach-O / macOS/iOS | reverse-engineering | → platforms.md |
| Python bytecode | reverse-engineering | → languages.md |

## 1. BAT/CMD (U V W)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **U** | Many SET single-character variables + %a%%b% concatenation, or ^ line continuations splitting commands | Expand SET line by line; list of restored commands; batch deobfuscation tools may be used; deeming it "no action" before restoration is **forbidden** | E-batch-deobf | P0 |
| **V** | Garbled text when opened as text, HEX header FF FE (UTF-16 LE BOM) | Confirm BOM → convert to UTF-8 then parse; or chcp 65001 + type | E-batch-encoding | P2 |
| **W** | Heavy REM/:: and redundant GOTO/labels drowning the real logic | Strip comments; trace the real GOTO path; execute in isolation to capture the actual cmd command log | E-batch-deadcode | P1 |

## 2. PowerShell (X Z)

> Numbering preserves the proposer's convention: **no patch Y**.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **X** | Multiple layers of FromBase64String / Gzip / Compress / nested -replace | Decode **layer by layer**; record each layer's result separately; tools optional (PowerDecode, etc.), otherwise manual/script | E-ps-decode-layer-N | P0 |
| **Z** | Reversed strings, fragments + concatenation then Invoke-Expression/IEX | Restore the full string; breakpoint on IEX or use script block logging; plaintext command goes into Evidence | E-ps-string-restore | P1 |

## 3. VBA Macros / XLM (AA AB AC DD DJ)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AA** | olevba/OLEDump only shows P-Code, source streams empty (VBA Stomping) | P-Code decompilation tools; if incomplete, observe via Word/Excel macro debugging; state the limitations clearly | E-vba-pcode | P0 |
| **AB** | Heavy Chr() concatenation or Base64 strings, suspected shellcode/nested script | Immediate window/script to restore the string; determine the type after decoding; dynamically watch CreateObject/Shell | E-vba-str-decode | P1 |
| **AC** | Meaningless If 1=2, or InsertLines/DeleteLines self-modification | Statically follow the real branch; dynamically breakpoint the self-modifying API and dump the modified macro | E-vba-selfmod | P2 |
| **DD** | olevba/oledump detects a VBA macro project (vbaProject.bin); extension .docm/.xlsm/.pptm | oledump.py inspects the OLE stream structure; olevba extracts the VBA source to detect suspicious APIs; check AutoOpen/Workbook_Open and other auto-executing macros | E-office-vba | P0 |
| **DJ** | .xls/.xlsm contains Excel 4.0/XLM macros (hidden in cell formulas, not a VBA stream); olevba detects XLM macro markers | olevba --xlm extracts XLM macro formulas; check for EXEC/CALL/REGISTER functions in hidden worksheets; XLMMacroDeobfuscator dynamic emulation restoration | E-office-xlm | P0 |

## 4. JavaScript (AD AE AF) → primary path js-reverse

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AD** | Custom bytecode array + while/switch interpreter (JSVMP) | Find the VM entry and opcode dispatch; dynamic log tracing; dual-track AST + dynamic; see js-reverse DeepDive | E-js-vmp | P0 |
| **AE** | while(1){switch} + large string array indexing | AST/Babel reconstruction; restore strings from array indices; wakaru etc. optional; **do not** paste the entire PE ollvm-deobfuscation essay | E-js-deobf | P0 |
| **AF** | debugger, console hijacking, performance.now deltas, DevTools detection | Disable breakpoints / pin the time source / headless browser; patch detection points; authorized page | E-js-anti-debug | P1 |

## 5. SYS Kernel Driver (AG AH AI)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AG** | DriverEntry is very short, logic is not at the entry | Scan non-empty MajorFunction[] slots; prioritize IRP_MJ_DEVICE_CONTROL/CREATE; address list into evidence | E-driver-irp-handlers | P0 |
| **AH** | DeviceIoControl / IOCTL dispatch exists | Build a control code → handler table; label METHOD_* and buffer direction; user-mode communication surface | E-driver-ioctl | P0 |
| **AI** | Sample loads/drops a well-known vulnerable driver or an abnormally signed driver (BYOVD pattern) | Compare against **public** lists such as LOLDrivers; record driver name/hash/signature; analyze **call intent**; **do not** expand exploit steps | E-driver-byovd | P1 |

See kernel-driver-reverse.md for the workflow; this table only adds agent action anchors.

## 6. DLL (AJ–AQ) — deduplicated with A–T / #72

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AJ** | DLL analysis only looked at exports/EP, ignoring TLS or DllMain | **Both TLS callbacks + DllMain MUST be examined**; the dynamic breakpoint order still follows the four-stage rocket (TLS→EP/DllMain→API→ExitProcess) | E-dll-tls-dllmain | P0 |
| **AK** | Exports look benign then malicious, wrong names, or exports that do not match behavior | Cross-check the export table against actual calls; anomalous export list | E-exports-anomaly | P0 |
| **AL** | No exports or very few exports, yet still loaded | Locate via entry point, strings, xrefs, callers; do not give up because there are "no exports" | E-dll-noexport | P0 |
| **AM** | DLL missing from the static IAT, only used at runtime | **See A–T patch R** (Delay-Load / E-delay-import), not duplicated at length here | E-delay-import | P0 pointer |
| **AN** | Need to recover exported function parameters and calling convention | Cross-references + dynamic inspection of registers/stack; annotate stdcall/fastcall etc. | E-dll-export-abi | P1 |
| **AO** | Suspected DLL hijacking/sideloading | Check for same-named DLLs in the application directory, search paths, KnownDLLs; legitimate program + anomalous DLL combination | E-dll-sideload | P1 |
| **AP** | Clues of no-file mapping / reflective loading | Memory characteristics, loader behavior, pathless modules; forensic acquisition in an authorized environment | E-dll-reflective | P1 |
| **AQ** | Lowering risk just because export names "do not look malicious" | Judging safety by export names alone is **forbidden**; combine section permissions, entry point, strings, dynamic behavior | E-dll-export-priority | P1 |

DLL/SYS hard gates remain: E-imports + E-exports (see re-agent-workflow).

## 7. Android Device Wiping / Persistence (AR AS AT) → apk-reverse

> **Authorized samples, images, or test devices only.** The actions are detection, extracting IOCs, and persistence paths, not carrying out destruction.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AR** | Magisk module/script contains **device-wiper characteristic commands** such as deleting databases, flashing, bulk rm of system partitions | Signature command table + module path; flag high-risk destructive capability; do not execute the wiping commands | E-android-wiper-cmd | P0 |
| **AS** | Looping curl|sh / remote script fetching, unusual C2 URL | Extract URLs; analyze whether the downloaded body contains wiper commands; record temporary paths | E-android-wiper-backdoor | P0 |
| **AT** | /data/adb/service.d, post-fs-data.d, suspicious /system/priv-app, etc. | List persistence scripts/APKs; content summary into evidence | E-android-persistence | P1 |
## 8. Android Transparent/Hidden Icons (AU AV) → apk-reverse

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AU** | LAUNCHER icon fully transparent/empty label, Theme.NoDisplay, no LAUNCHER category, component disabled | aapt dump badging + manifest; decompile to inspect icon pixels; anomalous items into evidence | E-android-hidden-icon-manifest | P0 |
| **AV** | Installed but no desktop icon, background traffic/auto-start/high-risk permissions/dynamically restored icon | pm list vs desktop; dumpsys package; broadcasts and device_admin; behavior into evidence | E-android-hidden-icon-behavior | P1 |

---

> **§9–§23 below are Issue #87 extended rules (AW–DC).**
> Chapters already covered elsewhere have been removed: ELF (→ elf-analysis.md), Mach-O (→ platforms.md), Python (→ languages.md).

## 9. PDF Malicious Documents (AW AX AY AZ)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AW** | pdfid detects /JS, /JavaScript, /OpenAction, /AA, /Launch counts >0 (including obfuscated counts of hex-encoded names such as /4A#61#76#61...) | pdfid -e statistics (compare plain vs obfuscated counts); pdf-parser extracts suspicious objects; peepdf interactive analysis + JS emulation | E-pdf-autoaction | P0 |
| **AX** | pdfid detects /EmbeddedFile >0; object streams contain FlateDecode/ASCIIHexDecode cascading filter chains; or hidden encoded payloads in /Annot objects | pdf-parser extracts stream data; peepdf decodes multi-level cascading filters (including AES-encrypted streams with security handler r5/r6); inspect Annotation objects; file identifies the type of the decoded result | E-pdf-embedded | P0 |
| **AY** | Extracted PDF JS contains large amounts of eval, unescape, String.fromCharCode, atob | peepdf JS emulation environment execution tracing; layer-by-layer decoding of Base64/Hex/ROT13; CyberChef as an aid | E-pdf-js-deobf | P1 |
| **AZ** | PDF structure anomalies: /JBIG2Decode, manipulated XREF table, gaps in object numbering | pdfid -d renames suspicious keywords; check known CVE exploitation patterns; extract exploit trigger conditions | E-pdf-exploit | P1 |

## 10. Office OOXML / DDE / RTF (BA BB DK) → complements §3 VBA

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BA** | After unzipping the docx/xlsx/pptx, word/_rels/ or xl/_rels/ contains suspicious external relationships (including remote template injection) | Inspect *.rels external links; check vbaData.xml; extract embedded OLE objects; check for protocol handler abuse (ms-msdt: / search-ms: / ms-officecmd:) | E-office-ooxml | P0 |
| **BB** | Document contains DDEAUTO or DDEEXEC field codes, executing external commands through a field | olevba --dde scan; extract DDE command parameters; check whether it points to PowerShell/an external exe | E-office-dde | P0 |
| **DK** | .rtf file contains embedded OLE objects (not OOXML, not a classic OLE compound document) | rtfobj extracts embedded OLE objects; oleobj analyzes the object type; check Equation Editor exploit usage (CVE-2017-11882, etc.); file identifies the type of the extracted content | E-rtf-ole | P0 |

## 11. WebAssembly (BC BD BE)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BC** | File starts with the \x00asm magic bytes; or JS code contains WebAssembly instantiation logic | wasm2wat converts to text; inspect the import section to identify host-environment imported functions; wasm-decompile generates pseudocode; check the Emscripten glue signature (__wasm_call_ctors) to determine whether it was compiled from JS | E-wasm-struct | P0 |
| **BD** | Many WASM functions with simple logic, function bodies split into tiny functions; or meaningless block/loop nesting | diswasm assesses the function minimization level; JEB Pro / IDA WASM plugin in-depth analysis; dynamic tracing of the execution log | E-wasm-obfuscation | P1 |
| **BE** | The WASM module interacts with the browser through JS imports/exports, with WebSocket, fetch, WebGL calls | Analyze the JS glue code and the WASM module together; browser DevTools traces the data exchange; extract network communication URLs/domains | E-wasm-c2 | P1 |

## 12. Java JAR/Class (BF BG BH BI)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BF** | When JD-GUI/jadx opens the JAR, class/method names are meaningless short strings (a.a.a / _0x prefix / numeric class names); or heavy while/switch control-flow obfuscation | Identify the obfuscator type (ProGuard / Allatori / ZKM); Java Deobfuscator static deobfuscation; for high-strength cases, dynamic debugging to trace the key logic | E-java-obfuscation | P0 |
| **BG** | Large amounts of Class.forName(), Method.invoke(), Constructor.newInstance(); or a custom ClassLoader + defineClass() loading classes from byte arrays in memory; harmless import table but malicious classes loaded dynamically at runtime | javap -c -v to inspect reflection call details; trace the Class.forName parameter strings; check the source of the defineClass() byte arrays; dynamically breakpoint Method.invoke | E-java-reflection | P0 |
| **BH** | JAR contains .so (Linux/Android) or .dll (Windows); or System.loadLibrary() calls | Extract the native library files; file identifies the format; move to the standalone ELF/PE analysis workflow | E-java-native | P1 |
| **BI** | After unzipping the JAR/ZIP, nested JAR/WAR/EAR files are present; high-entropy .dat/.bin/.img files in /resources or /assets | Recursively unpack all nested archives; entropy analysis to determine encryption/compression; check META-INF/MANIFEST.MF and pom.xml | E-java-nested | P1 |

## 13. AutoIt (BJ BK BL DM)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BJ** | PE strings contain AutoIt / AU3 / EA05 / EA06 signatures; or the resource section contains an AutoIt script resource (note the distinction from AutoHotKey, both share MITRE T1059.010) | autoit-ripper extracts the compiled script; identify the encoding family (EA05 = AutoIt3.00 / EA06 = AutoIt3.26); for EA06, extract the 8-byte decryption key after the header to decrypt the payload; restore the source | E-autoit-extract | P0 |
| **BK** | Extracted script contains large amounts of StringEncrypt/_StringEncrypt; or Execute dynamic execution + meaningless variable names | myAutToExe static decompilation; identify anti-debugging techniques; analyze the obfuscated control flow | E-autoit-deobf | P1 |
| **BL** | Script contains RegWrite (registry persistence), FileInstall (file dropping), InetGet (network download), Run/RunWait | Flag the sensitive API call sequence; analyze the InetGet URL; trace the FileInstall drop path | E-autoit-malicious | P0 |
| **DM** | AutoIt acts as a loader performing process hollowing: CallWindowProc/EnumWindows callback + shellcode + injecting into a legitimate process (regsvcs.exe, etc.), dropping a .NET payload (DarkGate / Snake Keylogger / ArechClient2 pattern) | Check the DllCall/DllCallbackRegister call chain into kernel32 injection APIs; extract the shellcode data; identify the injected target process; extract the .NET payload for standalone analysis | E-autoit-hollowing | P0 |

## 14. HTA / HTML Application (BM BN BO)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BM** | HTML contains the HTA:APPLICATION tag, window.execScript, or CreateObject calls | Inspect HTA:APPLICATION attributes (Application, WindowState); extract the VBS/JS from script tags | E-hta-bypass | P0 |
| **BN** | After launch via mshta.exe, the HTA uses XMLHttpRequest / ActiveXObject to fetch a payload remotely and execute it | Extract network request URLs; trace ActiveXObject creation (ADODB.Stream, etc.); restore the complete download-and-execute chain | E-hta-download-chain | P0 |
| **BO** | HTA contains only a single extremely long obfuscated line, executed via eval / execScript | Extract and decode the Base64/Hex-encoded payload; CyberChef recursive detection of encoding types; restore the payload | E-hta-oneline | P1 |

## 15. WSF / JSE / VBE (BP BQ BR BS)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BP** | .wsf contains \<job\> + \<script language="..."\> tags, mixing JScript/VBScript/Python | Split the code blocks by \<script language\>; analyze each according to the rules of the corresponding language | E-wsf-multi | P0 |
| **BQ** | .jse/.vbe starts with the #@~^ signature, encoded by Microsoft Script Encoder | screnc-decoder decodes it; without tools, dynamically execute + dump the decoded script | E-jse-decode | P0 |
| **BR** | WSF with multiple \<script\> blocks + \<package\> referencing external resources + \<component\> referencing COM components | Build a cross-block call graph; trace function calls between \<script\> blocks; restore the complete execution flow | E-wsf-call-chain | P1 |
| **BS** | WSF contains WshShell.SendKeys to bypass UAC, WshShell.Run with a hidden 0 window, WScript.Sleep delay for bypass | Check whether simulated user operations are used to bypass security prompts; record stealth execution parameters | E-wsf-anti-detect | P1 |
## 16. MSI Installers (BT BU BV)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BT** | MSI file contains a CustomAction table (Binary / Script / DLL type custom actions) | msiexec /a or lessmsi to extract the contents; inspect the CustomAction table; extract the custom action binary files | E-msi-custom-action | P0 |
| **BU** | MSI Binary table contains VBScript/JScript custom action scripts | Extract the script binary from the Binary table and decode it into a readable script; analyze per VBS/JS rules | E-msi-script | P1 |
| **BV** | MSI installs silently via /quiet /passive /qn; ALLUSERS=1 privilege escalation | Record the install command-line arguments; analyze the Property table permission settings; flag the silent + privilege escalation combination | E-msi-privilege | P1 |

## 17. REG Registry Scripts (BW BX BY)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BW** | .reg writes to autostart paths such as HKCU\...\Run or HKLM\...\Run | Extract all paths; flag Run path entries as persistence; record the full path and value | E-reg-persistence | P0 |
| **BX** | .reg modifies HKCR\...\shell\open\command (file association) or HKCR\CLSID\{...}\InprocServer32 (DLL injection) | Check whether shell\open\command points to an unusual exe; check the InprocServer32 DLL path | E-reg-hijack | P0 |
| **BY** | .reg modifies HKLM\...\Policies\System (UAC level), EnableLUA, ConsentPromptBehaviorAdmin | Check the default security configuration before modification; analyze the impact on UAC; flag downgrade behavior | E-reg-uac-bypass | P1 |

## 18. VBScript (BZ CA CB CC DN)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BZ** | .vbs/.js is parsed by both VBScript and JScript; conditional compilation (@_win32) or cross-execution of language features | Separate the VBScript/JScript code blocks; syntax analysis on each; identify the mixed execution logic | E-vbs-mixed | P1 |
| **CA** | Script contains CreateObject("WScript.Shell") / CreateObject("Shell.Application") / Scripting.FileSystemObject | Flag high-risk COM object calls; trace Run/Exec arguments; trace the file paths created by FSO | E-vbs-com-abuse | P0 |
| **CB** | Script starts with the #@~^ signature, encoded by Microsoft Script Encoder (VBS-specific) | screnc-decoder decodes it; without tools, dynamically execute + dump the decoded script | E-vbs-encoded | P0 |
| **CC** | VBA/VBScript contains WScript.Shell.Run + cmd /c + PowerShell, followed by process injection | Trace the CreateObject COM object chain; analyze injection characteristics in the Run arguments; record the complete process creation chain | E-vbs-inject-chain | P0 |
| **DN** | VBScript/JScript achieves fileless persistence via WMI ActiveScriptEventConsumer (no Startup folder/registry Run key) | Check WMI event subscriptions (__EventFilter + __FilterToConsumerBinding + ActiveScriptEventConsumer); extract the bound script content; flag fileless persistence | E-vbs-wmi-persist | P0 |

## 19. BAT/CMD Advanced Obfuscation (CD–CI) → complements §1 U–W

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CD** | setlocal enabledelayedexpansion + !var! + dynamic variable names (!var_%i%!) | Enable delayed expansion and then expand entry by entry; Batch-Dump --expand automatic expansion | E-bat-delayed-expand | P0 |
| **CE** | Reading its own or a file's :stream ADS alternate data stream via type/more/findstr for execution | Check for : suffix references (file.bat:payload); dir /r lists ADS; type file:stream extracts | E-bat-ads-hidden | P0 |
| **CF** | Large amounts of echo writing lines into .tmp/.cmd temporary files then call to execute | Extract all echo redirections to restore the temporary file contents; monitor scripts generated in the temp directory | E-bat-temp-gen | P1 |
| **CG** | for %%i in (...) do set var=%%i cumulative variables; for /f parsing command output line by line | Expand for loops entry by entry and record each iteration's assignment; serialize and restore the for /f results | E-bat-for-expand | P1 |
| **CH** | Main batch file receives arguments via %1 %*; obfuscated instructions are passed in by a parent process/downloader | Check the call context and record the passed arguments; Base64 argument decoding and restoration; restore the complete call chain | E-bat-param-call | P1 |
| **CI** | certutil -decode / powershell -Command / echo \| findstr combination for decode-and-execute | Extract Base64/Hex strings and decode; check whether the decoded result is an executable script/PE | E-bat-encoded-exec | P0 |

## 20. PowerShell Advanced Bypass (CJ–CO, DL) → complements §2 X–Z

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CJ** | AMSI bypass via [Ref].Assembly.GetType('...AmsiUtils') / amsiInitFailed / GetTypes(), etc. (including hardware breakpoint bypass: CPU debug registers, no memory writes/VirtualProtect) | Identify the bypass pattern (Patch / registry / environment variable / hardware breakpoint); dynamically confirm it is effective; flag the bypass technique type | E-ps-amsi | P0 |
| **CK** | [PSConstraintLanguage] type operations or modifying session state via DefaultRunspace to bypass CLM | Identify the CLM bypass pattern; flag bypass-clm; analyze the execution context after bypass | E-ps-clm-bypass | P0 |
| **CL** | [ScriptBlock]::Create / $ExecutionContext.InvokeCommand constructors; or overriding ScriptBlock logging settings | Check whether the script disables logging; dynamically verify whether logging is bypassed | E-ps-sb-log-bypass | P1 |
| **CM** | IEX (New-Object Net.WebClient).DownloadString(...) or [Reflection.Assembly]::Load(FromBase64...) fileless execution | Extract download URLs and check domain/IP reputation; PS logs capture the in-memory loading code; emulate in an isolated network to extract the payload | E-ps-reflect-load | P0 |
| **CN** | Three or more layers of nested encoding: outer Base64 → Gzip → XOR → plaintext (beyond the two-layer scope of §2 X) | Decode recursively until plaintext or no further progress; record the intermediate state of each layer; PowerDecode automation; each layer's result into evidence | E-ps-multi-decode | P0 |
| **CO** | Set-Alias maps IEX to a single-character alias; Get-ChildItem variable: dynamically retrieves variable values | Expand all alias mappings and replace them back with the original command names; AST analysis to restore variables | E-ps-alias-decode | P1 |
| **DL** | Script contains an ntdll.dll EtwEventWrite patch (stomping) to silence telemetry; often combined with AMSI bypass | Check for EtwEventWrite address retrieval + memory patch (ret 0xC3); check together with CJ AMSI bypass; flag the double-bypass combination | E-ps-etw-bypass | P0 |

## 21. JavaScript Advanced Obfuscation (CP CQ DE DF) → complements §4 AD–AF

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CP** | JS uses Proxy objects to intercept property access + Reflect API dynamic method invocation to bypass static analysis | Identify the Proxy get/set/apply trap functions; trace the actual target of Reflect.get; flag the dynamic interception behavior | E-js-proxy | P1 |
| **CQ** | JS contains a _0x... hex string array + while(!![]) infinite loop + for+switch control flow (obfuscator.io characteristics) | Identify obfuscator.io characteristics (string array + infinite loop); de4js / jsnice automatic deobfuscation; restored code into evidence | E-js-obfuscator | P0 |
| **DE** | JS body is a large bytecode array + VM interpreter loop (multiple while/switch), entry point points to the eval/Function constructor; business logic entirely unreadable (deeper treatment of §4 AD) | Identify the VM entry function and trace the opcode→handler mapping; hook eval output during dynamic browser execution; JSimplifier AST reconstruction; record the opcode mapping table | E-jsvmp-deep | P0 |
| **DF** | JS contains eval dynamically generating new code and executing it immediately, document.write rewriting the page, or the Function constructor dynamically building function bodies | Hook eval and the Function constructor to record the generated code; dynamic browser execution to capture self-modifying content | E-js-selfmod | P1 |
## 22. Xposed/LSPosed Module Analysis (CR–CX) → apk-reverse

> Analyzing Xposed/LSPosed **modules themselves** as the reverse engineering target (not the tool-usage scenario).

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CR** | AndroidManifest.xml has no android:name entry Activity; meta-data specifies xposedmodule=true | Inspect assets/xposed_init to determine the entry class; search for IXposedHookLoadPackage/ZygoteInit/CmdInit interface implementations | E-xp-entry | P0 |
| **CS** | Code contains XposedHelpers.findAndHookMethod / XposedBridge.hookMethod / findClass | Extract findAndHookMethod's first argument (target class) + second argument (target method); build a target application list | E-xp-hook-targets | P0 |
| **CT** | Module contains DexClassLoader/PathClassLoader dynamic loading; or Runtime.exec / ProcessBuilder command execution | Trace the DexClassLoader constructor arguments; extract the dynamically loaded DEX for standalone analysis; check the exec command arguments | E-xp-dynamic-load | P0 |
| **CU** | Hook targets involve sensitive APIs such as payments/biometrics/SMS/contacts/location/encryption keys | Classify the sensitivity of the hooked target classes/methods; flag payment/biometric/SMS-contact categories; summarize the threat level | E-xp-sensitive-hooks | P0 |
| **CV** | Code contains XposedBridge detection evasion / Zygote injection trace cleanup / custom network communication | Check for stacktrace modification / XposedBridge class reference cleanup; check for standalone network requests (OkHttp/Socket); identify C2 targets | E-xp-anti-detection | P1 |
| **CW** | Code contains dynamic Resources replacement / View draw interception / AccessibilityService declaration | Check AssetManager replacement / Resources.updateConfiguration; check AccessibilityService configuration; identify UI hijacking | E-xp-ui-hijack | P1 |
| **CX** | AndroidManifest.xml declares the lsposed xposedscope meta-data; or code contains package name whitelist checks | Parse the xposedscope target application scope; check dynamic whitelist bypass (reflection modifying scope); identify global Hook privilege abuse | E-xp-scope-bypass | P1 |

## 23. Magisk Module In-Depth Analysis (CY–DC, DG–DI) → complements §7 AR–AT

> §7 focuses on device-wiping/destructive behavior. This section covers non-destructive but suspicious module behavior: install script analysis, file dropping, Zygisk injection, anti-detection, persistence, privilege escalation, and lateral infection.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **DG** | Magisk module ZIP root directory contains config.sh / install.sh; META-INF/com/google/android/update-binary is a non-standard installer | Extract the on_install/print_modname/set_permissions functions from config.sh/install.sh; check whether update-binary contains extra payloads; flag pm install / dd block device / mount -o remount,rw operations | E-mg-install-script | P0 |
| **DH** | ZIP contains system/ / vendor/ / data/ directory structures; or boot-time execution scripts such as post-fs-data.sh / service.sh | Extract dropped file paths to determine whether an APK is dropped to /system/priv-app/; inspect service.sh + post-fs-data.sh content to identify boot auto-start/background keep-alive/C2 communication; flag all writes to system partitions | E-mg-file-drop | P0 |
| **CY** | Module contains a zygisk/ directory (arm64-v8a.so and other native libraries); or config.sh declares IS_ZYGISK=true | Extract the zygisk/ native libraries and analyze ZygiskModule callbacks (onLoad / preAppSpecialize / postAppSpecialize); check for JNI Hooks | E-mg-zygisk | P0 |
| **DI** | Module scripts write to /data/adb/service.d/ or /data/adb/post-fs-data.d/; or modify crontab/init.rc (deeper treatment of §7 AT) | Extract the script content written to service.d + post-fs-data.d; check for logic that auto-infects other modules on uninstall (post-uninstall.sh / module directory monitoring); check magisk --remove-modules trigger protection mechanisms | E-mg-persistence | P0 |
| **CZ** | Module scripts contain resetprop system property modification / magiskhide / DenyList; or integrate Shamiko (hiding Zygisk itself) / TrickyStore (tampering with the certificate chain) / PlayIntegrityFork (forging the Play Integrity API) | Extract all resetprop calls to identify modified properties (ro.debuggable / ro.build.tags, etc.); check DenyList self-hiding; identify Shamiko/TrickyStore/PlayIntegrityFork module-level anti-detection | E-mg-anti-detect | P0 |
| **DA** | Module scripts contain setenforce 0 / mount -o rw,remount /system / chmod 777 on sensitive directories | Check SELinux operations (setenforce/chcon/restorecon); check system partition mounting + dm-verity disabling; flag high-risk privilege escalation | E-mg-privilege | P0 |
| **DB** | Dropped APK/scripts contain curl/wget/HTTP clients; or the dropped APK requests sensitive permissions such as INTERNET + READ_CONTACTS/SMS | Extract network request target URLs/IPs; analyze the dropped APK's permission declarations; identify data exfiltration logic | E-mg-c2 | P0 |
| **DC** | Scripts traverse the /data/adb/modules/ directory, modify other modules' files, or write self-copies into other modules | Check for malicious instructions injected into module.prop; check for malicious code appended to other modules' service.sh; identify "parasitic" logic | E-mg-cross-infect | P0 |

---

## 24. Constraints (Global)

1. **Not a parallel master workflow**: stage gates still follow re-agent-workflow / each skill.  
2. **Evidence MUST be recorded**: including failures, partial restoration, and quality= annotations.  
3. **Deduplicated with A–T**: PE anti-debugging is not repeated; AM→R; AJ adds the DLL perspective but does not overturn the TLS rocket.  
4. **Missing tools**: record n/a + manual equivalent; do not pretend a commercial suite was used.  
5. **Authorization**: destructive/injection/driver-vulnerability categories are covered only as defensive analysis and forensic statements.
6. **Extended-rule deduplication**: ELF → elf-analysis.md; Mach-O → platforms.md; Python → languages.md. This table does not repeat the rules for those formats.

## 25. P0 Minimum Checklist (when a type matches)

```text
□ bat/cmd → U (+ V/W when needed; advanced CD–CI)
□ ps1 → X (+ Z; advanced CJ–CO + DL ETW)
□ vba/xlm → AA + DD + DJ (+ AB/AC)
□ office ooxml/rtf → BA + DK (+ BB if DDE is suspected)
□ js heavy obfuscation → AD or AE (+ AF; advanced CP/CQ/DE/DF)
□ sys → AG + AH (+ AI if BYOVD is suspected)
□ dll → AJ + AK/AL; Delay-Load goes through R
□ apk destructive/hidden → AR/AS or AU (+ AT/AV)
□ pdf → AW + AX (+ AY/AZ)
□ wasm → BC (+ BD/BE)
□ jar/class → BF + BG (+ BH/BI)
□ autoit → BJ + BL + DM (+ BK)
□ hta → BM + BN (+ BO)
□ wsf/jse/vbe → BP + BQ (+ BR/BS)
□ msi → BT (+ BU/BV)
□ reg → BW + BX (+ BY)
□ vbs → CA + CB + CC + DN (+ BZ)
□ xposed module → CR + CS + CT + CU (+ CV–CX)
□ magisk in-depth → DG + DH + CY + DI + CZ + DA (+ DB/DC)
```