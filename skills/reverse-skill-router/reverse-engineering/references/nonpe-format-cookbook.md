# Non-PE / Multi-Format Agent Response Cookbook U–AV + AW–DN

> Parallel to the PE anti-debugging cookbook A–T (../anti-analysis.md): organized by **file type**, each entry gives "trigger → one-line action → Evidence".  
> This is **not** a second main workflow. After Triage identifies the type, jump to the corresponding skill + this table.  
> Default: **authorized isolated lab / authorized samples and devices**. Device wiping, BYOVD, reflective injection and the like are written as **detection and forensics**, not as unauthorized destruction/exploitation tutorials.  
> Bypass or restoration failures MUST also be recorded as Evidence; do not silently treat them as "harmless".
>
> §1–§8 / U–AV = original rules (Issue #65). §9–§23 / AW–DN = extended rules (Issue #87, after dedup + semantic enhancement + edge-case patches).

## 0. Routing quick reference

| Type clue | Main skill | Section in this table |
|----------|----------|----------|
| .bat / .cmd / batch | malware-analysis | §1, §19 |
| .ps1 / PowerShell | malware-analysis | §2, §20 |
| Office macro / VBA / XLM / .docm/.xlsm | malware-analysis | §3 (incl. DD OLE extraction, DJ XLM macro) |
| .docx/.xlsx/.pptx OOXML external links / DDE / .rtf OLE | malware-analysis | §10 (incl. DK RTF) |
| Web/front-end JS obfuscation, JSVMP | js-reverse | §4, §21 (incl. DE/DF) |
| .sys / kernel driver | reverse-engineering/kernel-driver-reverse.md + cre | §5 |
| .dll focus | malware-analysis / re-agent-workflow | §6 (deduplicated against A–T) |
| APK / Magisk / hidden icon | apk-reverse | §7–§8, §23 |
| .pdf / PDF document | malware-analysis | §9 |
| .wasm / WebAssembly | reverse-engineering | §11 |
| .jar/.class / Java bytecode | reverse-engineering | §12 |
| .exe(AutoIt) / .au3 | malware-analysis | §13 |
| .hta / HTML Application | malware-analysis | §14 |
| .wsf/.jse/.vbe | malware-analysis | §15 |
| .msi / Windows Installer | malware-analysis | §16 |
| .reg / registry script | malware-analysis | §17 |
| .vbs / VBScript | malware-analysis | §18 |
| Xposed/LSPosed module | apk-reverse | §22 |
| ELF / Linux binary | reverse-engineering | → elf-analysis.md, anti-analysis.md |
| Mach-O / macOS/iOS | reverse-engineering | → platforms.md |
| Python bytecode | reverse-engineering | → languages.md |

## 0.1 Multi-language static script analysis pipeline

1. **Identify first, then choose the tool**: determine the language from extension + content + shebang; when ambiguous or when the user forces a language, use an explicit override and record the override in language.json / identification rather than silently changing the result.
2. **Prefer AST/tokenizer, not regex-only**: PowerShell uses the Parser AST; JavaScript uses Acorn/Esprima; Python uses ast/dis/xdis; Lua uses luaparser + luac; Bash uses bashlex + Tree-sitter; PHP uses tokenizer; Ruby uses Ripper. If only regex parsing is available for a language (e.g. Perl, to avoid `perl -c` executing BEGIN blocks), that limitation MUST be written into Evidence/gap.
3. **Decoding is layered with provenance**: restore Base64, Hex, Unicode, URL, Gzip/Zlib/LZMA etc. layer by layer, saving each layer's input/output and parent-child provenance separately; do not collapse multiple layers into one blob. Recursion must have a hard limit; record a gap when exceeded, and do not expand indefinitely.
4. **Do not execute the target**: never import/eval/execute the sample. Choose static tools, or, when static analysis is impossible, explicitly mark "not executed, static only".
5. **Keep raw output**: tool stdout/stderr, parse failures, tool versions and paths all go into raw/; do not keep only cleaned JSON. Reports should be reconstructible from raw evidence.
6. **Use source positions, not fake addresses**: scripts/bytecode use line/column/offset; if a catalog id is required, encode it as an artifact/function index and explain the scheme in address_basis. Do not fabricate VA/RVA.
7. **Filesystem-only inspect**: inspect commands should work under `env -i` and start no parser/debugger/network. If external tools are needed, that belongs to the export phase, not the inspect phase.
8. **Route to specialized engines**: extracted native payloads go to IDA/Ghidra/radare2 or the corresponding language wrapper; do not redo native decompilation inside script analysis.
9. **State unsupported explicitly**: write the coverage for each language/format clearly. Don't claim support just because a tool is installed; when there is no fixture or the tool is incompatible, record the limitation in a gap.

## 1. BAT/CMD (U V W)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **U** | Many SET single-character variables + %a%%b% concatenation, or ^ line continuation splitting commands | Expand SET line by line; recover the command list; batch deobfuscation tools may be used; **forbidden** to treat it as "no action" before restoring | E-batch-deobf | P0 |
| **V** | Garbled text when opened, HEX header FF FE (UTF-16 LE BOM) | Confirm BOM → convert to UTF-8 then parse; or chcp 65001 + type | E-batch-encoding | P2 |
| **W** | Lots of REM/::, redundant GOTO/labels drowning the real logic | Strip comments; trace the real GOTO paths; execute in isolation to capture cmd's actual command log | E-batch-deadcode | P1 |

## 2. PowerShell (X Z)

> Numbers follow the proposer's convention: **no patch Y**.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **X** | Multi-layer FromBase64String / Gzip / Compress / nested -replace | Decode **layer by layer**; record each layer's result separately; tools optional (PowerDecode etc.), or by hand/script without tools | E-ps-decode-layer-N | P0 |
| **Z** | String reversal, fragments + concatenation followed by Invoke-Expression/IEX | Restore the full string; breakpoint IEX or use script block logging; put the plaintext command in Evidence | E-ps-string-restore | P1 |

## 3. VBA macro / XLM (AA AB AC DD DJ)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AA** | olevba/OLEDump shows only P-Code, source streams empty (VBA Stomping) | P-Code decompilation tools; if incomplete, observe via Word/Excel macro debugging; state limitations | E-vba-pcode | P0 |
| **AB** | Heavy Chr() concatenation or Base64 strings, suspected shellcode/nested script | Restore the string in the Immediate window/via script; determine type after decoding; watch CreateObject/Shell dynamically | E-vba-str-decode | P1 |
| **AC** | Meaningless If 1=2, or InsertLines/DeleteLines self-modification | Statically follow the real branch; dynamically bp the self-modification API and dump the modified macro | E-vba-selfmod | P2 |
| **DD** | olevba/oledump detects a VBA macro project (vbaProject.bin); extension .docm/.xlsm/.pptm | oledump.py to inspect the OLE stream structure; olevba to extract VBA source and detect suspicious APIs; check AutoOpen/Workbook_Open and similar auto-run macros | E-office-vba | P0 |
| **DJ** | .xls/.xlsm contains Excel 4.0/XLM macros (hidden in cell formulas, not a VBA stream); olevba flags XLM macro markers | olevba --xlm to extract XLM macro formulas; check hidden worksheets for EXEC/CALL/REGISTER functions; XLMMacroDeobfuscator dynamic simulation to restore | E-office-xlm | P0 |

## 4. JavaScript (AD AE AF) → main path js-reverse

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AD** | Custom bytecode array + while/switch interpreter (JSVMP) | Find the VM entry and opcode dispatch; dynamic log tracing; AST + dynamic dual track; see js-reverse DeepDive | E-js-vmp | P0 |
| **AE** | while(1){switch} + large string array indexing | AST/Babel restructuring; recover strings from array indices; wakaru etc. optional; **do not** paste the entire PE ollvm-deobfuscation long-form text | E-js-deobf | P0 |
| **AF** | debugger, console hijacking, performance.now deltas, DevTools detection | Disable breakpoints/fix the time source/use a headless browser; patch detection points; authorized pages | E-js-anti-debug | P1 |

## 5. SYS kernel driver (AG AH AI)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AG** | DriverEntry is very short; logic is not at the entry point | Scan MajorFunction[] for non-empty slots; prioritize IRP_MJ_DEVICE_CONTROL/CREATE; put the address list in evidence | E-driver-irp-handlers | P0 |
| **AH** | DeviceIoControl / IOCTL dispatch exists | Build a control code → handler table; mark METHOD_* and buffer direction; the user-mode communication surface | E-driver-ioctl | P0 |
| **AI** | Sample loads/drops a well-known vulnerable driver or an unusually signed driver (BYOVD pattern) | Compare against **public** lists such as LOLDrivers; record driver name/hash/signature; analyze the **call intent**; **do not** expand exploit steps | E-driver-byovd | P1 |
See the kernel-driver-reverse.md flow for details; this table only adds agent action anchors.

## 6. DLL (AJ–AQ) — deduplicated against A–T / #72

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AJ** | DLL analysis only looked at exports/EP, ignoring TLS or DllMain | **Both TLS callbacks + DllMain must be inspected**; the dynamic breakpoint order still follows the four-stage rocket (TLS→EP/DllMain→API→ExitProcess) | E-dll-tls-dllmain | P0 |
| **AK** | Export names good-then-suspicious, typosquatted, or exports don't match behavior | Cross-check the export table against actual calls; list anomalous exports | E-exports-anomaly | P0 |
| **AL** | No exports or very few, yet still gets loaded | Locate via entry point, strings, xrefs, callers; don't give up because "no exports" | E-dll-noexport | P0 |
| **AM** | Static IAT lacks a DLL; used only at runtime | **See A–T patch R** (Delay-Load / E-delay-import); the long text is not duplicated here | E-delay-import | P0 pointer |
| **AN** | Need to recover exported function parameters and calling convention | Cross-references + dynamic observation of registers/stack; annotate stdcall/fastcall etc. | E-dll-export-abi | P1 |
| **AO** | Suspected DLL hijacking/side-loading | Check for same-named DLLs in the app directory, search paths, KnownDLLs; legitimate program + anomalous DLL combination | E-dll-sideload | P1 |
| **AP** | Clues of fileless mapping/reflective loading | Memory characteristics, loader behavior, modules with no path; forensics in an authorized environment | E-dll-reflective | P1 |
| **AQ** | Risk downgraded only because export names "don't look malicious" | **Forbidden** to judge safety from export names alone; combine segment permissions, entry point, strings, dynamic behavior | E-dll-export-priority | P1 |

The DLL/SYS hard gate remains: E-imports + E-exports (see re-agent-workflow).

## 7. Android device wiping / persistence (AR AS AT) → apk-reverse

> **Authorized samples, images, or test devices only.** The actions are detection, IOC extraction, and extracting persistence paths — not carrying out destruction.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AR** | Magisk module/script contains **device-wiping characteristic commands** such as deleting the DB, flashing, or batch rm on system partitions | Characteristic command table + module paths; flag high-severity destructive capability; do not execute wiping commands | E-android-wiper-cmd | P0 |
| **AS** | Looped curl|sh / remotely pulled scripts, unusual C2 URLs | Extract the URL; analyze whether the downloaded body contains wiping commands; record temporary paths | E-android-wiper-backdoor | P0 |
| **AT** | /data/adb/service.d, post-fs-data.d, suspicious /system/priv-app, etc. | List persistence scripts/APKs; put content summaries into evidence | E-android-persistence | P1 |

## 8. Android transparent/hidden icon (AU AV) → apk-reverse

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AU** | LAUNCHER icon fully transparent/empty label, Theme.NoDisplay, no LAUNCHER category, component disabled | aapt dump badging + manifest; decompile and inspect icon pixels; put anomalies into evidence | E-android-hidden-icon-manifest | P0 |
| **AV** | Installed but no icon on the home screen, background traffic/auto-start/high-risk permissions/dynamically restored icon | pm list vs. home screen; dumpsys package; broadcasts and device_admin; put behavior into evidence | E-android-hidden-icon-behavior | P1 |

---

> **§9–§23 below are Issue #87 extended rules (AW–DC).**
> Chapters duplicating existing files have been removed: ELF (→ elf-analysis.md), Mach-O (→ platforms.md), Python (→ languages.md).

## 9. PDF malicious documents (AW AX AY AZ)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **AW** | pdfid detects /JS, /JavaScript, /OpenAction, /AA, /Launch counts >0 (including obfuscated counts for hex-encoded names like /4A#61#76#61...) | pdfid -e counts (compare plain vs obfuscated counts); pdf-parser to extract suspicious objects; peepdf interactive analysis + JS emulation | E-pdf-autoaction | P0 |
| **AX** | pdfid detects /EmbeddedFile >0; object streams contain FlateDecode/ASCIIHexDecode cascade filter chains; or hidden encoded payloads in /Annot objects | pdf-parser to extract stream data; peepdf to decode multi-level cascade filters (including AES-encrypted streams, security handler r5/r6); inspect Annotation objects; file to identify the decoded result type | E-pdf-embedded | P0 |
| **AY** | Extracted PDF JS contains lots of eval, unescape, String.fromCharCode, atob | peepdf JS emulation environment execution tracing; layer-by-layer decoding of Base64/Hex/ROT13; CyberChef for assistance | E-pdf-js-deobf | P1 |
| **AZ** | PDF structure anomalies: /JBIG2Decode, manipulated XREF table, jumped object numbers | pdfid -d to rename suspicious keywords; check known CVE exploitation patterns; extract exploit trigger conditions | E-pdf-exploit | P1 |

## 10. Office OOXML / DDE / RTF (BA BB DK) → complementary to §3 VBA

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BA** | After unzipping the docx/xlsx/pptx ZIP, word/_rels/ or xl/_rels/ contains suspicious external relationships (including remote template injection) | Inspect *.rels external links; inspect vbaData.xml; extract embedded OLE objects; check protocol handler abuse (ms-msdt: / search-ms: / ms-officecmd:) | E-office-ooxml | P0 |
| **BB** | Document contains DDEAUTO or DDEEXEC field codes, executing external commands via fields | olevba --dde scan; extract DDE command parameters; check whether they point to PowerShell/an external exe | E-office-dde | P0 |
| **DK** | .rtf file contains embedded OLE objects (not OOXML, not a classic OLE compound document) | rtfobj to extract embedded OLE objects; oleobj to analyze object types; check Equation Editor exploitation (CVE-2017-11882 etc.); file to identify the extracted type | E-rtf-ole | P0 |

## 11. WebAssembly (BC BD BE)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BC** | File starts with the \x00asm magic bytes; or JS code contains WebAssembly instantiation logic | wasm2wat to convert to text; inspect the import section to identify host environment imports; wasm-decompile to generate pseudocode; check the Emscripten glue signature (__wasm_call_ctors) to tell whether it was compiled from JS | E-wasm-struct | P0 |
| **BD** | Many WASM functions but simple logic, function bodies split into tiny functions; or meaningless block/loop nesting | diswasm to assess function minimization level; JEB Pro / IDA WASM plugin for in-depth analysis; dynamic tracing of execution logs | E-wasm-obfuscation | P1 |
| **BE** | WASM module interacts with the browser via JS import/export functions; WebSocket, fetch, WebGL calls present | Analyze the JS glue code and the WASM module together; browser DevTools to trace data exchange; extract network communication URLs/domains | E-wasm-c2 | P1 |

## 12. Java JAR/Class (BF BG BH BI)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BF** | When JD-GUI/jadx opens the JAR, class/method names are meaningless short strings (a.a.a / _0x prefix / numeric class names); or heavy while/switch control-flow obfuscation | Identify the obfuscator type (ProGuard / Allatori / ZKM); Java Deobfuscator static deobfuscation; when heavily obfuscated, dynamically debug and trace key logic | E-java-obfuscation | P0 |
| **BG** | Lots of Class.forName(), Method.invoke(), Constructor.newInstance(); or custom ClassLoader + defineClass() loading classes from byte arrays in memory; harmless import table but malicious classes dynamically loaded at runtime | javap -c -v to inspect reflection call details; trace Class.forName argument strings; check the source of defineClass() byte arrays; dynamically breakpoint Method.invoke | E-java-reflection | P0 |
| **BH** | JAR contains .so (Linux/Android) or .dll (Windows); or System.loadLibrary() calls | Extract the native library files; file to identify format; move into the standalone ELF/PE analysis flow | E-java-native | P1 |
| **BI** | After unzipping the JAR/ZIP there are nested JAR/WAR/EAR; /resources and /assets contain high-entropy .dat/.bin/.img files | Recursively extract all nested archives; entropy analysis to determine encryption/compression; inspect META-INF/MANIFEST.MF and pom.xml | E-java-nested | P1 |
## 13. AutoIt (BJ BK BL DM)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BJ** | PE strings contain AutoIt / AU3 / EA05 / EA06 signatures; or the resource section contains AutoIt script resources (note the distinction from AutoHotKey; MITRE T1059.010 is shared by both) | autoit-ripper to extract the compiled script; identify the encoding family (EA05 = AutoIt3.00 / EA06 = AutoIt3.26); after the EA06 header, extract the 8-byte decryption key used to decrypt the payload; restore the source | E-autoit-extract | P0 |
| **BK** | Extracted script contains lots of StringEncrypt/_StringEncrypt; or Execute dynamic execution + meaningless variable names | myAutToExe static decompilation; identify anti-debugging techniques; analyze the obfuscated control flow | E-autoit-deobf | P1 |
| **BL** | Script contains RegWrite (registry persistence), FileInstall (file drop), InetGet (network download), Run/RunWait | Flag the sensitive API call sequence; analyze InetGet URLs; trace FileInstall drop paths | E-autoit-malicious | P0 |
| **DM** | AutoIt used as a loader for process hollowing: CallWindowProc/EnumWindows callback + shellcode + injection into a legitimate process (regsvcs.exe etc.), dropping a .NET payload (DarkGate / Snake Keylogger / ArechClient2 patterns) | Inspect the DllCall/DllCallbackRegister call chain into kernel32 injection APIs; extract shellcode data; identify the injected target process; extract the .NET payload for standalone analysis | E-autoit-hollowing | P0 |

## 14. HTA / HTML Application (BM BN BO)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BM** | HTML contains the HTA:APPLICATION tag, window.execScript, or CreateObject calls | Inspect HTA:APPLICATION attributes (Application, WindowState); extract VBS/JS from script tags | E-hta-bypass | P0 |
| **BN** | After launch via mshta.exe, the HTA pulls and executes a payload remotely via XMLHttpRequest / ActiveXObject | Extract network request URLs; trace ActiveXObject creation (ADODB.Stream etc.); restore the complete download-and-execute chain | E-hta-download-chain | P0 |
| **BO** | HTA contains only a single extremely long obfuscated string executed via eval / execScript | Extract and decode the Base64/Hex encoded payload; recursively detect encoding types with CyberChef; restore the payload | E-hta-oneline | P1 |

## 15. WSF / JSE / VBE (BP BQ BR BS)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BP** | .wsf contains \<job\> + \<script language="..."\> tags, mixing JScript/VBScript/Python | Split the code blocks by \<script language\>; analyze each with the rules of its language | E-wsf-multi | P0 |
| **BQ** | .jse/.vbe begins with the #@~^ signature, Microsoft Script Encoder encoded | screnc-decoder to decode; without the tool, execute dynamically + dump the decoded script | E-jse-decode | P0 |
| **BR** | WSF with multiple \<script\> blocks + \<package\> referencing external resources + \<component\> referencing COM components | Build a cross-block call graph; trace function calls between \<script\> blocks; restore the full execution flow | E-wsf-call-chain | P1 |
| **BS** | WSF contains WshShell.SendKeys to bypass UAC, WshShell.Run with a hidden 0 window, WScript.Sleep delays for evasion | Check whether simulated user actions are used to bypass security prompts; record stealth execution parameters | E-wsf-anti-detect | P1 |

## 16. MSI installers (BT BU BV)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BT** | MSI file contains a CustomAction table (Binary / Script / DLL type custom actions) | msiexec /a or lessmsi to extract contents; inspect the CustomAction table; extract custom action binaries | E-msi-custom-action | P0 |
| **BU** | MSI Binary table contains VBScript/JScript custom action scripts | Extract the script binary from the Binary table and decode it into a readable script; analyze per VBS/JS rules | E-msi-script | P1 |
| **BV** | MSI silently installs via /quiet /passive /qn; ALLUSERS=1 for privilege escalation | Record the install command-line parameters; analyze Property table permission settings; flag the silent + privilege-escalation combination | E-msi-privilege | P1 |

## 17. REG registry scripts (BW BX BY)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BW** | .reg writes to HKCU\...\Run or HKLM\...\Run and similar auto-start paths | Extract all paths; mark Run path entries as persistence; record full paths and values | E-reg-persistence | P0 |
| **BX** | .reg modifies HKCR\...\shell\open\command (file association) or HKCR\CLSID\{...}\InprocServer32 (DLL injection) | Check whether shell\open\command points to an unusual exe; inspect the InprocServer32 DLL path | E-reg-hijack | P0 |
| **BY** | .reg modifies HKLM\...\Policies\System (UAC level), EnableLUA, ConsentPromptBehaviorAdmin | Compare with the default secure configuration before modification; analyze the impact on UAC; flag the downgrade behavior | E-reg-uac-bypass | P1 |

## 18. VBScript (BZ CA CB CC DN)

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **BZ** | .vbs/.js is parsed by both VBScript and JScript; conditional compilation (@_win32) or language features cross-execute | Separate the VBScript/JScript code blocks; syntax-analyze each; identify the mixed execution logic | E-vbs-mixed | P1 |
| **CA** | Script contains CreateObject("WScript.Shell") / CreateObject("Shell.Application") / Scripting.FileSystemObject | Flag high-risk COM object calls; trace Run/Exec parameters; trace file paths created by FSO | E-vbs-com-abuse | P0 |
| **CB** | Script begins with the #@~^ signature, Microsoft Script Encoder encoded (VBS-specific) | screnc-decoder to decode; without the tool, execute dynamically + dump the decoded script | E-vbs-encoded | P0 |
| **CC** | VBA/VBScript contains WScript.Shell.Run + cmd /c + PowerShell, followed by process injection | Trace the CreateObject COM object chain; analyze injection characteristics in the Run parameters; record the complete process creation chain | E-vbs-inject-chain | P0 |
| **DN** | VBScript/JScript achieves fileless persistence via WMI ActiveScriptEventConsumer (no startup folder/registry Run key) | Inspect WMI event subscriptions (__EventFilter + __FilterToConsumerBinding + ActiveScriptEventConsumer); extract the bound script content; flag fileless persistence | E-vbs-wmi-persist | P0 |

## 19. BAT/CMD advanced obfuscation (CD–CI) → complementary to §1 U–W

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CD** | setlocal enabledelayedexpansion + !var! + dynamic variable names (!var_%i%!) | Enable delayed expansion and expand entry by entry; Batch-Dump --expand expands automatically | E-bat-delayed-expand | P0 |
| **CE** | Reads its own or a file's :stream ADS (alternate data stream) via type/more/findstr for execution | Check for `:` suffix references (file.bat:payload); dir /r to list ADS; type file:stream to extract | E-bat-ads-hidden | P0 |
| **CF** | Lots of echo lines writing a .tmp/.cmd temp file that is then executed via call | Extract all echo redirections to restore the temp file contents; monitor scripts generated in the temp directory | E-bat-temp-gen | P1 |
| **CG** | for %%i in (...) do set var=%%i accumulating variables; for /f parsing command output line by line | Expand the for loop entry by entry, recording each iteration's assignment; serialize and restore the for /f results | E-bat-for-expand | P1 |
| **CH** | The main batch receives parameters via %1 %*, with obfuscated instructions passed in by a parent process/downloader | Inspect the call context to record the passed parameters; decode Base64 parameters to restore; restore the full call chain | E-bat-param-call | P1 |
| **CI** | certutil -decode / powershell -Command / echo \| findstr combination for decode-and-execute | Extract Base64/Hex strings to decode; check whether the decoded result is an executable script/PE | E-bat-encoded-exec | P0 |

## 20. PowerShell advanced bypasses (CJ–CO, DL) → complementary to §2 X–Z

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|------|--------------|----------|------|
| **CJ** | [Ref].Assembly.GetType('...AmsiUtils') / amsiInitFailed / GetTypes() and similar AMSI bypasses (including hardware-breakpoint bypass: CPU debug registers, no memory writes/VirtualProtect) | Identify the bypass pattern (Patch / registry / environment variable / hardware breakpoint); dynamically confirm it takes effect; flag the bypass technique type | E-ps-amsi | P0 |
| **CK** | [PSConstraintLanguage] type manipulation or modifying session state via DefaultRunspace to bypass CLM | Identify the CLM bypass pattern; flag bypass-clm; analyze the post-bypass execution context | E-ps-clm-bypass | P0 |
| **CL** | [ScriptBlock]::Create / $ExecutionContext.InvokeCommand constructors; or overriding ScriptBlock logging settings | Check whether the script disables logging; dynamically verify whether logging is bypassed | E-ps-sb-log-bypass | P1 |
| **CM** | IEX (New-Object Net.WebClient).DownloadString(...) or [Reflection.Assembly]::Load(FromBase64...) fileless execution | Extract download URLs and check domain/IP reputation; PS logs to capture in-memory loading code; isolated-network simulation to extract the payload | E-ps-reflect-load | P0 |
| **CN** | Three or more layers of nested encoding: outer Base64 → Gzip → XOR → plaintext (beyond §2 X's two-layer scope) | Recursively decode until plaintext or no further progress; record intermediate state per layer; PowerDecode automation; put each layer's result in evidence | E-ps-multi-decode | P0 |
| **CO** | Set-Alias maps IEX to a single-character alias; Get-ChildItem variable: dynamically retrieves variable values | Expand all alias mappings and substitute back the original command names; AST analysis to restore variables | E-ps-alias-decode | P1 |
| **DL** | Script patches ntdll.dll EtwEventWrite (stomping) to silence telemetry; often combined with AMSI bypass | Check whether EtwEventWrite address acquisition + memory patching (ret 0xC3) is present; check together with CJ AMSI bypass; flag the dual-bypass combination | E-ps-etw-bypass | P0 |
## 21. Advanced JavaScript Obfuscation (CP CQ DE DF) → complementary to §4 AD–AF

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|---------|------------------|----------|----------|
| **CP** | JS uses Proxy objects to intercept property access + Reflect API to dynamically invoke methods, bypassing static analysis | Identify Proxy get/set/apply trap functions; trace Reflect.get actual targets; flag dynamic interception behavior | E-js-proxy | P1 |
| **CQ** | JS contains an _0x... hex string array + while(!![]) infinite loop + for+switch control flow (obfuscator.io signature) | Identify obfuscator.io signatures (string array + infinite loop); deobfuscate automatically with de4js / jsnice; record the recovered code as evidence | E-js-obfuscator | P0 |
| **DE** | JS body is a large bytecode array + VM interpreter loop (multiple while/switch), with entry pointing to the eval/Function constructor; business logic completely unreadable (deepening of §4 AD) | Identify the VM entry function and trace the opcode→handler mapping; dynamically execute in the browser and Hook eval output; JSimplifier AST reconstruction; record the opcode mapping table | E-jsvmp-deep | P0 |
| **DF** | JS contains eval that dynamically generates new code and executes it immediately, document.write that rewrites the page, or the Function constructor that dynamically builds function bodies | Hook eval and the Function constructor to record generated code; dynamically execute in the browser to capture self-modifying content | E-js-selfmod | P1 |

## 22. Xposed/LSPosed Module Analysis (CR–CX) → apk-reverse

> Analyze the Xposed/LSPosed **module itself** as the reverse engineering target (not a tool-usage scenario).

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|---------|------------------|----------|----------|
| **CR** | AndroidManifest.xml has no android:name entry Activity; meta-data specifies xposedmodule=true | Inspect assets/xposed_init to determine the entry class; search for IXposedHookLoadPackage/ZygoteInit/CmdInit interface implementations | E-xp-entry | P0 |
| **CS** | Code contains XposedHelpers.findAndHookMethod / XposedBridge.hookMethod / findClass | Extract the first argument (target class) + second argument (target method) of findAndHookMethod; build a list of targeted applications | E-xp-hook-targets | P0 |
| **CT** | Module contains DexClassLoader/PathClassLoader dynamic loading; or Runtime.exec / ProcessBuilder executing commands | Trace DexClassLoader constructor arguments; extract the dynamically loaded DEX for separate analysis; inspect exec command arguments | E-xp-dynamic-load | P0 |
| **CU** | Hook targets involve sensitive APIs such as payment/biometrics/SMS/contacts/location/encryption keys | Classify the sensitivity of hook target classes/methods; flag payment/biometric/SMS-contacts categories; summarize the threat level | E-xp-sensitive-hooks | P0 |
| **CV** | Code contains XposedBridge detection evasion / Zygote injection trace cleanup / custom network communication | Inspect stacktrace modification / XposedBridge class reference removal; inspect standalone network requests (OkHttp/Socket); identify C2 targets | E-xp-anti-detection | P1 |
| **CW** | Code contains dynamic Resources replacement / View drawing interception / AccessibilityService declaration | Inspect AssetManager replacement / Resources.updateConfiguration; inspect AccessibilityService configuration; identify UI hijacking | E-xp-ui-hijack | P1 |
| **CX** | AndroidManifest.xml declares lsposed xposedscope meta-data; or code contains package-name whitelist checks | Parse the xposedscope target application scope; inspect dynamic whitelist bypass (reflection to modify scope); identify global Hook privilege escalation | E-xp-scope-bypass | P1 |

## 23. In-Depth Magisk Module Analysis (CY–DC, DG–DI) → complementary to §7 AR–AT

> §7 focuses on device-wiping/destructive behavior. This section covers non-destructive but suspicious module behavior: install script analysis, file dropping, Zygisk injection, anti-detection, persistence, privilege escalation, and lateral infection.

| ID | Trigger | Action (summary) | Evidence | Priority |
|----|---------|------------------|----------|----------|
| **DG** | Magisk module ZIP root contains config.sh / install.sh; META-INF/com/google/android/update-binary is a non-standard installer | Extract the on_install/print_modname/set_permissions functions from config.sh/install.sh; check whether update-binary contains additional payloads; flag pm install / dd block device / mount -o remount,rw operations | E-mg-install-script | P0 |
| **DH** | ZIP contains system/ / vendor/ / data/ directory structure; or boot-time scripts such as post-fs-data.sh / service.sh | Extract dropped file paths to determine whether an APK is dropped to /system/priv-app/; inspect service.sh + post-fs-data.sh content to identify boot auto-start/background keep-alive/C2 communication; flag all writes to system partitions | E-mg-file-drop | P0 |
| **CY** | Module contains a zygisk/ directory (arm64-v8a.so and other native libraries); or config.sh declares IS_ZYGISK=true | Extract the zygisk/ native library and analyze the ZygiskModule callbacks (onLoad / preAppSpecialize / postAppSpecialize); inspect JNI hooks | E-mg-zygisk | P0 |
| **DI** | Module scripts write to /data/adb/service.d/ or /data/adb/post-fs-data.d/; or modify crontab/init.rc (deepening of §7 AT) | Extract the contents of scripts written to service.d + post-fs-data.d; inspect logic that automatically infects other modules on uninstall (post-uninstall.sh / module directory monitoring); inspect protection mechanisms triggered by magisk --remove-modules | E-mg-persistence | P0 |
| **CZ** | Module scripts use resetprop to modify system properties / magiskhide / DenyList; or integrate Shamiko (hide Zygisk itself) / TrickyStore (tamper the certificate chain) / PlayIntegrityFork (forge the Play Integrity API) | Extract all resetprop calls to identify modified properties (ro.debuggable / ro.build.tags, etc.); inspect DenyList self-hiding; identify module-level anti-detection from Shamiko/TrickyStore/PlayIntegrityFork | E-mg-anti-detect | P0 |
| **DA** | Module scripts contain setenforce 0 / mount -o rw,remount /system / chmod 777 on sensitive directories | Inspect SELinux operations (setenforce/chcon/restorecon); inspect system partition mounting + dm-verity disabling; flag high-risk privilege escalation | E-mg-privilege | P0 |
| **DB** | Dropped APK/scripts contain curl/wget/HTTP clients; or the dropped APK requests sensitive permissions such as INTERNET + READ_CONTACTS/SMS | Extract network request target URLs/IPs; analyze the dropped APK's permission declarations; identify data exfiltration logic | E-mg-c2 | P0 |
| **DC** | Scripts traverse the /data/adb/modules/ directory, modify other modules' files, or write copies of themselves into other modules | Inspect module.prop for injected malicious directives; inspect other modules' service.sh for appended malicious code; identify "parasitic" logic | E-mg-cross-infect | P0 |

---

## 24. Constraints (global)

1. **Do not parallel the main flow**: phase gates still follow re-agent-workflow / each skill.  
2. **Evidence MUST be recorded**: include failures, partial recoveries, and quality= annotations.  
3. **Deduplicate with A–T**: PE anti-debugging is not repeated; AM→R; AJ adds the DLL perspective without overturning the TLS rocket.  
4. **Missing tools**: record n/a + manual equivalent; do not pretend a commercial suite was used.  
5. **Authorization**: destructive/injection/driver-vulnerability categories are handled only as defensive analysis and forensic statements.
6. **Deduplicate extension rules**: ELF → elf-analysis.md; Mach-O → platforms.md; Python → languages.md. This table does not repeat the rules for those formats.
## 25. P0 Minimum Checklist (when the type matches)

```text
□ bat/cmd → U (+ V/W when needed; advanced CD–CI)
□ ps1 → X (+ Z; advanced CJ–CO + DL ETW)
□ vba/xlm → AA + DD + DJ (+ AB/AC)
□ office ooxml/rtf → BA + DK (+ BB if DDE suspected)
□ js heavy obfuscation → AD or AE (+ AF; advanced CP/CQ/DE/DF)
□ sys → AG + AH (+ AI if BYOVD suspected)
□ dll → AJ + AK/AL; Delay-Load goes through R
□ apk destructive/hiding → AR/AS or AU (+ AT/AV)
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
