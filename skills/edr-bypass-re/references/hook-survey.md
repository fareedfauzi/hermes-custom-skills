# EDR Hook Survey Quick Reference

> Authorized red team engagements / adversarial exercises / own-product testing only; use against unauthorized targets is prohibited.

This document summarizes the user-mode and kernel-mode monitoring points of mainstream EDR / AV products, so the red team's reconnaissance phase can quickly determine "what needs to be handled".

## 1. Quick reference of mainstream EDR fingerprints and hook patterns

| Vendor / Product | User-mode component | Kernel driver | Main monitoring surfaces |
|------------|-----------|---------|-----------|
| CrowdStrike Falcon | `CSFalconService.exe`, `CSAgent.sys` injected into target processes | `CSAgent.sys`, `CSBoot.sys` | heavy kernel callbacks + ETW-TI; few user-mode hooks (cloud lookup) |
| Microsoft Defender for Endpoint (MDE) | `MsMpEng.exe`, `MpClient.dll` | `WdFilter.sys`, `WdBoot.sys`, `WdNisDrv.sys` | comprehensive: AMSI + ETW-TI + ntdll inline hooks + kernel callbacks |
| SentinelOne | `SentinelAgent.exe`, `SentinelHelperService.exe` | `SentinelMonitor.sys`, `SentinelDeviceControl.sys` | heavy ntdll user-mode hooks + kernel callbacks + proprietary ETW provider |
| Elastic Defend (formerly Endpoint Security) | `elastic-endpoint.exe` | `elastic-endpoint-driver.sys` | mainly ETW + a few ntdll hooks, uploads via Elastic Agent |
| ESET | `ekrn.exe`, `eamsi.dll` | `eamonm.sys`, `epfwwfp.sys` | very many user-mode hooks (NtCreateFile / NtOpenProcess, etc.) |
| Sophos Intercept X | `SophosFileScanner.exe`, `SophosNtpService.exe` | `SophosED.sys`, `hmpalert.sys` | ntdll hooks + HMPA memory protection + kernel callbacks |
| Kaspersky | `avp.exe`, `klif.sys` | `klif.sys`, `klhk.sys` | heavy user-mode hooks + KLIF proprietary minifilter + network filter driver |
| Trend Micro Apex One | `TmListen.exe`, `TmCCSF.dll` | `tmcomm.sys`, `tmactmon.sys` | user-mode hooks + behavior monitoring driver |
| Carbon Black | `RepMgr.exe`, `RepWAV.exe` | `ParityDriver.sys` | leans toward kernel callbacks + ETW |

### Quick fingerprint script

```powershell
$edrSigs = @{
    'CSAgent'           = 'CrowdStrike Falcon'
    'SentinelAgent'     = 'SentinelOne'
    'elastic-endpoint'  = 'Elastic Defend'
    'ekrn'              = 'ESET'
    'MsMpEng'           = 'Microsoft Defender'
    'SophosFileScanner' = 'Sophos Intercept X'
    'avp'               = 'Kaspersky'
    'TmListen'          = 'Trend Micro Apex One'
    'cb'                = 'Carbon Black'
}

Get-Process | ForEach-Object {
    foreach ($k in $edrSigs.Keys) {
        if ($_.ProcessName -match $k) {
            "[+] $($edrSigs[$k]) detected: $($_.ProcessName) (PID $($_.Id))"
        }
    }
}

Get-ChildItem 'C:\Windows\System32\drivers\*.sys' |
    Where-Object { $_.Name -match 'CSAgent|Sentinel|elastic|eam|WdFilter|Sophos|klif|tmcomm|Parity' } |
    Select-Object Name, VersionInfo
```

## 2. Key user-mode ntdll hook functions

`ntdll.dll` exports that EDR almost certainly hooks (grouped by ATT&CK behavior):

| Function | Monitored behavior | ATT&CK |
|------|-----------|--------|
| `NtCreateThreadEx` | remote thread injection, QueueUserAPC injection | T1055.002 / T1055.004 |
| `NtAllocateVirtualMemory` | shellcode requesting RWX memory | T1055 |
| `NtAllocateVirtualMemoryEx` | cross-process memory allocation (new Win10+ API) | T1055 |
| `NtProtectVirtualMemory` | changing page permissions RW→RX | T1055 |
| `NtWriteVirtualMemory` | cross-process shellcode writing | T1055.012 |
| `NtMapViewOfSection` | section-based injection (Process Doppelganging / Ghosting) | T1055.013 |
| `NtCreateSection` | used with MapViewOfSection | T1055.013 |
| `NtOpenProcess` | opening a target process to get a handle | T1057 |
| `NtQueueApcThread` / `NtQueueApcThreadEx` | APC injection | T1055.004 |
| `NtCreateProcess` / `NtCreateProcessEx` / `NtCreateUserProcess` | creating child processes (including PPID spoof) | T1106 |
| `NtSetContextThread` | changing thread context (thread hijacking injection) | T1055.003 |
| `NtResumeThread` | resuming the thread after injection | T1055 |
| `NtQuerySystemInformation` | enumerating processes / drivers / handles | T1057 / T1082 |
| `NtAdjustPrivilegesToken` | privilege escalation to obtain SeDebugPrivilege, etc. | T1134 |
| `NtLoadDriver` | loading a kernel driver (BYOVD) | T1543.003 |

### Verifying whether a hook exists

```powershell
# Simple: disassemble and diff the on-disk ntdll against the current process's ntdll
# 1. Get the on-disk ntdll
copy C:\Windows\System32\ntdll.dll C:\temp\ntdll_clean.dll

# 2. Attach to any process in windbg and dump the .text section of the current ntdll
# .writemem c:\temp\ntdll_live.bin ntdll!.text L?<size>

# 3. Disassemble NtAllocateVirtualMemory with IDA / radare2; normally it should be:
#    mov r10, rcx
#    mov eax, <SSN>
#    test byte ptr [...]
#    jne ...
#    syscall
#    ret
# If the first instruction became jmp <some address>, that is the hook
```

## 3. Kernel callback monitoring points

Common kernel callbacks registered by EDR (all can be unregistered via the BYOVD route in `attack-chain`, but at high cost):

| API | Callback timing registered | Defender's use |
|-----|--------------|-----------|
| `PsSetCreateProcessNotifyRoutineEx` | process creation / exit | block suspicious child processes |
| `PsSetCreateThreadNotifyRoutine` | thread creation / exit | detect remote thread injection |
| `PsSetLoadImageNotifyRoutine` | DLL / EXE loaded into any process | module integrity / unsigned image blocking |
| `CmRegisterCallback` / `CmRegisterCallbackEx` | registry operations | persistence detection |
| `ObRegisterCallbacks` | `OpenProcess` / `OpenThread` handle requests | prevent LSASS handle acquisition (T1003.001) |
| `MmRegisterPhysicalMemoryCallback` | physical memory mapping | prevent DMA / memory forensics |
| `IoRegisterFsRegistrationChange` | filesystem registration | minifilter coordination |
| `KeRegisterNmiCallback` | NMI (very few EDRs use it) | anomaly monitoring |
| `EtwRegister` (kernel side) | kernel ETW reporting | symbiotic with ETW-TI |

### Enumerating registered callbacks with windbg

```text
0: kd> dx -r1 nt!PspCreateProcessNotifyRoutine
0: kd> dx -r1 nt!PspCreateThreadNotifyRoutine
0: kd> dx -r1 nt!PspLoadImageNotifyRoutine

0: kd> !object \Callback
0: kd> !object \Callback\ProcessObject
```

Or use tools like PChunter / DRVHV to view the callback list visually as a normal user.

## 4. Static dump of the hook table (IDA + windbg procedure)

### Procedure A: single-process comparison

```text
1. Find a process that has an EDR user-mode component injected (any live process)
2. windbg attach (-pn target.exe)
3. lm m ntdll  → get the module base address
4. .writemem c:\temp\ntdll_live.bin ntdll+0x0 L?<image size>
5. Copy C:\Windows\System32\ntdll.dll to c:\temp\ntdll_disk.dll
6. Load both files in IDA and jump to NtAllocateVirtualMemory:
     - disk: standard prologue
     - live: first instruction jmp <0x7FFE000000xx>
7. Follow the jmp target address → that is the EDR's trampoline; dump it
8. Enter the trampoline and see which DLL it ultimately lands in, confirming the EDR module name
```

### Procedure B: batch hook table generation

Use `HookHunter` or your own script:

```powershell
# pseudo workflow, see the scripts mentioned in references
$disk = Get-Content C:\Windows\System32\ntdll.dll -Encoding Byte
$live = # obtained via OpenProcess + ReadProcessMemory
# compare the first 16 bytes of every export in the .text section
```

## 5. Automated detection with pe-sieve

`pe-sieve` is the first choice for surveying EDR hooks and for implant self-checks:

```powershell
# Basic scan
pe-sieve64.exe /pid 1234

# Recommended combination (includes shellcode and hook detection)
pe-sieve64.exe /pid 1234 /shellc 3 /modules 3 /imp 3 /data 3 /dir hooks_dump

# Key parameters:
#   /shellc N    shellcode scan level (0-3)
#   /modules N   module integrity check (0-3)
#   /imp N       IAT hook check
#   /data N      data section scan
#   /dir <path>  dump output directory
```

The output produces `*.tag` files under `hooks_dump/<pid>.<name>/` listing hook addresses:

```text
modified_modules.tag example:
71f10000;ntdll.dll
71f1a3b0;hook;jmp_far
71f1c020;hook;jmp_near
```

You can feed these straight into IDA and jump to the corresponding RVA for further analysis.

### Embedding pe-sieve in the implant (self-check)

In practice `pe-sieve` is often compiled as a library (`libpe-sieve`) so the implant can self-check at startup: if ntdll has hooks, trigger the unhook routine; and if it finds itself hooked, be careful — it may be in a sandbox.

## 6. Dynamic observation with API Monitor v2

API Monitor v2 (Rohitab) is suited to watching when and where EDR inserts hooks in the lab:

```text
1. Start API Monitor v2 (as administrator)
2. In API Filter, check:
     - NT Native API → Memory Management
     - NT Native API → Process and Thread
     - Windows Defender / AMSI (if visible)
3. Monitor New Process → select the implant test sample
4. Observe:
     - the NtAllocateVirtualMemory call order
     - whether it is relayed through an EDR DLL
5. In the Modules tab, see which EDR DLLs got injected via LoadLibrary
```

## 7. Quick reference of common EDR DLLs (user mode)

| DLL | Vendor | Notes |
|-----|------|------|
| `umppc*.dll` | Microsoft Defender | MpClient userland |
| `mpoav.dll` | Microsoft Defender | AMSI provider |
| `aswAMSI.dll` | Avast | AMSI provider |
| `eamsi.dll` | ESET | AMSI provider |
| `IDPMServiceClient.dll` | Sophos | HMPA injection |
| `klsihk64.dll` | Kaspersky | injected into target processes |
| `CrowdStrike.Sensor.dll` | CrowdStrike | older versions; new versions rely mainly on the kernel |
| `SentinelInjection64.dll` | SentinelOne | user-mode injection |
| `TmUmEvt64.dll` | Trend Micro | behavior monitoring |

Once the target EDR is confirmed, decide which DLL to reverse for the hook table.

## Reference links

- pe-sieve: <https://github.com/hasherezade/pe-sieve>
- HollowsHunter: <https://github.com/hasherezade/hollows_hunter>
- API Monitor v2: <http://www.rohitab.com/apimonitor>
- MITRE ATT&CK T1562: <https://attack.mitre.org/techniques/T1562/>
- MITRE ATT&CK T1055: <https://attack.mitre.org/techniques/T1055/>
- ired.team EDR notes: <https://www.ired.team/offensive-security/defense-evasion>

## Routing callback

After completing the hook survey, return to Step 3 of `SKILL.md` to choose the bypass technique combination, then execute per `references/unhook-techniques.md` and `references/telemetry-blinding.md`.
