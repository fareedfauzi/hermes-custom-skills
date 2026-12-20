# Investigative Question → Evidence Map

| Question | Primary artifacts | Complementary evidence | Tool families |
|---|---|---|---|
| Did a program execute? | process creation/Sysmon, Prefetch, UserAssist/BAM | Amcache/Shimcache (presence), SRUM, LNK/Jump Lists, memory | EvtxECmd, PECmd, RECmd/RegRipper, MemProcFS/Volatility |
| Was persistence configured and triggered? | Run/task/service/WMI/COM definitions + creation events | child process, binary/filesystem, network/result | RECmd/RegRipper, EvtxECmd, Autoruns/PersistenceSniper |
| Who authenticated and from where? | 4624/4625/4648, Kerberos/NTLM, cloud sign-in | VPN/PAM, source/destination session/process/network | EvtxECmd, cloud tools, TShark |
| Did lateral movement occur? | source client/command + destination authentication and execution | SMB/RDP/WinRM/WMI/task/service, network infrastructure | EvtxECmd/Hayabusa, filesystem tools, memory/network tools |
| Was code injected? | VAD/thread/unbacked image with independent memory views | process access telemetry, extracted bytes, endpoint/network effects | Volatility 3, MemProcFS, PE-sieve/HollowsHunter/Moneta |
| What browser/app activity occurred? | complete profile DB/LevelDB/cache/session/logs | authentication, network, downloaded file/execution | Hindsight, SQLECmd, BrowsingHistoryView, TShark |
| Was removable media used? | USBSTOR/setupapi/MountedDevices/MountPoints2 | LNK/Jump Lists/ShellBags, file timeline | RECmd/RegRipper, LECmd/JLECmd, MFTECmd |
| Was data exfiltrated? | staging/archive + destination transfer/cloud/server audit | flow/PCAP/proxy, source process, file hashes/content scope | 7-Zip metadata, filesystem/process tools, TShark/cloud tools |
