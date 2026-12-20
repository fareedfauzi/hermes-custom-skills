# Writing Examples

Original model passages demonstrating the preferred style. They use one fictional scenario throughout — the "KelpLoader" loader, the "DriftMark" cluster, and RFC 2606 reserved domains (`example[.]net`) — so nothing here reproduces real campaign content. Imitate the style, not the scenario.

## Executive summary (opening paragraphs)

> During an investigation of an incident affecting a logistics operator in the Netherlands, we identified multiple samples of a previously undocumented malware family that we have named KelpLoader. We observed these samples on two compromised servers, retrieving follow-up stages from a command-and-control server controlled by the threat actor.
>
> KelpLoader is a loader that decrypts and executes a Metasploit-framework Meterpreter stager in memory. The malware obtains its configuration, including the C2 address, from an encrypted file dropped alongside the loader, and abuses DLL side-loading of a legitimate application to gain execution.
>
> Observed targets include logistics and manufacturing organizations in the Netherlands, Poland, and Germany. Based on the available evidence, we assess with low confidence that the activity is espionage-motivated; we have not identified evidence of data exfiltration in any of the intrusions we analyzed. At the time of writing, the initial access vector remains unclear.

### This report in a nutshell:

> - KelpLoader is a newly discovered loader that deploys Meterpreter stagers;
> - The loader reads its configuration from a separately dropped encrypted file;
> - We assess with low confidence that the activity may be espionage-motivated.

## Background

> Our investigation began after a managed-detection partner submitted a suspicious `ctfmon.exe` binary observed in an unusual directory on a customer endpoint. Analysis of the binary and its companion files revealed a multi-component loader operating through DLL side-loading. Following the submission, we retraced the sample set through our telemetry and identified seven related samples spanning a five-month period. This report focuses on the technical analysis of the KelpLoader family and the relationships between its components. At this stage, we have not identified any code reuse or infrastructure overlap that would allow attribution of this activity to any known APT group.

## Infection vector with observed commands

> In the compromise affecting the logistics operator, our investigation shows that the threat actor entered the environment through an unpatched internet-facing file-transfer service. Following successful exploitation, the actor copied a legitimate application, `ctfmon.exe`, which is later abused for DLL side-loading, and executed it from a temporary directory. The following commands were observed on the compromised host:
>
> ```
> cd C:\Windows\System32\
> copy ctfmon.exe C:\Temp\
> cd C:\Temp\
> ctfmon.exe
> ```
>
> As for the remaining components, such as the malicious side-loaded DLL and the encrypted configuration file, we suspect these files were uploaded to the same directory through the initial foothold, although we were not able to recover the upload mechanism from the available logs.

## Component table lead-in

> The KelpLoader malware consists of multiple components that work together to load and execute the final implant. These components include a legitimate executable abused for DLL side-loading, a malicious loader DLL, and an encrypted configuration file. The following table summarizes the files used:
>
> | Filename | Description |
> |---|---|
> | `ctfmon.exe` | Legitimate Windows application abused for DLL side-loading of the malicious DLL. |
> | `ctfmon.dll` | Main malicious KelpLoader DLL responsible for the core loader functionality. |
> | `MSys.dat` | Encrypted configuration file containing the C2 address and campaign parameters. |

## Technical mechanism explanation

> When the malicious DLL is loaded into memory, KelpLoader first copies the original `ctfmon.dll` to a backup file and loads it, so that the legitimate application continues to function normally while the malicious code runs in the background. This approach keeps the side-loaded process stable and avoids drawing the user's attention through application errors.
>
> Within the new thread, the loader reads the encrypted configuration file `MSys.dat` and extracts the first 16 bytes as an RC4 key. The malware then decrypts the remainder of the file and parses the resulting configuration, which contains the C2 address and the sleep interval used by the final implant. Storing the key inside the encrypted file itself allows the operator to rotate the configuration for each sample without recompiling the loader.

## Significance statement

> The hook records the sizes of the first three successful memory allocations and stores these values in global variables. When the implant later calls `Sleep`, the hook changes the protection of the tracked regions from RWX to RW before invoking the original function, and restores it afterwards. This behavior suggests that the developer implemented this mechanism to evade memory-scanning techniques that flag executable memory regions during long sleep intervals.

## Variant differences

> Across the samples we analyzed, the side-loading target varies: five samples abuse `ctfmon.exe`, while the remaining two abuse `mspaint.exe`. The drop location also differs — samples from March drop their components into `%APPDATA%\Sysnet`, while later samples use `%TEMP%\Setup`. Interestingly, the encryption scheme remained unchanged across all variants.

## Uncertainty and limitations

> We were unable to determine how KelpLoader obtains the initial foothold on the two systems where no exploitation evidence was recovered. It remains unclear whether the operator deployed the loader manually or through an automated framework. During our analysis, no configuration parsing failures were observed; it is possible that the fallback routine identified in the code exists to handle corrupted configuration files in the wild.

## Attribution

> Our investigation reveals no code or infrastructure overlap linking KelpLoader to any existing APT group at this time. The TTPs employed during the operation also do not align with those of known actors. However, the lure documents observed in two intrusions were written in a language consistent with a specific regional audience. Based on these limited indicators, we are designating this activity as belonging to a new cluster we are naming DriftMark. We assess with low confidence that the operator is familiar with the language used in the lures. This assessment is based on limited indicators and should be considered preliminary; the possibility remains that other actors are reusing the same lure material.

## Figure handling

> As shown in Figure 2, the encrypted configuration file begins with the 16-byte RC4 key, followed by a 4-byte length field and the encrypted configuration blob.
>
> **Fig. 2 – Structure of the encrypted `MSys.dat` file containing the RC4 key bytes followed by the encrypted configuration blob.**
>
> When no screenshot is available, insert a marked placeholder instead of fabricating one:
>
> [Figure placeholder: decompiler screenshot of the RC4 key derivation routine — required]
>
> **Fig. 3 – Key derivation routine used by KelpLoader to obtain the RC4 key from the configuration file.**

## Post-compromise activity

> Following initial compromise and persistence, the attacker engaged in system reconnaissance. The following commands were observed on the compromised host:
>
> ```
> systeminfo
> ipconfig /all
> tasklist /svc
> ```
>
> The attacker then attempted credential access by dumping the LSASS process memory with a renamed copy of a public Sysinternals utility. Dumping the LSASS process allows the attacker to extract in-memory credentials that can be reused for lateral movement.

## Naming and first observation (original)

> The backdoor was first observed in March 2026, and the name Tidewrack was chosen because the earliest victims were all port-authority operators. We are tracking the activity under the name Operation Longshore while our investigation continues.

## Group baseline, then deviation (original)

> Compromised logistics forums are frequently used by the DriftMark operators as initial delivery points when targeting freight companies. In contrast, the use of a code-signing certificate stolen from a different victim is an uncommon tactic for this cluster, observed for the first time in the samples discussed here.

## Annotated command log (original)

> The reconstructed log shows the actor preparing the staging directory before deployment:
>
> ```
> cmd /c mkdir C:\ProgramData\FleetSync\        // staging directory
> copy kelpcore.dll C:\ProgramData\FleetSync\    // likely attackers typo for kelploader.dll
> sc create FleetSync binPath= "C:\ProgramData\FleetSync\kelpcore.dll"   // persistence service
> ```

## Observed versus implemented capability (original)

> The driver defines 17 IOCTL codes, but the user-mode client invokes only four of them. The remaining handlers likely support capabilities we have not observed in this campaign; their exact purpose remains unknown.

## Vendor correction (original)

> An earlier writeup described the loader's permutation stage as a custom substitution cipher. We have confirmed that it is, in fact, a legacy RC4 variant with a fixed S-box, and we credit the original identification of the stage boundaries.

## Update-report handoff (original)

> In the first part of our report, we explained that KelpLoader obtains its configuration from an encrypted file dropped alongside the loader. In this second part, we describe an expanded infection chain that incorporates the newly identified download stage KelpFetch, and we resolve a question left open previously: the abort path we could not exercise in Part I has now been validated in a lab VM.

## Converging attribution with a non-proof cap (original)

> We attribute this activity to the DriftMark cluster with medium confidence, based on three converging lines of evidence: the key-derivation routine is byte-identical to the 2026 KelpLoader samples; the C2 domains reuse the same registrant email; and both campaigns target the same logistics corridor. While this does not prove a single operator behind every intrusion, the overlap suggests one development team supplying several operators.

## Forecast close (original)

> Given the group's steady replacement of hardcoded C2 addresses with lookups through public file-sharing services since at least 2025, we estimate that the operators will continue shifting toward infrastructure that is trivial to rotate. Overall, the loader's design favors operational flexibility over analysis resistance, and we expect further variants built on the same core.

## Bad versus good (style calibration)

Bad (AI filler): "KelpLoader represents a sophisticated and highly advanced threat that seamlessly orchestrates a meticulously crafted infection chain. This robust and multifaceted approach underscores the critical importance of proactive defense measures in today's ever-evolving threat landscape."

Good (preferred style): "KelpLoader decrypts its configuration with a key embedded in the same file, which allows the operator to rotate C2 addresses per sample without recompiling the loader. The loader contains no anti-analysis techniques beyond the encryption of its configuration, which indicates a focus on operational flexibility rather than analysis resistance. This assessment is based on the seven samples we analyzed."
