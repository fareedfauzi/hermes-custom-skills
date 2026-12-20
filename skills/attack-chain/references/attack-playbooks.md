# Attack Chain Playbook Cheat Sheet

> Choose the playbook matching the target type; each playbook defines the standard path from initial access to achieving the objective.

---

## Playbook 1: External Web Application → Domain Controller

```
1. Subdomain enumeration + port scanning
2. Web fingerprinting → find components with known vulnerabilities
3. Exploit to obtain a Webshell / RCE
4. Internal network reconnaissance (ipconfig/ifconfig, arp, net user)
5. Establish a tunnel (frp/chisel/ssh)
6. Internal network scanning (live hosts, open ports)
7. Credential acquisition (mimikatz/hashdump/config files)
8. Lateral movement (PTH/WMI/PsExec)
9. Domain information gathering (BloodHound)
10. Domain privilege escalation (Kerberoasting/DCSync/constrained delegation)
11. Obtain domain controller access
```

**Key toolchain**: subfinder → httpx → nuclei → sqlmap/sstimap → frp → nmap → mimikatz → crackmapexec → bloodhound → certipy

---

## Playbook 2: Phishing → Internal-Network Penetration

```
1. Target employee profile collection (LinkedIn/Maimai)
2. Craft phishing emails (forged sender/legitimate subject)
3. Build payloads (macro document/LNK/ISO/HTML smuggling)
4. Send the phishing emails
5. Wait for the beacon to check in (C2 beacon)
6. Local reconnaissance + privilege escalation
7. Credential extraction
8. Lateral movement
9. Persistence
10. Objective achieved
```

**Key toolchain**: theHarvester → gophish → msfvenom/cobalt-strike → mimikatz → bloodhound

---

## Playbook 3: Proximity Penetration → Internal Network

```
1. Physical reconnaissance (WiFi signal, access control type, USB ports)
2. WiFi attack (Fluxion fake hotspot / WPA cracking)
   or BadUSB implant (Rubber Ducky keystroke injection)
   or network implant (Raspberry Pi / LAN Turtle)
3. Obtain an internal-network access point
4. Internal network scanning
5. Then follow steps 5-11 of Playbook 1
```

**Key toolchain**: fluxion/aircrack-ng → rubber-ducky → frp → nmap → crackmapexec

---

## Playbook 4: Cloud Environment Penetration

```
1. Cloud asset discovery (subdomain → CNAME → cloud provider)
2. Bucket enumeration (public S3/OSS/Blob access)
3. SSRF → cloud metadata (169.254.169.254)
4. Obtain temporary credentials (AK/SK/Token)
5. Cloud API enumeration (IAM/EC2/Lambda/RDS)
6. Privilege escalation (PassRole/AssumeRole)
7. Lateral movement (cross-account/cross-region)
8. Data acquisition
```

**Key toolchain**: subfinder → nuclei(ssrf) → aws-cli → pacu → ScoutSuite

---

## Playbook 5: Bug Bounty / SRC Rapid Probing

```
1. Asset collection (subdomains + ports + JS files)
2. Fingerprinting → rapid verification of known vulnerabilities (nuclei)
3. Parameter discovery (arjun/paramspider)
4. Test category by category:
   - IDOR/broken access control (change ID/change role)
   - SSRF (internal probing/cloud metadata)
   - SQL injection (sqlmap)
   - XSS (xsstrike)
   - File upload (bypass detection)
   - Logic flaws (payment/CAPTCHA/password reset)
5. Write the PoC + submit the report
```

**Key toolchain**: subfinder → httpx → nuclei → arjun → sqlmap → xsstrike → burpsuite

---

## Playbook 6: AD CS Certificate Attacks

```
1. Discover AD CS services (certipy find)
2. Identify vulnerable templates (ESC1-ESC8)
3. Request a malicious certificate
4. Authenticate as the target user using the certificate
5. Obtain the NTLM Hash or TGT
6. Use DCSync to export all credentials
```

**Key toolchain**: certipy → rubeus → mimikatz → secretsdump

---

## General Decision Matrix

| Current state | Next-step priority |
|---------|-------------|
| Target domain only | subdomain enumeration → port scanning → Web fingerprinting |
| Web vulnerability available | get a shell → internal network reconnaissance |
| Low-privilege shell available | privilege escalation → credential extraction |
| One internal host available | establish a tunnel → internal scanning → lateral movement |
| Domain user credentials available | BloodHound → find attack paths |
| Domain Admin Hash available | DCSync → Golden Ticket |
| Cloud AK/SK available | enumerate permissions → privilege escalation → data acquisition |
| Phishing beacon checked in | local privilege escalation → credentials → lateral movement |
| Proximity access | internal network scanning → same as above |
