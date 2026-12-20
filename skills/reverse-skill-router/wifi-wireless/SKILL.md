---
name: wifi-wireless
description: Use for authorized wireless security assessment including Wi-Fi capture, WPA handshake analysis, rogue AP detection research, and lab-only deauth testing.
---

# Wi-Fi / Wireless Security

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: read precedent-pentest; **wireless attacks carry high legal risk** and require written authorization and a physical scope
2. `NOW`: state the target SSID/BSSID/site in scope; scanning neighboring networks is forbidden
3. `NEXT`: confirm the adapter's monitor-mode capability
4. `ACT`: reconnaissance → capture → analysis (lab first)

## When to use

- Authorized Wi-Fi security assessment
- WPA/WPA2 handshake capture and offline assessment
- Rogue AP / phishing hotspot detection research
- Enterprise wireless isolation and captive portal security

## Workflow

```text
□ iwconfig / airmon-ng to enter monitor mode (authorized environment)
□ airodump-ng, lock onto the target BSSID and channel
□ handshake or PMKID capture (target only)
□ hashcat/aircrack offline assessment of the passphrase policy
□ report: encryption type, isolation, captive portal bypass, recommendations
```

## Toolchain

| Tool | Purpose |
|------|------|
| aircrack-ng suite | Capture/assessment |
| hcxdumptool / hcxtools | PMKID |
| hashcat | Passphrase assessment |
| Wireshark | Management frame analysis |

## References

- `references/wireless-lab-rules.md`
- `../pentest-tools/` `../attack-chain/` (close-range chapter)

## Routing Context

**Upstream**: MASTER R29  
**MUST NOT**: unauthorized deauth, or operations against non-target client networks

## Completion Self-Check

- [ ] Is the target BSSID strictly locked?
- [ ] Are hardening recommendations included in the report?
- [ ] Checklist?
