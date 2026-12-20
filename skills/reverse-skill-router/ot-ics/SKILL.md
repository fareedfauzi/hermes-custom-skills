---
name: ot-ics
description: Use for authorized OT/ICS security assessment covering Purdue model zoning, PLC/SCADA exposure, industrial protocol discovery, and safe passive-first evaluation.
---

# OT / ICS Security

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Read `../field-journal/precedent-pentest.md` — **a mistake in an industrial control environment can cause physical harm**
2. `NOW`: Written authorization must state explicitly: sites, network segments, whether active scanning / register writes are permitted
3. `NOW`: case-init; **passive-first** by default; writing to a PLC is forbidden before `ready_for_act`
4. `NEXT`: tool-index; most industrial control tools require manual setup and an isolated lab network
5. `ACT`: Asset and zoning identification → exposure surface → read-only validation

## Scope

- Industrial/SCADA/DCS security assessment (authorized)
- Purdue model zoning and cross-zone conduits
- Modbus/DNP3/S7/EtherNet/IP and other protocol exposure
- Engineering workstations, HMI, historians, jump hosts
- IT/OT convergence boundaries (firewall rules, data diodes)

## Safety Iron Rules (MUST)

```text
MUST NOT, when not explicitly permitted:
- Write coils/registers on a PLC
- High-rate scan production OT across the whole network
- Interrupt paths related to the safety instrumented system (SIS)
Prefer: read-only identification, traffic mirroring, offline firmware/config analysis
```

## Workflow

### Phase 1 — Zoning and assets

```text
□ Purdue L0–L5 sketch: field devices → control → supervisory → site DMZ → enterprise
□ Asset inventory: PLC/RTU/HMI/engineering workstation/historian/Jump host
□ Protocol and port baseline (authorized segments only)
```

### Phase 2 — Passive and read-only

```text
□ SPAN/mirrored PCAP → protocol-reverse / Wireshark industrial dissectors
□ Offline audit of configuration and project files (TIA/RSLogix exports, etc.)
□ Default passwords and plaintext protocols (Modbus has no authentication) recorded as Findings; do not write to disk or change values
```

### Phase 3 — Restricted active (authorized only)

```text
□ Low-rate identification, maintenance window
□ Read-only function codes first
□ Evidence at every step; stop immediately on anomalies and report
```

### Phase 4 — Firmware/patch surface

```text
□ Controller firmware version → CVE mapping (do not blindly flash firmware)
□ Coordinate with firmware-pentest for offline image analysis
```

## Toolchain

| Tool | Purpose | Notes |
|------|------|------|
| Wireshark industrial dissectors | Passive parsing | Mirrored traffic |
| Nmap NSE (restricted) | Identification | Rate and time window |
| Claroty/Nozomi etc. | Asset discovery | Commercial/on-site |
| PLC vendor engineering software | Configuration audit | Offline first |
| binwalk / Ghidra | Firmware | Offline |

## References

- `references/ot-safe-assessment.md`
- `../firmware-pentest/` `../protocol-reverse/` `../network` via pentest-tools

## Routing Context

**Upstream**: MASTER R28  
**Downstream**: firmware deep dive `firmware-pentest`; protocols `protocol-reverse`; IT lateral movement `windows-ad`/`attack-chain`  
**Sibling**: do not hit OT with ordinary Web scan defaults  

## Completion Self-Check

- [ ] Was passive/read-only the default, with authorization boundaries recorded?
- [ ] Were writes to control loops avoided (unless explicitly permitted)?
- [ ] Do Findings include physical/process impact descriptions?
- [ ] Checklist / journal?
