---
name: hardware-security
description: Use for authorized hardware and embedded interface security research including UART/JTAG discovery, debug pad triage, secure boot overview, and offline firmware extraction support.
---

# Hardware / Embedded Interface Security

## ACTION REQUIRED (execute immediately after reading)

1. `NOW`: Confirm **physical access authorization** and device ownership
2. `NOW`: ESD/power safety; read-only probing by default
3. `NEXT`: Coordinate with firmware-pentest for image analysis
4. `ACT`: Enclosure and debug interface identification → consoles → extraction

## Scope

- UART / JTAG / SWD debug port discovery
- Boot logs, root shell, boot interruption
- Flash extraction in coordination with device teardown
- Feasibility assessment of secure boot / encrypted flash (non-destructive first)

## Workflow

```text
□ Open up the authorized device; photograph and label test points
□ Use a multimeter to find GND/VCC/TX/RX; logic level 1.8/3.3/5V
□ Read logs only over USB-TTL; record the baud rate
□ JTAG: enumerate IDCODE; assess whether it is locked
□ Extract image → hand off to firmware-pentest / ghidra
```

## Toolchain

| Tool | Purpose |
|------|------|
| USB-TTL / logic analyzer | UART |
| J-Link / CMSIS-DAP | Debugging |
| bus pirate / flipper (lab) | Multi-protocol |
| binwalk / flashrom | Extraction |

## References

- `references/debug-interface-triage.md`
- `../firmware-pentest/` `../ot-ics/`

## Routing Context

**Upstream**: MASTER R34  
**MUST NOT**: Unauthorized teardown / damaging someone else's device

## Completion Self-Check

- [ ] Are the interface voltage levels and pinout diagram recorded?
- [ ] Is the image hash-preserved?
- [ ] Checklist?
