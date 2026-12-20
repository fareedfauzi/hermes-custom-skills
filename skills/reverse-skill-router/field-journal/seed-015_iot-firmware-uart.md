# [Seed] IoT Router Firmware Extraction + UART Serial to root

## Scenario category
Firmware / IoT security

## Objective overview
A low-to-mid-range home router: obtain the firmware bin from the vendor website, extract the squashfs with binwalk, then connect to the device UART over serial to get a root shell, and analyze its web management interface and startup scripts.

## Full execution chain

### Part 1: Firmware analysis

1. Download the firmware file (vendor website / OpenWRT / dump the flash yourself)
2. Basic identification
   ```bash
   file firmware.bin
   binwalk firmware.bin                    # shows LZMA / SquashFS / U-Boot
   binwalk -E firmware.bin                 # entropy graph to check for encryption
   ```
3. Extract
   ```bash
   binwalk -e firmware.bin
   cd _firmware.bin.extracted/squashfs-root
   ```
4. Static analysis of key points
   ```bash
   find . -name 'shadow' -exec cat {} \;          # default password hashes
   find . -name '*.cgi' -o -name 'lighttpd*'      # web services
   find . -name 'rcS' -o -name 'init.d'           # startup scripts
   grep -r 'telnetd\|busybox' .                   # suspicious backdoors
   strings $(find . -name 'httpd') | grep -i 'admin\|debug\|backdoor'
   ```
5. Crack `/etc/shadow` offline:
   ```bash
   john --wordlist=rockyou.txt shadow
   ```

### Part 2: Hardware UART

1. Open the device and inspect the PCB → find unpopulated 4-pin / 6-pin headers (usually unpopulated or with pins soldered)
2. Identify them with a multimeter
   - GND (connects to the ground copper plane)
   - VCC (3.3V, stable during boot)
   - TX (level toggles a lot during boot, outputs toward UART → PC)
   - RX (basically unchanged during boot)
3. Connect a USB-TTL adapter (CP2102 / FT232)
   - Router TX → USB-TTL RX
   - Router RX → USB-TTL TX
   - Router GND → USB-TTL GND
   - **do not connect VCC** (the device powers itself)
4. Open a serial monitor on the host
   ```bash
   sudo screen /dev/ttyUSB0 115200
   # or: minicom / picocom
   ```
5. Power on → watch the U-Boot output → Linux boots → usually ends at a login prompt
6. Try default credentials / the cracked shadow password → get a root shell

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| binwalk extraction produces an empty directory | some firmware uses a non-standard format (vendor-proprietary header) | slice with `dd` against the offsets and extract manually, or use `unblob` instead of binwalk | 1h |
| binwalk -E shows entropy close to 1 | fully encrypted | find the decryption key used during firmware upgrade (usually hardcoded in the OEM tool) | several hours |
| UART shows no characters at all | wrong baud rate | try 9600 / 38400 / 57600 / 115200 / 460800 / 921600 | 30min |
| UART shows characters but they are garbled | TX/RX swapped / level mismatch | 1) swap TX and RX  2) confirm the USB-TTL is 3.3V, not 5V | 30min |
| Login prompt but no password works | not cracked + vendor default password has been changed | interrupt with a keypress during U-Boot → `setenv bootargs ${bootargs} init=/bin/sh` → enter single-user mode | 1.5h |
| U-Boot does not respond to a keypress interrupt | the vendor disabled the console / changed the prompt | find `bootdelay` in the firmware; physically short the SPI flash to cause a boot failure so U-Boot drops into interactive mode | several hours |
| Root obtained but telnetd does not work | the image has no dropbear/telnetd | mount a USB stick and copy a busybox-static into it | 1h |

## Toolchain findings

- **unblob** is stronger than binwalk (recognizes more formats automatically and does not get stuck on proprietary headers)
- **firmware-mod-kit** is old but still usable for unpacking/repacking
- **firmwalker** automatically scans the extracted squashfs for "sensitive leads" (credentials/private keys/URLs/binary backdoors)
- **EMBA** is a comprehensive firmware auditing platform (automated firmwalker + binary CVE scanning + emulated boot)
- **FirmAE** emulates IoT firmware boot with QEMU, enabling dynamic analysis of the web interface without real hardware
- **ChirpStack USB-TTL** / **Bus Pirate** / **Tigard** all work; a cheap CP2102 is enough

## Key code/commands

One-shot firmware audit:

```bash
# 1. Extract
unblob -k firmware.bin -o extracted/

# 2. Run firmwalker
git clone https://github.com/craigz28/firmwalker
./firmwalker.sh extracted/squashfs-root

# 3. Emulated boot (if supported)
docker run -it --rm -v $(pwd):/firmware firmae:latest \
  /work/run.sh -d 1 /firmware/firmware.bin

# 4. Web is now emulated → scan directly with nuclei / nikto / curl
```

Automatically try common UART baud rates:

```bash
for baud in 9600 19200 38400 57600 115200 460800 921600; do
    echo "--- $baud ---"
    timeout 3 sudo cat /dev/ttyUSB0 < <(stty -F /dev/ttyUSB0 $baud cs8 -cstopb -parenb)
done
```

Classic U-Boot single-user bypass trick:

```text
# Interrupt with a keypress during U-Boot (usually hold space or Ctrl+C)
=> setenv bootargs "console=ttyS0,115200 root=/dev/mtdblock2 rootfstype=squashfs init=/bin/sh"
=> saveenv
=> boot
# After boot you land directly in sh, no password needed
```

## Improvement suggestions for this package

- `reverse-engineering/platforms.md` already has a firmware chapter; recommend splitting out `references/iot-firmware-cheatsheet.md`
- Add `reverse-engineering/references/uart-debug.md` covering UART/JTAG/SWD basics
- Add unblob / firmwalker to the bootstrap manifest

## Reusable patterns/script snippets

**4 phases of IoT security testing**:

```text
Phase 1 — Software
  · Vendor firmware download + binwalk/unblob extraction
  · Run firmwalker once
  · grep for default credentials / private keys / backdoor strings
  · QEMU emulated boot to run web vulnerability scanning

Phase 2 — Hardware
  · Open the device and find UART/JTAG solder points
  · Identify GND/VCC/TX/RX with a multimeter
  · Wire up the USB-TTL and confirm the 3.3V level

Phase 3 — Debugging
  · Monitor with screen/minicom
  · Interrupt at the U-Boot stage to get an interactive prompt
  · init=/bin/sh single-user mode to bypass the password

Phase 4 — Exploitation
  · root obtained → read /etc/shadow and crack offline
  · Inspect the web management CGI binaries → look for command injection / SSRF
  · Inspect the UPnP / mDNS / Bluetooth advertising logic
```

**Default credential quick reference** (common vendor defaults):

```text
admin / admin
admin / password
root / root
root / 1234
support / support
ubnt / ubnt          # Ubiquiti
admin / 1234         # ZyXEL
```

## Evolution actions
- [ ] Split out iot-firmware-cheatsheet.md
- [ ] Create uart-debug.md
- [ ] Add unblob / firmwalker to bootstrap-manifest

## Environment info
- Kali 2026.x (binwalk / unblob / squashfs-tools / firmwalker)
- USB-TTL adapter: CP2102 / FT232 (3.3V level)
- Target: ARMv7 / MIPS router (common for OpenWRT-derived firmware)

## Redaction requirements
This entry is seed data, written based on public IoT security testing methods, and does not involve any real vendor or model.
