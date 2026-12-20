# TShark

**Category:** `12-Network-Forensics`  
**Phase 4A readiness/status:** `READY_FOR_AUTOMATION`  
**Interface:** `CMD`  
**Verification level:** invocation-verified  
**Card path:** `references/tools/12-Network-Forensics/TShark.md`
**Phase 4G parser status:** `FIXTURE_VALIDATED` (registry: `fixture_validated`; validated in Phase 4G.1 against retained Phase 4F/4F.2 outputs).

## Purpose and supported forensic artifacts

CLI network protocol analyzer (Wireshark CLI); version/help verified.

- **Artifacts / inputs:** PCAP/PCAPNG and live captures; protocol fields, statistics, extraction.
- **Matrix supported inputs:** PCAP/PCAPNG, live capture

## Installed version and verified executable path

- **Inventory version:** `4.6.3`
- **Verified file/version output:** `4.6.3`
- `C:\Program Files\Wireshark\tshark.exe` — verified exists (file); file_version=4.6.3

## Required dependencies and privileges

- **Dependencies:** Npcap (bundled)
- **Privileges:** Standard user
- **SSH compatibility:** YES (CLI via ssh; quoting .ps1-file rule applies)

## Command verification (help/version probes)

| Command (executed read-only) | Result | Exit | Capture |
|---|---|---|---|
| `"C:\Program Files\Wireshark\tshark.exe" --version` | ran | 0 | stdout 1462 / stderr 0 chars |
| `"C:\Program Files\Wireshark\tshark.exe" -h` | ran | 0 | stdout 10375 / stderr 0 chars |

## CLI syntax and supported parameters

Captured from `C:\Program Files\Wireshark\tshark.exe -h` (exit 0):

```text
TShark (Wireshark) 4.6.3 (v4.6.3-0-g648f69f3e168)
Dump and analyze network traffic.
See https://www.wireshark.org for more information.

Usage: tshark [options] ...

Capture interface:
  -i <interface>, --interface <interface>
                           name or idx of interface (def: first non-loopback)
  -f <capture filter>      packet filter in libpcap filter syntax
  -s <snaplen>, --snapshot-length <snaplen>
                           packet snapshot length (def: appropriate maximum)
  -p, --no-promiscuous-mode
                           don't capture in promiscuous mode
  -I, --monitor-mode       capture in monitor mode, if available
  -B <buffer size>, --buffer-size <buffer size>
                           size of kernel buffer in MiB (def: 2MiB)
  -y <link type>, --linktype <link type>
                           link layer type (def: first appropriate)
  --time-stamp-type <type> timestamp method for interface
  -D, --list-interfaces    print list of interfaces and exit
  -L, --list-data-link-types
                           print list of link-layer types of iface and exit
  --list-time-stamp-types  print list of timestamp types for iface and exit

Capture display:
  --update-interval        interval between updates with new packets, in milliseconds (def: 100ms)
Capture stop conditions:
  -c <packet count>        stop after n packets (def: infinite)
  -a <autostop cond.> ..., --autostop <autostop cond.> ...
                           duration:NUM - stop after NUM seconds
                           filesize:NUM - stop this file after NUM KB
                              files:NUM - stop after NUM files
                            packets:NUM - stop after NUM packets
Capture output:
  -b <ringbuffer opt.> ..., --ring-buffer <ringbuffer opt.>
                           duration:NUM - switch to next file after NUM secs
                           filesize:NUM - switch to next file after NUM KB
                              files:NUM - ringbuffer: replace after NUM files
                            packets:NUM - switch to next file after NUM packets
                           interval:NUM - switch to next file when the time is
                                          an exact multiple of NUM secs
                         printname:FILE - print filename to FILE when written
                                          (can use 'stdout' or 'stderr')
RPCAP options:
  -A <user>:<password>     use RPCAP password authentication
Input file:
  -r <infile>, --read-file <infile>
                           set the filename to read from (or '-' for stdin)

Processing:
  -2                       perform a two-pass analysis
  -M <packet count>        perform session auto reset
  -R <read filter>, --read-filter <read filter>
                           packet Read filter in Wireshark display filter syntax
                           (requires -2)
  -Y <display filter>, --display-filter <display filter>
                           packet displaY filter in Wireshark display filter
                           syntax
  -n                       disable all name resolutions (def: "mNd" enabled, or
                           as set in preferences)
  -N <name resolve flag
...[truncated; run the installed command with -h for full options]
```

Captured from `C:\Program Files\Wireshark\tshark.exe --version` (exit 0):

```text
TShark (Wireshark) 4.6.3 (v4.6.3-0-g648f69f3e168).

Copyright 1998-2026 Gerald Combs <gerald@wireshark.org> and contributors.
Licensed under the terms of the GNU General Public License (version 2 or later).
This is free software; see the file named COPYING in the distribution. There is
NO WARRANTY; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

Compile-time info:
 Bit width: 64-bit
  Compiler: Microsoft Visual Studio 2022 (VC++ 14.44, build 35221)
      GLib: 2.84.2
 With:
  +brotli                     +MaxMind
  +Gcrypt 1.11.2-unknown      +nghttp2 1.65.0
  +GnuTLS 3.8.11 and PKCS#11  +nghttp3 1.8.0
  +Kerberos (MIT)             +PCRE2 10.45 2025-02-05
  +libpcap                    +Snappy 1.1.9
  +libsmi 0.5.0               +xxhash 0.8.3
  +libxml2 2.13.8             +zlib 1.3.1
  +Lua 5.4.6 (UfW patched)    +zlib-ng 2.2.3
  +LZ4 1.10.0                 +Zstandard 1.5.7

Runtime info:
      OS: 64-bit Windows 11 (25H2), build 26200
     CPU: Intel(R) Core(TM) i9-14900HX (with SSE4.2)
  Memory: 32396 MB of physical memory
    GLib: 2.84.2
  Locale: LC_TYPE=English_United States.utf8
 Plugins: supported, 0 loaded
 With:
  +brotli 1.2.0                +nghttp3 1.8.0
  +c-ares 1.34.5               +Npcap 1.83, libpcap 1.10.5
  +Gcrypt 1.11.2-unknown       +PCRE2 10.45 2025-02-05
  +GnuTLS 3.8.11               +xxhash 803
  +LZ4 1.10.0                  +Zstandard 1.5.7
  +nghttp2 1.65.0
```

## Practical forensic command examples

Examples below use flags visible in the captured help or the project inventory. None were run against real evidence; commands marked synthetic-processing-verified were run only on synthetic files.
- `tshark.exe --version  (verified)`
- `tshark.exe -h  (verified; large option list)`

## Supported input/output formats and batch capability

- **Input formats (Phase 4A):** text,fields,csv,json,ek
- **Output formats (Phase 4A / help-derived):** help mentions: XML
- **Batch processing:** Yes
- **Machine-readable output:** Yes

## Output interpretation and limitations

- **Interpretation:** Use parsed records as evidence-backed indicators; correlate timestamps (UTC + source timezone), host, user/SID and hash provenance with other artifacts before drawing conclusions; a single hit or file presence is not a confirmed finding.
- **Known limitations (Phase 4A):** WinPcap/Npcap for capture

## Common errors and troubleshooting

- No tool-specific probe errors captured; check elevation/quotes and capture stdout+stderr; use `dfir-case` provenance for any output.

## Offline vs live analysis

- **Offline analysis:** Yes
- **Live system analysis:** Yes (live capture)
- Prefer offline evidence copies/read-only sources. Live collection/scanning (memory capture, live registry, live processes, live cloud/log access) requires explicit approval and `dfir-pc` execution safety; nothing live was run in Phase 4D.

## Case workspace output path and provenance (Phase 4C integration)

- Keep originals untouched; register evidence with `dfir_case.py` and reference the evidence ID (`E-###`) and SHA256 in findings.
- Store outputs under `D:\DFIR-Cases\cases\<case_id>\output\tshark\<run_id>\` (never inside `evidence/`; working copies only under `working/`).
- After running a tool (once execution is approved), record provenance: `dfir_case.py --root "D:\DFIR-Cases" processing-record --case-id <ID> --evidence-id E-### --tool "TShark" --tool-version "4.6.3" --command "<command>" --output <output_file> --output-dir "D:\DFIR-Cases\cases\<ID>\output\tshark\<run_id>"`.
- Case-management schema/contracts: `schemas/contracts.md` §1 and `references/case-management.md`. Selection rationale and redundant-processing guidance: `references/tool-selection.md`.

## Official documentation and source references

- Official repository/download recorded: https://www.wireshark.org/docs/man-pages/tshark.html
- Behavior/limitations basis: `references/tool-index.md` and local validation record `/root/dfir-audit/windows-dfir-tool-validation-matrix.json` (probe metadata; no real evidence).

