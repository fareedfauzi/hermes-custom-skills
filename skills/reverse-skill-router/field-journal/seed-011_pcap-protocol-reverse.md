# [Seed] PCAP Custom Binary Protocol Reverse Engineering

## Scenario category
Packet capture analysis / protocol reverse engineering

## Objective overview
An IoT device or desktop client uses a custom binary protocol over TCP (not HTTP). A PCAP segment has been captured; you need to reconstruct the frame structure, field meanings, and encryption layer (if any), and write a local client/server reproduction.

## Full execution chain

1. Open the PCAP in Wireshark and start with basic statistics
   - `Statistics → Conversations` to see the IP/port pairs
   - `Statistics → I/O Graphs` to see the data rhythm
2. Identify the real application-layer stream (strip standard layers such as TLS)
3. On a given TCP stream → `Follow → TCP Stream` → switch to RAW mode → export
4. Observe at the binary level: are the first few bytes of each frame a fixed magic / length field?
   ```bash
   xxd dump.bin | head -20
   ```
5. Look for patterns in hex mode: fixed header, length, TLV, CRC
6. Write a Python parser (struct + scapy) to decode frame by frame
7. In parallel, trace the protocol fields back from the binary (IDA / Ghidra, look at the structs around send/recv)
8. Verify: run your own client and send one frame → the server response matches

## Pitfalls encountered

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| Wireshark does not recognize the protocol and only shows "Data" | it is a proprietary protocol with no dissector | write a Wireshark Lua dissector, or analyze offline in Python directly | 30min |
| Appears random, every frame differs | there is a compression or encryption layer | use entropy analysis (`ent dump.bin`) to determine whether it is encrypted; find the nonce/IV fields | 1h |
| The length field does not add up | the length may be little-endian / big-endian / include or exclude itself | take several frames of different lengths and solve the system of equations | 40min |
| TLS captured but cannot be decrypted | the client does not leave an SSLKEYLOGFILE | hook at the client process level (Frida to capture ssl_read/ssl_write) to grab the plaintext | 1.5h |
| The data is correct but the server does not respond | the protocol carries an incrementing seq / nonce, and replays are rejected | figure out how seq is computed (usually a hash of the previous frame or an incrementing counter) | 50min |

## Toolchain findings

- A **Wireshark Lua Dissector** turns a proprietary protocol into a Wireshark visualization in < 100 lines
- With **scapy**, just define a `Packet` subclass when writing a Python parser
- **Kaitai Struct** describes protocol structures in YAML and can generate parsers for multiple languages (Python/Java/C++/JS); good for long-term reuse
- **NetworkMiner** is better suited than Wireshark for "post-hoc forensics" (automatic file reassembly, credential identification)
- **ent / binwalk -E** for entropy: >7.5 is almost certainly encrypted

## Key code/commands

scapy custom protocol example (TLV):

```python
from scapy.all import *

class MyMsg(Packet):
    name = "MyProto"
    fields_desc = [
        StrFixedLenField("magic", b"\xab\xcd", 2),
        ByteField("version", 1),
        ByteField("type", 0),
        LenField("length", None, fmt="H"),     # H = uint16 BE
        XIntField("seq", 0),
        StrLenField("payload", "", length_from=lambda p: p.length - 8),
        XShortField("crc", 0),
    ]

# Parse the PCAP
pkts = rdpcap('dump.pcap')
for p in pkts:
    if TCP in p and p[TCP].dport == 9527 and p.payload:
        msg = MyMsg(bytes(p[TCP].payload))
        msg.show()
```

Kaitai Struct YAML (preferred for long-term projects):

```yaml
# myproto.ksy
meta:
  id: myproto
  endian: be
seq:
  - id: magic
    contents: [0xab, 0xcd]
  - id: version
    type: u1
  - id: type
    type: u1
  - id: length
    type: u2
  - id: seq_no
    type: u4
  - id: payload
    size: length - 8
  - id: crc
    type: u2
```

Entropy analysis:

```bash
binwalk -E dump.bin             # entropy graph
ent dump.bin                    # numeric values
```

## Improvement suggestions for this package

- Add a "custom protocol reverse engineering 4-step method" chapter to `reverse-engineering/platforms.md`
- Add a new quick reference `reverse-engineering/references/kaitai-cheatsheet.md`
- Add scapy (pip) and binwalk to the bootstrap manifest

## Reusable patterns/script snippets

**Custom protocol reverse engineering 4-step method**:

```text
1. Look at the rhythm (I/O graph + Conversations to find session boundaries)
2. Find the frame boundaries (magic / length / terminator)
3. Break down the fields (fixed header, length, payload, checksum)
4. Check for encryption (entropy + find the nonce + trace the send function in the binary)
```

**A trick for finding the frame length**:

Export all PSH packets of the same stream → look at the total length of each TCP segment, and see whether a length field (try positions i, i+1, i+2) can derive the segment length.

## Evolution actions
- [ ] Add a protocol reverse engineering chapter to reverse-engineering/platforms.md
- [ ] Add scapy / binwalk to bootstrap-manifest
- [ ] Add a Kaitai Struct quick reference

## Environment info
- Kali / Ubuntu, Wireshark 4.x, Python 3.10+, scapy 2.5
- Target protocol: custom TCP binary (with TLV / length prefix)
- Encryption layer: depends on the case (commonly AES-CTR / ChaCha20)

## Redaction requirements
This entry is seed data, written based on public protocol reverse engineering methods, and does not involve any real product.
