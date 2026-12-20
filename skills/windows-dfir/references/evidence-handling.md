# Evidence Handling (Windows DFIR)

## Principles

1. **Preserve originals.** Treat all acquired files/images as read-only evidence. Never edit, rename, mount read-write, or run software directly against an original.
2. **Work on copies.** Use isolated case workspace paths; copy evidence read-only into `evidence/` and analyze from `working/` or outputs. Record SHA256 of original and working copies.
3. **Offline first.** Prefer acquired disk images, hive copies, EVTX exports, memory dumps, browser profiles and PCAP over live collection or live scanning. If offline evidence exists, do not propose live collection.
4. **Chain of custody.** Record who acquired what, when, from where, how (tool/version/command), hash algorithm/value, storage location and any transfers.
5. **Provenance.** Every output must be traceable to: raw evidence hash → tool invocation + version → raw output file hash → parsed record → finding.
6. **No destructive actions.** No deletion, mounting, service/registry changes, live scans or evidence modification without explicit user approval; if an approval prompt times out, stop and leave evidence untouched.

## Evidence status taxonomy

Use exactly one status label per claim/finding:

| Status | Meaning |
|---|---|
| `raw_evidence` | Unmodified original/copy verified by hash |
| `parsed_evidence` | Deterministic extraction from raw evidence (tool output normalized; retains raw ref) |
| `detection_result` | Rule/scan hit (Sigma/YARA/THOR/Loki etc.); not yet confirmed |
| `analyst_observation` | Human/model observation over parsed data, cited |
| `inference` | Reasoned conclusion with stated assumptions; needs corroboration |
| `unverified_hypothesis` | Open hypothesis; no confirmation yet |
| `confirmed_finding` | Corroborated by ≥2 independent artifacts or validated tool result; cites Evidence→Finding→Path |

## Hashing and registration

Before analysis, record for every evidence item:
- case ID, evidence ID, source host/user/path
- acquisition date/time + timezone (and UTC offset)
- acquisition method/tool/version
- SHA256 (and optional MD5/SHA1 only as supporting)
- storage path (original and working copy)
- original vs working copy flag
- custody events (register, copy, transfer, hash verification)

Recompute SHA256 before and after processing; flag mismatch immediately and stop.

## Time and identifiers

- Preserve source timestamp **and** source timezone as recorded by the artifact; normalize a secondary UTC field for timelines.
- Record hostname, domain, SID/username, PID/PID GUID (where available), file paths, hashes, IPs/domains as separate fields.
- Never collapse usernames to SIDs without recording raw value; never normalize paths without retaining original.

## Approval requirements

Explicit user approval is required before:
- mounting any disk image or VSS (OSFMount, Arsenal Image Mounter, FTK Imager, Autopsy)
- live acquisition/collection (memory/disk/network capture, KAPE/DFIR ORC/Triager/Velociraptor, live registry scans)
- using cloud APIs/credentials or exporting cloud logs
- elevated tool execution (17 tools flagged NEEDS_ELEVATION in Phase 4A: KAPE, FTK Imager, WinPmem, Magnet RAM Capture, Velociraptor, Inquisitor, PersistenceSniper, Registry Hunter, OSFMount, PECmd, AppCompatProcessor, Hindsight, MemProcFS, THOR Lite, Dissect, Arsenal Image Mounter, Autorunsc)
- modifying, deleting, moving or cleaning any files on the workstation

## Evidence handling restrictions from the user's workstation posture

- Do not disable Windows Defender/security controls or create exclusions.
- Do not install tools or create services/scheduled tasks (temporary Docker-start task exception handled by `dfir-pc`).
- Do not print or log secrets/key material; SSH private key path only.
- Do not process real forensic evidence during skill validation/routing dry runs.

See `schemas/contracts.md` §1 for the case/evidence manifest contract.
