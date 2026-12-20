# Handles

**Knowledge ID:** ART-ORIG-074  
**Category:** Memory  
**Inventory status:** Original Phase 4A artifact; enriched in Phase 4E  
**Applicability:** Version-scoped. Validate locations, schema and generation semantics against the acquired Windows/application build.

## Location and required evidence

- `Acquired RAM image, crash dump, virtual-machine memory, hiberfil.sys, pagefile.sys, or swapfile.sys`

- Required input: Memory dump (raw/crash/VMware) or live process access
- Acquisition prerequisite: Acquire memory image offline; live scanning requires authorization and admin
- Analysis mode: Offline-capable (dump) (offline evidence preferred). Preserve parent set, sidecars/transactions and hashes.

## Format and generation

Snapshot or residual pages containing kernel and user-mode objects, process address spaces, caches, and freed data.

## Important fields

- PID
- PPID
- process name
- image path
- command line
- SID
- session
- virtual address
- object address
- network endpoint
- handle value
- object type
- object name
- access

## Timestamp semantics

- Process/thread creation and exit times, socket times where recoverable, and acquisition time
- Preserve raw values, epoch/timezone/precision, source clock and parser conversion before UTC normalization.

## Forensic significance

- Running or recently exited processes, command lines, modules, handles, connections, injected regions, and recoverable object hypotheses.
- Process access to files, registry keys, processes, sections, tokens, mutants, and other objects.

## What it cannot prove

- Absence of malware when scans are negative.
- Historical activity outside the captured memory window.
- The exact operation performed through a handle.
- This artifact alone cannot prove compromise, malicious intent, causal sequence, human attribution, or absence of activity.

## Limitations and false positives

- Acquisition changes live state and may omit pages; paging, corruption, symbols, build mismatch, anti-forensics, and object reuse affect results.
- Executable or private memory can be legitimate JIT, packed, protected, or security-software activity.

## Correlation and validation

Correlate with: Prefetch, EVTX, SRUM, PCAP, service and task records, file hashes, disk-resident binaries, process tree, files, registry, named pipes. Two parser outputs from the same raw artifact are not independent. Material findings require an independent mechanism or direct validated evidence, with contradictions and missing coverage recorded.

## Relevant installed tools

- Knowledge mapping: MemProcFS, Volatility 3, MemProcFS-Analyzer, HollowsHunter, PE-sieve, Moneta, YARA
- Phase 4A primary: MemProcFS
- Alternative/complementary: Volatility 3 (windows.handles)
- Documented outputs: virtual FS, CSV/JSON/HTML/dumped files
- **Phase 5C.2 automation route (processing-validated):** `memory-comprehensive` preserves independent MemProcFS handles output and Volatility 3 `windows.handles` JSON; the benign offline fixture produced 49,677 normalized records through `volatility3_json_v1`. Optional PID scoping remains available.

## Sources and limitations

Source IDs: SANS-MEMORY, SANS-BOOKLET, SANS-MEMORY-CHEATSHEET, SANS-DFIR-START, SANS-WINDOWS-FORENSICS, VOLATILITY3-DOCS. See `../../references/source-registry.md`. SANS posters are condensed; community definitions identify candidate locations; official/vendor documentation and the raw acquired schema govern version applicability.
