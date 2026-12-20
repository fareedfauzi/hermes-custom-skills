# Linux static .NET evidence workflow

Use this reference when implementing or auditing a non-executing CLI exporter for managed PE files.

## Trusted controller sequence

1. Validate an absolute, regular, nonsymlink input and hash it.
2. Create a private staging case; copy the input read-only only if the isolated worker needs a private path.
3. Prepare isolated HOME, XDG cache/config, and temporary directories.
4. Run collectors as an unprivileged account with network namespace isolation, no-new-privileges, a sanitized environment, and CPU/memory/file/process/descriptor limits.
5. Disable .NET telemetry, first-run setup, update checks, and diagnostics.
6. Parse metadata/CIL and run ILSpy/DIE without executing or reflection-loading the target.
7. Verify catalogs and every declared artifact, build a SHA-256 manifest/completion record, then atomically promote.
8. Make `verify` and `inspect` filesystem-only operations.

## Static collector passes

1. PE/CLR identification and CLR flags.
2. Metadata streams and table row counts.
3. Assembly/module identity and references.
4. Types, nested types, fields, methods, parameters, properties, and events where supported.
5. Per-method CIL, exception handlers, branch targets, and CFG.
6. Token resolution, strings, xrefs, and declared call graph.
7. P/Invoke and native PE imports as distinct evidence kinds.
8. Resources without CLR deserialization.
9. Mixed-mode and obfuscation indicators.
10. Completeness, truncation, parser warnings, and per-method failures.

## Stable IDs and artifacts

Use metadata tokens as primary IDs:

- TypeDef: `0x02xxxxxx`
- Field: `0x04xxxxxx`
- MethodDef: `0x06xxxxxx`
- MemberRef: `0x0Axxxxxx`
- User string: `0x70xxxxxx`

Retain RVAs separately. A per-method bundle should contain method metadata, CIL text/JSON, reconstructed C#, CFG, and a brief. If decompilation fails, write a nonempty explanatory placeholder and record the failure instead of silently omitting the declared artifact.

## Mandatory bounds

Cap input size, metadata rows per table, methods, method-body bytes, instructions per method, switch targets, total xrefs/call edges, string count/length, resource count, per-resource bytes, total extracted bytes, and JSON-encoded binary previews. Record every truncation in analysis gaps and completeness metadata.

## Integrity acceptance gates

- non-empty destination is never overwritten;
- source hash is unchanged after export;
- symlink and special-file inputs/artifacts are rejected;
- every manifest path is relative, normalized, regular, declared, and hash/size matched;
- missing, empty, tampered, or undeclared artifacts fail verification;
- function limits reduce per-method IL/C#/CFG work while preserving whole-assembly metadata and total counts;
- failed runs do not publish the requested output;
- diagnostics may remain only in a controlled work directory with a documented cleanup policy.

## Routing indicators

Treat `ILONLY=false`, native entry point, managed native header, vtable fixups, native/unmanaged method flags, and substantial native imports/exports as mixed-mode indicators. They trigger a native-engine companion analysis; they do not by themselves prove complete C++/CLI semantics.

NativeAOT and IL2CPP outputs without usable CLR metadata belong in the native workflow even when .NET runtime strings are present.
