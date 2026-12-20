# 2026-10-09 Android APK offline licensing chain and built-in payload analysis

## Scenario classification

Android APK / offline static analysis / Kotlin coroutines / Smali fallback / built-in native payload

## Reusable workflow

1. First pin the original APK's SHA-256, ZIP CRC, DEX, native libraries, and key assets manifest.
2. Use both JADX and Apktool; Java for high-level localization, Smali for factual confirmation of key methods.
3. Find the input entry point from the login layout and Activity, then recover the licensing data flow along coroutine classes, request-builder classes, and response models.
4. When JADX outputs `Method not decompiled` for a key coroutine method, locate the corresponding Smali method directly instead of guessing from incomplete Java.
5. Stream-decompress gzip or other wrapped native assets, computing only magic, size, hash, entropy, and characteristic strings; do not execute the payload.
6. Pin the Manifest, Java, Smali, scripts, and payload as separate Evidence items, then form Findings and a callflow Path.

## Key Evidence patterns

- E-001: original sample hash, ZIP integrity, and content manifest.
- E-006: list of methods JADX did not fully reconstruct, providing the basis for switching to Smali.
- E-007: pin the request type, attestation information, response fields, and success result from Smali.

## Core Finding

The licensing flow can be recovered as "UI input → coroutine login method → local attestation Map → encrypted transport request → token/expiry/concurrency limit → local session state". If key methods are not decompiled, Smali can provide sufficient call-chain evidence, but the real backend rules still require a separately authorized, isolated dynamic analysis.

## Pitfalls and improvements

- When PowerShell reads Markdown, regex line endings must tolerate `\r\n`; otherwise the pinned hash may be falsely reported as mismatched.
- The entropy of the compressed file and of the decompressed payload must not be mixed; the report should state which object was measured.
- Do not run built-in scripts, ELF, or APK files or connect to their backend without approval; static conclusions should explicitly mark the dynamic-verification gap.

## Privacy handling

This document does not record real sample paths, package names, domains, certificate subjects, third-party application names, tokens, or user data.
