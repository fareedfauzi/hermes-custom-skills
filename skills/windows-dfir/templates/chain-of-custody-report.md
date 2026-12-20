# Chain-of-Custody Report — {CASE_ID}

- **Case:** {CASE_ID} — {TITLE}
- **Status:** {STATUS}
- **Report generated:** {GENERATED_AT}
- **Custody chain verification:** {CUSTODY_VERIFY_RESULT} ({ENTRY_COUNT} entries)

## Scope of custody record

This report accompanies the append-only hash-chained custody log (`cases/{CASE_ID}/custody/custody.jsonl`).
Each entry's `entry_sha256` covers the canonical JSON of the entry including `prev_sha256`; `custody-verify` recomputes the full chain.

## Custody events

| Custody ID | Timestamp (UTC) | Evidence | Action | Actor | Location / path | SHA256 | Note |
|---|---|---|---|---|---|---|---|
| C-001 | | E-001 | registered | | | | |

## Evidence manifest cross-check

- Evidence registered: {EVIDENCE_COUNT}
- Hashes recorded: {HASH_COUNT}
- Verified unchanged: {VERIFIED_COUNT}
- Integrity mismatches: {MISMATCH_COUNT}
- Working copies: {WORKING_COPY_COUNT}
- Evidence with duplicates: {DUPLICATE_COUNT}

## Custody integrity notes

- Chain start: `{"0"*64}` (genesis)
- Chain tip hash: `{LAST_ENTRY_HASH}`
- Issues found: {CUSTODY_ISSUES}

## Approvals / handling notes

- Mount / live collection / elevation approvals: {APPROVALS}
- Original evidence preservation: originals are referenced in place; no original evidence was modified. Copies/working copies are explicit and hash-verified.
- Any recovery action (case-repair) affecting custody: {REPAIR_NOTES}

---
Generated for case `{CASE_ID}`; do not edit `custody.jsonl` manually.
