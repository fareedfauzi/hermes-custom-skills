# DFIR Case Summary — {CASE_ID}

- **Title:** {TITLE}
- **Status:** {STATUS}
- **Created:** {CREATED_AT} by {CREATED_BY}
- **Requester / authorization:** {REQUESTER} / {AUTHORIZATION_BASIS}
- **Scope:** {SCOPE}
- **Description:** {DESCRIPTION}
- **Tags:** {TAGS}

## Hosts

| Host ID | Hostname | OS | Role | IP | Notes |
|---|---|---|---|---|---|
| H-001 | | | | | |

## Evidence manifest

Generated from `cases/{CASE_ID}/manifests/evidence-manifest.json` at {GENERATED_AT}.

- Evidence count: {EVIDENCE_COUNT}
- Copies created: {COPY_COUNT}
- Duplicate registrations: {DUPLICATE_COUNT}
- Integrity mismatches: {MISMATCH_COUNT}

| Evidence | Host | Name | Type | Size (bytes) | SHA256 | Integrity | Duplicates | Custody events |
|---|---|---|---|---|---|---|---|---|
| E-001 | | | | | `{sha256}` | ok | - | |

## Chain-of-custody status

- `custody-verify` result: {CUSTODY_STATUS}
- Custody events: {CUSTODY_EVENT_COUNT}
- Last custody entry hash: `{LAST_CUSTODY_HASH}`

## Analyst notes / history highlights

- {NOTES}

## Processing outputs recorded

| Job | Tool | Tool version | Status | Evidence | Output(s) |
|---|---|---|---|---|---|
| J-001 | | | | E-001 | |

## Open questions / next steps

- {OPEN_QUESTIONS}

---
Generated for case `{CASE_ID}`; no original evidence was modified. See `scripts/case-management/README.md` for command reference.
