# [date] [project short name]

## Scenario category
<!-- APK reverse engineering / JS signing / binary analysis / penetration testing / CTF / packet capture analysis / Other -->

## Target overview
<!-- One sentence on what was being done -->

## Scope summary (sanitized)
<!-- auth.basis / network_profile.mode / in_scope types (do not write real domains/IPs) -->
- auth_basis:
- network_profile:
- asset_types: []

## Roles
<!-- lead / cie / cpe / cre / … see skills/ops/role-map.md -->
- lead_role: lead
- specialists: []

## Full execution chain
<!-- Complete steps from receiving the target to producing results, including the detours taken -->

1. ...
2. ...
3. ...

## Evidence chain summary (sanitized)
<!-- At most 3: E-id + command pattern + conclusion type; full evidence lives in the user project -->
<!-- Fields align with the skills/case-review/scripts/review_case.py contract (see the note below) -->
| E-id | severity | status | source_type | Reusable command pattern | Related Finding |
|------|----------|--------|-------------|----------------|--------------|
| E-001 | info | observed | command | `checksec --file=./pwn1` | F-001 |
| E-002 | high | validated | command | `python3 exploit.py REMOTE` | F-001 |

> **Contract alignment (review_case.py)**: if this case produced a standalone evidence directory (`evidence/E-xxx.md`),
> each evidence record must satisfy the field contract of `skills/case-review/scripts/review_case.py`, otherwise the `--strict` validation will FAIL:
>
> - Heading: `### E-xxx` (must match the filename, e.g. `E-001.md` → `### E-001`)
> - `- severity:` ∈ critical / high / medium / low / info / n/a
> - `- status:` ∈ observed / candidate / validated / false_positive / accepted_risk
> - `- repro_command:` required (in offline scenarios, noting offline in notes exempts this)
> - `- content_hash:` sha256 or n/a; when sha256 is given, a matching `- artifact_path:` is required (relative path within the case)
> - `- linked_workitem:` optional; WI-xxx must actually exist
>
> Self-check: `python skills/case-review/scripts/review_case.py <case_root> --verify-hashes --strict`

## Finding / Path summary
- top_finding:
- path_type: attack | callflow | solve
- path_one_liner:

## Pitfall log

| Problem | Cause | Solution | Time spent |
|------|------|---------|------|
| ... | ... | ... | ... |

## Toolchain findings
<!-- Which tools were used, which worked well, which had traps, version compatibility issues -->

## Key code/commands

```
<!-- Paste the key commands, hook scripts, and decryption logic actually used -->
```

## Suggestions for this package
<!-- Was routing accurate? Is bootstrap missing something? Do the docs need additions? Should new tools be added to the manifest? -->

## Reusable patterns/script fragments
<!-- If you produced reusable hook scripts, decryption logic, or bypass approaches, paste them here -->

## Evolution actions
<!-- Which updates were actually performed after this write-back -->
- [ ] Updated the routing matrix
- [ ] Updated tool-index
- [ ] Updated bootstrap-manifest
- [ ] Updated sub-skill docs
- [ ] Added a pitfalls entry
- [ ] No update needed

## Environment information
<!-- Record the key environment at the time -->
- OS:
- Tool versions:
- Target platform/version:

## Sanitization requirements

> **This file may be synced to a remote location with the repository, so it MUST be sanitized. For the full specification see [`anonymization.md`](anonymization.md) (placeholder master table + automatic detection script).**

- Target domain/IP: replace with `{target_domain}` / `{target_ip}` (see `anonymization.md` for details)
- Real URL paths: keep the structure, replace the domain
- Token/Cookie/password/JWT/API key: use `{token}` / `{password}` / `{api_key}` placeholders
- Username/phone/email: use `{username}` / `{phone}` / `{user_email}` placeholders
- Internal IP/port: keep the first two octets of internal IP ranges (`10.0.x.x`)
- Vulnerability payload: technical content may be kept, but replace target-specific parameters (e.g. `?id={user_id}`)

Before submitting, run a regex scan against the **Field-Journal mandatory checklist** at the end of `anonymization.md`.

If it is a private repository and you are sure it will not be made public, the above restrictions may be relaxed, but sanitization is still recommended.

## Index sync (last step before submitting)

After writing this log, you MUST sync and update `_index.md`:

1. Add a line under the matching subsection of "By scenario category" (with date and keywords)
2. Append this filename under the matching technique in "High-frequency success patterns (by technique)"
3. Append this filename under the matching entity in "Entity inverted index (by target characteristics)"
4. Update the total count in "Cumulative statistics" and the "last updated" date

---
<!-- [evolution stats] Projects completed by this package to date: N | New patterns this time: X | Toolchain issues fixed this time: Y -->
<!-- [community contribution] After completion, ask the user whether to PR to the main repo. Process in CONTRIBUTE-BACK.md -->
