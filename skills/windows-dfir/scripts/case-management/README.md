# Case and Evidence Management (`dfir_case.py`) — Phase 4C

File-based implementation of `schemas/contracts.md` §1 plus processing-output provenance. Standard library only; no database, no services. Canonical script lives on Hermes; run it on the Windows workstation via `dfir-pc` so investigation data stays in `D:\DFIR-Cases`.

- Default root: `D:\DFIR-Cases` on Windows (override `--root` or env `DFIR_CASE_ROOT`).
- Exit codes: `0` OK, `2` validation/usage/lock, `3` integrity/custody failure, `4` duplicate/conflict, `1` unexpected.
- IDs: case `YYYYMMDD-slug` or custom (`[A-Za-z0-9._-]{3,63}`), hosts `H-001`, evidence `E-001`, jobs `J-001`, custody `C-001`, notes `N-001`, history `EV-0001`.
- Full guide: `../../references/case-management.md`; schemas: `../../schemas/*.schema.json`; templates: `../../templates/case-summary.md`, `chain-of-custody-report.md`.

## Invocation (global options before command)

`dfir_case.py [--root ROOT] [--actor ACTOR] <command> ...`

- Case: `case-create --title T [--case-id ID] [--requester] [--authorization] [--scope] [--description] [--tag]`; `case-list [--status] [--json]`; `case-show --case-id`; `case-status --case-id --set-status {open,in-progress,on-hold,closed,archived} [--note]`; `case-reopen --case-id [--note]`; `case-repair --case-id`.
- Hosts: `host-add --case-id --hostname [--label --os --role --ip --notes]`; `host-list --case-id [--json]`.
- Evidence: `evidence-register --case-id --host --source [--type disk_image|memory_dump|hive|evtx|pcap|file|archive|browser_profile|cloud_export|other] [--name] [--copy] [--allow-large-copy] [--allow-duplicate] [--notes] [--acquired-at]`; `evidence-list`; `evidence-show --evidence-id`; `evidence-verify --evidence-id`; `evidence-working-copy --evidence-id [--allow-large-copy] [--overwrite]`; `evidence-manifest --case-id [--format all|json|csv|md]`.
- Custody: `custody-add --case-id --evidence-id --action [--note --location --sha256]`; `custody-list`; `custody-verify --case-id`.
- Provenance: `processing-record --case-id --evidence-id ... --tool T [--tool-version] [--command] [--output FILE ...] [--output-dir] [--status] [--notes]`; `processing-list --case-id`.
- Notes/history: `note-add --case-id --text [--author --tag --evidence-id --host-id]`; `notes-list`; `history-list --case-id`.

## Key behaviors

- Default **no copy**: evidence is registered in place by path (may be outside workspace); SHA256 computed read-only; original preserved. `--copy` is opt-in and refused for disk_image/memory_dump or files >250 MB unless `--allow-large-copy`.
- Duplicate SHA256 in the same case → exit `4` with existing IDs; `--allow-duplicate` records `duplicate_of`.
- `evidence-verify` recomputes hashes; mismatch marks `integrity_status=mismatch`, logs `integrity_mismatch` custody event, exits `3`.
- `evidence-working-copy` creates `working/<E-ID>/<file>` explicitly, hash-verified.
- Custody log is append-only hash-chained; `custody-verify` detects tampering; `case-repair` clears locks, quarantines orphan temp/corrupt JSON, repairs truncated JSONL, writes a repair report.
- Recording processing output stores job JSON with output SHA256/size and custody/history links.

## Workspace layout

`D:\DFIR-Cases\cases\<case_id>\` → `case.json`, `hosts\H-*.json`, `evidence\E-*.json`, `copies\<E-ID>\`, `working\<E-ID>\`, `output\<tool>\`, `jobs\J-*.json`, `custody\custody.jsonl`, `notes\notes.jsonl`, `history\history.jsonl`, `manifests\`, `recovery\`, `logs\`.

## Validation

`../../tests/case-management-selftest.py` — 38 synthetic checks (no real evidence, no tools); writes `selftest-result.json` under the validation directory. Run on Windows via SSH; results recorded in `/root/dfir-audit/windows-dfir-phase4c-report.md`.

## Safety

Never edits originals; no mounts/tool execution/network; no databases/services; investigation data remains on Windows. Do not process real evidence with the selftest.
