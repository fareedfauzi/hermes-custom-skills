---
name: gmail-mailbox-management
description: "Bulk Gmail cleanup: labels, trash, permanent delete."
version: 0.1.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [Email, Gmail, Connector, Cleanup, Labels]
    related_skills: [email-inbox-triage, himalaya]
---

# Gmail Mailbox Management

Bulk operations on a Gmail mailbox through Hermes' hosted Gmail connector: find messages by label/category/query, trash, permanently delete, label, and verify. For inbox triage and reply drafting use `email-inbox-triage` instead.

## When to Use

- "Delete/clean up all mail in <label or category>" (Promotions, Social, Updates, a custom label).
- "Empty trash", "permanently delete these", or bulk trash/archive/label requests.
- Any Gmail operation that needs the hosted connector's tools discovered and driven in bulk.

Don't use for: prioritizing/drafting replies to inbox threads (`email-inbox-triage`), or a single-message read (call the connector tool directly).

## Procedure

### 1. Confirm the connection and load the tools

- `manage_connections(action="status", kind="hosted")` — check `gmail` is `connected: true` with an `active` account before doing anything. If already connected, do not call `connect`.
- Discover tools with `tool_search` (e.g. "gmail list messages", "gmail delete messages", "gmail labels", "gmail trash", "gmail batch modify") and load schemas with `tool_describe`. Tools are named `connectors__gmail__<ACTION>` and invoked via `tool_call`.

### 2. Resolve the target set precisely

- `connectors__gmail__LIST_LABELS` with `include_details=true` gives internal label IDs and an initial `messagesTotal` / `threadsTotal` baseline. Gmail category tabs are system labels `CATEGORY_SOCIAL`, `CATEGORY_PROMOTIONS`, `CATEGORY_UPDATES`, `CATEGORY_FORUMS`, `CATEGORY_PERSONAL`.
- Probe with `connectors__gmail__FETCH_EMAILS`: pass internal `label_ids`, `ids_only=true`, `include_spam_trash=false`, and set `max_results` explicitly. The default is one verbose message and is unsuitable for bulk work.
- Report the baseline before mutating. Treat `resultSizeEstimate` and label counts as approximate/eventually consistent; exact completion comes from draining and re-fetching the target set, not from those counters alone.

### 3. Pick the right deletion level

| User says | Tool | Effect |
|---|---|---|
| "delete" (no qualifier) | `connectors__gmail__BATCH_MODIFY_MESSAGES` with `addLabelIds: ["TRASH"]` | Moves to Trash, recoverable ~30 days; matches Gmail's Delete button |
| "permanently delete" / "empty trash" | `connectors__gmail__BATCH_DELETE_MESSAGES` | Irreversible, bypasses Trash |

Default to Trash when the user just says "delete", and tell them it is recoverable and that you can permanently delete on request. Do not run a permanent delete unless the user explicitly asks for permanent removal — that must be a separate turn.

Trashed messages keep their category label. To find them again for a permanent delete, call `FETCH_EMAILS` with the same `label_ids` plus `include_spam_trash=true` (default excludes Trash and Spam).

### 4. Drain the target set in bounded batches

- Prefer a drain loop over pre-enumerating a large mailbox: fetch the first 50–100 matching IDs with `include_spam_trash=false`, persist that batch in a scratch JSON audit file, mutate exactly those IDs, increment a unique-ID tally, then fetch the first remaining page again. Do not follow the old page token after mutation—the result set has changed, while repeatedly taking the first remaining page cannot skip shifted messages.
- Keep each fetched batch and its mutation adjacent. Never hand-retype a long mailbox-wide ID list; dropped or duplicated IDs are silently skipped. If structured carry-over is unavailable, reduce the batch size rather than transcribing hundreds of IDs at once.
- `BATCH_MODIFY_MESSAGES` and `BATCH_DELETE_MESSAGES` accept up to 1,000 IDs per call, but a successful response confirms only request acceptance. Continue the drain loop until a fresh first-page fetch returns no messages.
- If a batch leaves stragglers, retry only the IDs still returned by a fresh fetch; use `MOVE_TO_TRASH` singly when isolating a stubborn message.

### 5. Verify with the provider

- For a reversible delete, verify the original filter with `include_spam_trash=false` returns `[]`. Then fetch with the original label IDs plus `TRASH` and `include_spam_trash=true`; trashed messages retain category labels, so this second query should find the moved set rather than be empty.
- For permanent deletion, verify the original filter with `include_spam_trash=true` returns `[]`. Do not require the global `TRASH` count to be zero unless the request was specifically to empty all Trash, because unrelated trashed mail may remain.
- Re-run `LIST_LABELS(include_details=true)` only as a secondary count check; message fetches are the tiebreaker when label totals lag.
- Report the unique-ID tally, deletion level (Trash vs permanent), and both relevant verification results.

## Pitfalls

- `label_ids` requires internal IDs (`CATEGORY_SOCIAL`, `Label_N`); `label:` in `query` takes display names. Mixing them returns zero results silently.
- `FETCH_EMAILS` default `max_results=1` makes a naive call look like a one-message mailbox.
- Category labels survive trashing: for reversible deletion, require an empty non-Trash fetch and confirm the moved set under `TRASH`; requiring the category to be empty with `include_spam_trash=true` would incorrectly reject a successful move.
- "Batch accepted for N messages" can hide duplicate/invalid IDs; the only proof is a follow-up fetch.
- Permanently deleting is not undoable: never combine "trash then permanent delete" in one turn unless the user asked for permanent deletion.

## Verification

- [ ] Connection confirmed active before any mutation.
- [ ] Target filter uses internal label IDs; initial baseline and unique processed tally recorded.
- [ ] Delete level matched the request (Trash default vs explicit permanent).
- [ ] Drain loop ended only after a fresh first-page fetch returned empty.
- [ ] Reversible delete: non-Trash fetch empty and Trash-filtered fetch confirms the moved set.
- [ ] Permanent delete: fetch including Spam/Trash empty; global Trash count checked only when emptying all Trash.
- [ ] Reply states count, recoverability, and provider verification.
