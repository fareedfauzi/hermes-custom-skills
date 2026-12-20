# Session Recovery

## When to checkpoint

Create a persistent checkpoint for substantial work after the audit, after each independently recoverable workstream, after targeted validation, before a long background job, before context compaction, and at interruption or blocker boundaries. Small atomic edits need only the final evidence record.

Store the checkpoint in the project's approved workspace, not in global memory. Prefer a stable path such as `.hermes/checkpoints/<project-id>.json` or an existing project progress mechanism. Do not create a new global service or modify Hermes configuration for checkpointing.

## Checkpoint schema

A checkpoint must contain:

```json
{
  "schema_version": 1,
  "project_id": "stable identifier",
  "phase_id": "current workflow phase",
  "updated_at": "ISO-8601 when time is relevant",
  "scope": {
    "deliverables": [],
    "exclusions": [],
    "acceptance_criteria": []
  },
  "completed_workstreams": [],
  "pending_workstreams": [],
  "architectural_decisions": [
    {"decision": "", "rationale": "", "evidence": []}
  ],
  "modified_files": [
    {"path": "", "purpose": "", "content_identity": ""}
  ],
  "validation": [
    {"command_or_method": "", "status": "pass|fail|incomplete|unsupported", "evidence": ""}
  ],
  "known_limitations": [],
  "blockers": [],
  "next_execution_step": "one exact action",
  "deliverable_paths": []
}
```

Use stable relative paths when the workspace may move. Omit secrets and unnecessary raw logs; point to evidence files instead. Write checkpoints atomically when practical.

## Resume protocol

A fresh session should:

1. Read the checkpoint only.
2. Verify project/workspace identity and current artifact hashes or modification state.
3. Reconcile any drift since `updated_at`.
4. Load only references needed for `phase_id` and `next_execution_step`.
5. Resume the smallest pending workstream.
6. Update the checkpoint after the next recoverable boundary.

If checkpoint and filesystem disagree, trust neither blindly. Record the drift and re-establish state with targeted inspection.

## Read-only progress inspection

Prefer existing read-only status surfaces: checkpoint reads, task/agent status, saved logs, session search, and process status. If an existing Antigravity (`agy`) workflow is already in scope, its read-only status, conversation, or log inspection may be used through the installed `agy` interface; do not assume `/agy` is a native Hermes slash command and do not install or reconfigure it solely for inspection.

Progress inspection must not terminate sessions, send input, switch models, mutate task state, or modify Discord or other messaging surfaces unless the user separately authorizes that action.
