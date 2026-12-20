# Safe Tool Execution Framework — Phase 4F + 4F.1/4F.2

Implemented components:

- `dfir_exec.py` — Windows-side runner: catalog/artifact selection, manual-only rejection, preflight, safe argv, local subprocess execution without a shell, isolated `output/<tool>/<run_id>/` directories, stdout/stderr/exit capture, timeout/cancel, background jobs, slots/parallel batch, recovery/retry, single-file staging for directory/profile adapters, output hashing and Phase 4C provenance registration.
- `adapters.py` — 35 allowlisted adapters (all 35 processing-validated on benign/synthetic fixtures; 0 adapter-defined only). Phase 5C.2 adds Volatility 3 offline symbol-path execution, SrumECmd CSV-directory fix, WxTCmd and OLEDump JSON validation.
- `manual_only_tools.json` — 27 `MANUAL_ONLY` tools with alternatives and manual guidance; rejected by the runner.
- `tool_catalog.json` — 108 tools + 137 artifact IDs from Phase 4D/4E, updated with execution/manual-only status.
- `dfir_remote.py` — Hermes-side `dfir-pc` SSH transport and canonical deploy helper.
- `README.md` — this file.

Full invocation, lifecycle, safety, adapter table and limitations: `../../references/execution-framework.md`.
Manual-only routing: `../../references/manual-only-tools.md`.
Schemas: `../../schemas/execution-job.schema.json`, `../../schemas/execution-result.schema.json`.
Validation: `../../tests/execution-selftest.py` and `../../tests/execution-expansion-selftest.py` (Windows Python 3.11; synthetic/public non-sensitive fixtures only).

No arbitrary shell/executable/argv surface. Evidence and outputs stay on the Windows workstation; `dfir-pc` is transport only.
