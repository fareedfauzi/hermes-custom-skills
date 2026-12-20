# `scripts/correlation` — Phase 4I

Stdlib-only correlation and timeline modules + CLI.

- `common.py` — errors, deterministic IDs, case/evidence/hosts/custody/investigation loading, normalization helpers, atomic writes, case-local Phase 4I lock, read-only DB access, parse/confidence helpers.
- `entities.py` — conservative entity extraction/resolution (hosts, users, SIDs with user↔SID clusters and `human_attribution:false`, process GUIDs, provisional PID/process instances, paths, hashes, IPs, domains, URLs, sessions, event IDs).
- `engine.py` — `build_correlation()`: evidence independence/duplicate source groups by underlying evidence SHA256; relationships for parent-child, authentication/remote authentication/lateral-movement candidate, execution↔file, persistence config/execution, host/process network, non-causal temporal association; cross-host pivots; cross-artifact entity correlations; PID reuse/conflicts; timestamp/event-ID conflicts; coverage gaps; unsupported correlations. Relationships keep record/evidence/source provenance and `causation_claimed:false`.
- `timeline.py` — per-case timeline build (`timeline/timeline.sqlite3`, `timeline.jsonl`, summary), bounded filtered/paginated queries, annotations and CSV/JSON/Markdown exports. Events are observed records only; untimed/unknown timezone records remain untimed; clock discrepancies flagged.
- `dfir_correlate.py` — CLI: `correlate`, `timeline-build`, `timeline-query`, `timeline-annotate`, `timeline-export`, `finding-*`, `report`, `report-verify`.

Schemas: `../../schemas/correlation.schema.json`, `../../schemas/timeline-event.schema.json`. See `../../references/correlation.md` and `../../references/reporting.md`.
