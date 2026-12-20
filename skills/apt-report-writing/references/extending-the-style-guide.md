# Extending the Style Guide with New Sample Reports

Use when the user supplies additional APT/malware research reports to refine this skill. The user expects every supplied report to be read end to end; structural scans, statistics, and spot-checks are preparation, not a substitute. Ask before sampling if the set is too large to read in full.

## Procedure

1. Extract every report's full text before analysis: `pdftotext -layout` (tables, captions, IOC columns) plus a plain-flow pass (narrative reading), into a stable analysis directory with distinct, non-truncated output names.
2. Read the most authoritative or most distinctive report yourself, end to end — direct reading of at least one sample is the calibration that lets you judge the delegated digests.
3. Dispatch parallel subagent readers for the remaining reports (two per reader is a good load). Give each child the exact file paths, a compact summary of the conventions ALREADY encoded (so it reports only what is new), and the contract: read end to end, report only NEW or CONTRADICTORY conventions, each as one observation plus a verbatim quote (≤40 words) plus the target skill file.
4. Verify every claimed quote against the extracted text before accepting it — delegated digests are self-reports until quote-checked. Use targeted substring search: line wraps break exact-phrase matching, transcribed unicode hyphens differ from ASCII, and a zero-result count is meaningless unless the file glob actually matched files.
5. Reconcile contradictions explicitly; never resolve them silently:
   - Dominant practice across the sample set wins for operational conventions.
   - The user's written specification stays canonical for mandated formats even when the samples vary; document the variance and add a consistency-within-report rule.
   - Prefer scoped exceptions over blanket bans when the samples show legitimate use (a ban scoped to filler or paragraph openers instead of the word itself).
6. Fold accepted findings into the existing reference files in place — edit the wrong sentence; never append an "UPDATE" note. Add original model passages to `writing-examples.md` only; never copy campaign-specific content from any sample into the skill.
7. Keep a scope/checkpoint record (deliverables, acceptance criteria, status, decisions) so a fresh session can resume, and close with: what was read, what was verified, what changed, remaining limitations.

## Pitfalls

- Cutting extracted filenames to a fixed prefix makes two long similar titles collide and silently overwrite each other — use explicit distinct output names per file.
- An exact-phrase quote search fails on wrapped lines; search a short distinctive substring, and confirm the glob matched files before reading a zero count as absence of the content.
- A child that reports "matches the list exactly" without quotes has not yet earned trust — require a READ COMPLETE marker per file before treating coverage as done.