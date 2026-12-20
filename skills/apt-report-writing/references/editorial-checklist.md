# Editorial Checklist

Run gates A–E in order before delivering any report. A failed item in A or B is a blocker; fix it before style or formatting work.

## A. Evidence gate

- [ ] Every capability claim is labeled with its evidence category (observed / dynamically validated / static / telemetry / inference / hypothesis / unknown).
- [ ] No statically identified capability is described as observed in an actual intrusion.
- [ ] Every hash, filename, path, API name, registry key, domain, task name, and mutex matches the source artifacts exactly.
- [ ] No invented telemetry, victim identities, capabilities, infrastructure relationships, timestamps, references, or detection names.
- [ ] Each confidence level has a stated basis immediately after the assessment.
- [ ] Attribution does not rest on shared tools, geography, programming language, or language artifacts alone; new-cluster designation used where appropriate, with the preliminary caveat.
- [ ] Uncertainties and information gaps are stated explicitly, in the sections where they arise.

## B. Technical accuracy gate

- [ ] Sample metadata table values verified against the evidence inventory (correct hash algorithm labels, link time format, file type string).
- [ ] Command blocks reproduce observed commands exactly; any redaction is declared.
- [ ] Extracted configuration values in prose match the full configuration in the appendix.
- [ ] Every quantity in prose (sizes, counts, intervals, ports) traces to a parsed raw value; a number with no source in the parse is deleted, not rounded or paraphrased from memory.
- [ ] CVE numbers, tool names, and library names are correct.
- [ ] Every reference URL is real and was supplied by the evidence.
- [ ] Figure content (or placeholders) matches what the evidence actually contains.

## C. Structure gate

- [ ] Correct template and structure for the report type; sections without evidence omitted rather than padded.
- [ ] Executive Summary covers discovery context, overview, vectors, key findings, victims, attribution with confidence, uncertainties; the nutshell has 3–5 single-statement bullets.
- [ ] Technical Details follows the intrusion/execution timeline; subsections are named after actual artifacts and mechanisms.
- [ ] The narrative flows across sections (temporal/causal bridges, no meta-commentary).
- [ ] Figures numbered sequentially, each introduced in the preceding paragraph, captioned `Fig. N – ...`.
- [ ] Appendices follow the IOC and additional-details formats; references complete.

## D. Style gate

- [ ] First-person plural for all research activity.
- [ ] Tense correct per content type (static capabilities present; intrusion activity past; telemetry past/present perfect; assessments present).
- [ ] Paragraphs are 2–5 sentences with one central idea; bullets, lists, and tables only where they improve readability.
- [ ] No banned AI-isms, filler, marketing language, sensationalism, or unsupported sophistication/novelty/intent claims; the only permitted "sophisticated" is a single evidence-anchored adjective in Conclusions.
- [ ] Verbatim attacker typos preserved and annotated ("known typo"), never silently corrected; own prose normalized (consistent spellings of operation and family names).
- [ ] No second-person voice anywhere.
- [ ] No repeated summaries of the same findings; no formulaic section openers or closers.
- [ ] Sentence openings varied; no "Notably," openers; median sentence length roughly 15–25 words.
- [ ] Natural research expressions used but varied, not mechanically repeated.

## E. Formatting gate

- [ ] Inline monospace applied to every filename, path, API, function, registry key, mutex, command, config field, and hex constant.
- [ ] Domains, IPs, and URLs defanged uniformly, including inside code blocks; the only exception is byte-exact YARA/decryption material, kept exact with a note. Hashes, paths, keys, mutexes, and commands otherwise unmodified; live secrets visibly redacted with markers.
- [ ] Tables use the standard column sets and are introduced by a lead-in sentence.
- [ ] Code blocks introduced in prose; no narrative inside code blocks.
- [ ] Uppercase hashes in the IOC appendix, grouped by component role; hash casing consistent throughout.
- [ ] Figure captions consistent in punctuation throughout; no placeholder residue ("Figure X:") left in any caption.
- [ ] Every in-text footnote anchor resolves to a numbered reference entry.
- [ ] Bold limited to figure captions and table headers; at most one em dash per paragraph (title line excepted).
- [ ] Report ID / version lines present only if provided.

## Final pass

- [ ] Read the report end-to-end once, only for flow and consistency (malware family name, cluster name, actor naming used consistently).
- [ ] Correct grammar while preserving the natural voice; do not over-polish into marketing prose.
- [ ] Confirm the deliverable format matches the request (Markdown, or the target document format).
