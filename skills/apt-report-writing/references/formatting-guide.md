# Formatting Guide

## Headings

- `#` report title, `##` major sections, `###` subsections, `####` minor subsections. Do not go deeper than `####`.
- Headings in sentence case ("Decryption and loading of `AppRes.dat`", not "Decryption And Loading Of AppRes.dat").
- Title format: `# Researcher Notes — [descriptive title]` (em dash in the title line only).
- Appendix headings: `## Appendix I — Indicators of Compromise`, `## Appendix II — Additional technical details`.
- Subsection names come from the actual artifacts and mechanisms, not generic placeholders.

## Inline monospace

Apply `` `code` `` formatting to:

- Filenames and file paths: `%APPDATA%\xwreg`, `DscCoreR.mui`
- Windows API and native API names: `CreateThread`, `NtOpenProcess`
- Function, export, and symbol names: `SetUserProcessPriorityBoost`, `LdrpLoaderLock`
- Registry keys: `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- Mutex names, scheduled task names, service names
- Command-line arguments and commands in prose: `cmd.exe /c`
- Configuration fields: `sleeptime`, `spawnto_x86`
- Constants and hexadecimal values: `0xC0000005`
- CVE identifiers stay in plain text (CVE-2021-26855)

## Tables

Use tables for structured information, introduced by a lead-in sentence. Standard column sets:

- Sample metadata: two-column `Field | Value` (MD5, SHA1, SHA256, Link time, File type, Compiler, File size, File name).
- Malware components: `Filename | Description`.
- Hooked APIs / command handlers: `API | Description` (or `Command | Description`).
- Third-party tools: `Tool name | Description | Reference` (reference is a URL).
- Infrastructure: `Domain | IP address | First seen | ASN` as the base set; extend with `Registrar | Nameservers` when registration data adds value, name the resolution column `pDNS` when resolutions come from passive DNS, use `N/A` for unknown cells, and drop to `Domain | ASN` — or to prose with wildcarded hostname patterns (`mail-*.example[.]net`) — when that is all the evidence supports.
- Variant comparison: `Feature | Variant A | Variant B`.
- Extracted configuration: `Field | Value` when the full JSON goes to an appendix.
- MITRE ATT&CK mapping (appendix): `Tactic | Technique | Technique Name`, with a one-sentence usage description per row.

Keep cell text compact; move explanation to the surrounding prose. In Markdown output, tables are acceptable only in formats that render them; otherwise fall back to labeled lists.

## Code blocks

Use fenced code blocks for verified technical evidence only:

- Observed commands (plain block), preserved exactly as observed. Redact victim-identifying values only when necessary, and say so in the preceding text.
- Extracted configurations (JSON), identified by sample hash.
- YARA rules.
- Relevant code excerpts when the code itself is the evidence.

Introduce every block in the preceding sentence ("The following commands show...", "The attacker executed the following commands to...") and follow with interpretation when the block is not self-explanatory. Never put narrative text inside a code block.

## Defanging

- Defang domains, IP addresses, and URLs everywhere they appear — prose, tables, IOC listings, and inside code blocks and verbatim quotes, including recovered scripts, configuration JSON, observed commands, and lure text: `apache-repo[.]org`, `47.237.89[.]109`, `hxxps://example[.]com/path`. This is the dominant house practice across the report series.
- The only exception is byte-exact operational material where the exact value is functionally required (YARA string constants, decryption key material); there, keep the original and say so.
- Secret redaction is separate from defanging: redact live credentials visibly, keeping an identifiable tail (`PAT token: «redacted:github_pat_…»SHYMSUN5...`), and replace victim identifiers with placeholders (`VICTIM\user01`, `C:\Users\[username]`).
- Never alter: hashes, file paths, registry keys, mutexes, API and function names, or configuration values.

## Hashes and identifiers

- Uppercase hexadecimal in the IOC appendix — the canonical form; whatever casing is chosen, keep it consistent within the report. One hash per line, grouped by component role, optionally paired with its filename (`ff07641dc56914dd90ee0bd7404d7ad | liblzma.dll`).
- In prose, identify samples inline as `(MD5: XXXX...)` right after first mention.
- Keep hash casing consistent within a report; do not truncate hashes in the appendix.
- Metadata-table field variants: `File name` may read `N/A (In-memory module)` for memory-recovered samples; `Link time` may include the weekday; `File size` may carry dual units (`865.00 KB (885760 bytes)`); fields such as `Module name` or `C2` may be added when relevant.

## Figures

For how to produce, size, and embed diagram figures (Graphviz/Mermaid) and code-snippet evidence, see `references/figures-and-diagrams.md`.

- Number figures sequentially through the report (`Fig. 1`, `Fig. 2`, ...).
- Caption format, below the figure: `**Fig. N – Concise description of the technical evidence**`. A caption may carry one additional explanatory sentence. Keep caption punctuation consistent throughout a single report (related reports vary between `Fig. N – ...`, `Fig. N: ...`, and `Fig. N ...`; this style guide uses the en-dash form).
- Introduce the figure in the preceding paragraph ("As shown in Figure 4, ..."), and reference figures naturally in later paragraphs.
- Prefer meaningful evidence (decompiler view of a mechanism, lure document, encrypted file structure, side-by-side code-comparison figures for attribution) over decorative images.
- Never leave placeholder residue in captions (a published report once shipped "Fig. 7 Figure X: ..."); every caption carries its real number and a concrete description.
- When a relevant screenshot is unavailable, insert a clearly marked placeholder and never fabricate:

```
[Figure placeholder: screenshot of <specific evidence> — required]

**Fig. N – [Description the figure would carry]**
```

## References

Footnote style. Mark citations in the text with a superscript number (Markdown: `... originally published by a security researcher.[^1]`, or the literal `... researcher.1` when superscripts are unavailable). List them at the end:

```
## References

1. ↑ https://example.org/technique-writeup
2. ↑ https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-best-practices
```

Only real, verifiable URLs that the evidence actually supplied. Footnotes are for techniques, libraries, tools (including GitHub repositories), and documentation the analysis relies on — not for padding. Formats: third-party reports as "Vendor — Report Title"; the team's own prior reports by title, optionally prefixed "[REPORT]", or with the internal tip-portal URL; every anchor used in the text must resolve to a numbered entry (no orphan footnote markers), and every numbered entry needs at least one in-text anchor — reference lists are citations, not bibliographies; a source with no anchor gets anchored or dropped; a single source may carry multiple citation anchors ("1. ↑ 1 2 3 ...").

## Appendix I — Indicators of Compromise format

```
## Appendix I — Indicators of Compromise

Note: The indicators in this section are valid at the time of publication. Any future changes will be directly updated in the corresponding .ioc file.

### File hashes

**[Component role, e.g. Dropper]**

AAAA... (one 32-char uppercase MD5 per line)

### File paths

%APPDATA%\example
C:\Windows\Temp\<random>.tar

### Registry keys

HKLM\SOFTWARE\Example

### Mutexes / PDB paths / Environment variables / Discovery markers / Injected process names

Global\EXAMPLE_MUTEX
E:\dev\project\x64\Release\tool.pdb

### Domains and IPs

example[.]com
192.0.2[.]1

Group network indicators under role subheadings when roles are known ("[Implant] C2", "Malicious websites").

### YARA rules (when available)

rule apt_[Unknown_<Operation>_]<Component> {
  meta: author/copyright/distribution-restriction/version/last_modified, sample-hash anchors
  strings: // inline comments decoding string groups and hash roles
  ...
}
```

Include a component-role grouping for hashes when roles are known; a flat list otherwise. Add the observed-artifact subsections (Registry keys, Mutexes, PDB paths, and so on) only when the evidence contains them.
