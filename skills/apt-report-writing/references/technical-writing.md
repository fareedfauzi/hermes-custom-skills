# Technical Writing Methodology

How to turn reverse-engineering output into a coherent investigation narrative.

## Narrative progression for each component or functionality

1. Introduce the malware component or functionality and name it.
2. Explain its role within the broader malware architecture — what it receives from the previous stage and what it hands to the next.
3. Describe the technical observations in logical order, usually execution order.
4. Identify the relevant functions, APIs, data structures, and artifacts (inline monospace).
5. Explain the significance of the observed behavior: what it achieves for the operator (detection evasion, stability, flexibility, compatibility).
6. Describe differences between the analyzed variants, if any.
7. State limitations and unresolved findings.

Not every component needs all seven steps, but steps 1, 2, 5, and 7 are what distinguish a report from a notes dump.

Worked micro-example (original):

> The loader stores its configuration in a separate encrypted file, `AppRes.dat`. Within the execution chain, this file is parsed immediately after the side-loaded DLL resolves its imports, and before any network activity occurs. The first 16 bytes of the file contain an AES-128 key; the following 16 bytes contain the IV, and the remainder is the encrypted configuration blob. The loader decrypts the blob with `BCryptDecrypt` and parses the resulting JSON in memory. Storing the key inside the encrypted file itself means each sample can carry a unique key without rebuilding the loader. Across the four samples we analyzed, the structure was identical, but two samples appended an additional 32-byte field we were unable to attribute.

## Follow the execution flow

Organize the analysis stage by stage, in the order the malware executes: loader → first decrypted stage → second decrypted stage → final payload. Name subsections after the real artifacts ("Decryption and loading of `AppRes.dat`", "`AppRes.dat` decrypted DLL: command dispatch"). When two components share a stage, split into labeled parts ("(Part 1)", "(Part 2)").

## Modular frameworks and plugin inventories

Document the framework first: its dispatcher, numbered callbacks or export interface, channel routing, and command table. Then cover plugins grouped by type, one subsection per plugin, in a fixed anatomy: internal name and type, mechanism, message-header table (`Offset | Size | Field`), command and message-type tables (`Command | Description`, `Message type | Direction | Purpose`), callback table (`Plugin callback | Description`), and a routing sentence ("Responses return through callback 3, subcommand 1, to the main stage framework, which forwards them through the selected network plugin."). Restating the routing formula per plugin is deliberate self-containment, not repetition to prune.

Command tables may extend with Role or Response-code columns, parenthesized category tags in cells ("(Plugin)", "(Shellcode)"), and hypothesis tags ("(likely two merged commands)"). Small command sets can instead be inline runs: "It supports the following commands: `createFolder` - Create a folder ...".

For undocumented C2 frameworks, scope the description honestly: "we will briefly summarize what it can do in a few areas to understand its capacity, but we must also emphasize that it is not limited to the mentioned ones."

Introduce novel tools by analogy to well-known public tooling ("a loader generated using a Donut alternative — programmed in Rust — called [X]"), flag known families as known rather than re-describing them ("The payload decoded and run in memory is the already well known [Y]"), and credit open-source components by author with a footnote, including the author's relationship to the malware when relevant.

Give uncommon algorithms a one-line educational aside at first mention ("where ML-KEM is a NIST-standardized post-quantum key encapsulation mechanism derived from CRYSTALS-Kyber"), and credit open-source derivations ("it appears the plugin has been customized from Microsoft's original open-source version").

## Explain operating-system internals and legitimate technologies

Explain an OS mechanism only when the malware's behavior depends on it, and only to the depth needed. Example pattern (original):

> Based on Microsoft's Dynamic-Link Library Best Practices documentation, the system holds a synchronization object known as the "loader lock" while invoking the `DllMain` function.[2] Because this lock remains held during the execution of `DllMain`, invoking certain APIs such as `CreateThread` from within `DllMain` can lead to a deadlock.

Do the same for legitimate libraries and tools the malware abuses (hooking libraries, open-source post-exploitation tools): one or two sentences on what they are, with a footnote reference to the authoritative source.

## Significance statements

After describing a mechanism, state what it is for, as inference rather than fact:

- "This behavior suggests that the malware developer implemented this mechanism to evade memory-scanning techniques that identify RWX memory regions."
- "As a result, any new process created by the beacon is spawned under `svchost.exe` instead of the loader process."
- "This allows the malware to automatically execute whenever the user logs in."

Claim attacker intent only as an assessment ("we assess", "we suspect"), and only with a basis.

## Presenting observed commands and intrusion activity

1. Lead with the actor's objective ("The attacker also attempted to dump credentials from the compromised machine").
2. Show the observed commands in a code block, exactly as observed.
3. Interpret the block in one or two sentences ("Dumping the LSASS process allows the attacker to extract in-memory credentials, while accessing the NTDS database enables retrieval of Active Directory password hashes").

Group post-compromise commands by objective, not by timestamp order alone.

## Presenting verbatim evidence

- Annotate reconstructed command logs with inline `//` comments giving purpose, tool identification, and hypotheses ("`// likely attackers typo`", "`// likely run [X] backdoor`"). Keep attacker typos verbatim and annotate them ("DicordTokens — Steal Discord tokens (known typo)") — consistent typos are also versioning evidence ("the same typographical errors appear ... indicating a single code base").
- Describe custom crypto as numbered pseudo-steps with expressions quoted verbatim ("Update the XOR key after each operation using the expression `XOR key = (11 * XOR key + 13) & 0xFF`"), and coin a name once for a custom algorithm, then reuse it ("for simplicity, we will refer to it as the NOT-XOR algorithm from now on").
- Render custom structures as C-struct code blocks with per-field comments, flagging researcher-assigned field names ("Although the configuration itself does not contain field names, we provide our own name variants for convenience"). Quote developer-internal terminology with attribution rather than adopting it silently ("PhantomNet initiates what the malware developer internally calls 'Cascade'").
- Gloss precision artifacts inline: epoch timestamps with human-readable equivalents ("1774947394 = 2026-03-31 08:56:34 UTC"), opcode bytes with mnemonics ("41 FF E2 90 (a jmp r10 followed by a nop)"), byte counts with readable ranges ("67,108,864 and 101,711,872 (64MB ~ 97MB)"), overwrite patterns in arrow notation ("0 → 1 → random bytes → 1 → 0").
- Quote debug and console output as evidence ("The following debug messages are printed to the console during the plugin's lifecycle"), and translate non-Latin strings with an explicit "English Translation:" line, keeping the original verbatim.
- Sanitize verbatim staging material: victim identifiers become placeholders (`VICTIM\user01`, `C:\Users\[username]`, `192.168.x.x`, `DESKTOP-XXXX`); analyst annotations ride along as comments (`<!-- Platform arch -->`); live secrets are visibly redacted with a marker that keeps an identifiable tail (`PAT token: «redacted:github_pat_…»SHYMSUN5...`) — redaction is visible, never silent.
- Use a "Decodes to:" pivot between an encoded artifact and its decoded form.
- Cross-check forged PE timestamps against campaign dates ("While the PE header timestamp points to 2022, the Export Table timestamp points to 2026-06-05 in line with the date when the attacks began").
- Contrast observed usage against implemented capability with explicit counts ("the user-mode component only uses three IOCTL codes to communicate with the kernel-mode driver, although the driver defines a total of 33"), and report malware quirks as observed facts ("This command has a limitation: it fails with an error when the target directory contains more than one hundred files.").
- Call out developer mistakes dryly and precisely ("One mistake by the developer—the use of `Content-length` instead of `Content-Length`—has been identified."), and leftover debug handlers as such ("This IOCTL appears to be a simple debug or testing handler").

## What not to do

- Do not produce function-by-function inventories. A list of decompiled functions translated into English is not analysis; every described function needs its relevance stated.
- Do not walk the reader through decompiled code line by line; abstract the routine and explain its purpose, using a figure only when the code itself is the evidence.
- Do not claim a capability was "observed" in an intrusion when it was only identified statically in a sample (see `confidence-language.md`).
- Do not assert novelty or sophistication without evidence.
- Do not silently skip unresolved findings; state them ("We were unable to determine how the dropper obtains the C2 address, as the relevant routine was heavily obfuscated").

## Variant comparison

Name the dimension that varies and quantify over the sample set: "Across the samples we analyzed, the side-loading target is either `SystemSettings.exe` or, in two samples, `msedge.exe`" / "Other variants abuse different DLL side-loading targets, including X, Y and Z. However, the majority of the samples we analyzed rely on the ... technique." Use a comparison table when three or more dimensions vary.

## Configuration extraction

Identify the sample by MD5, summarize the operationally meaningful settings in prose (C2, port, protocol, sleep and jitter, injection methods, spawn-to targets), and place the full extracted configuration in Appendix II as a code block.

## Handling limitations

State limitations plainly, in the section where they arise, using the uncertainty phrasing bank in `confidence-language.md`, including per-component gaps for unretrieved samples ("In this case, the sample was not retrieved, and therefore detailed C2 operational analysis is not available."), negative results published rather than hidden ("Despite additional efforts to hunt for ... we did not identify any further ..."), and the graded inference ladder for unobserved functionality: observed-absence → "likely" → "remains unknown" ("no direct usage is observed from the user-mode component. However, based on the analysis of the driver, `<VAL>` likely represents ... its exact purpose remains unknown."). Examples (original): "During our analysis, no access violations were observed. It is possible that this mechanism is implemented to handle potential access violations that may occur during runtime." / "Even though we were not able to recover and retrieve the webshell file, command execution patterns observed on the compromised systems strongly indicate webshell usage."
