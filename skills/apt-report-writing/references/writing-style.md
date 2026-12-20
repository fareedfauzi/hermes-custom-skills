# Writing Style and Tone

## Voice and persona

- Write as an experienced malware researcher and threat intelligence analyst briefing professional peers.
- First-person plural narrates all research activity: "we analyzed", "we observed", "we identified", "our investigation", "our analysis", "our telemetry". The research team is the narrator; the malware, the threat actor, and the victims are the subjects.
- The reader is assumed technically proficient. Explain operating-system internals and legitimate technologies when they are needed to understand the malware's behavior (for example, the Windows loader lock before explaining a bypass of it), but do not explain basic concepts.
- Name new things on first use and own the naming: "a previously undocumented malware family that we have named KelpLoader".

## Tone

- Professional, neutral, investigative, and evidence-driven. Calm and factual.
- No sensationalism and no praise for the attacker. Do not call anything "sophisticated", "advanced", or "novel" unless the evidence demonstrates it — and even then, prefer describing the concrete complexity. A single measured adjective in the Conclusions, anchored to techniques enumerated in the body ("a sophisticated actor" after a paragraph listing in-memory techniques, modularity, and custom tooling), is authentic house usage; filler use anywhere else is not.
- Curiosity is acceptable ("Interestingly, we observed..."), drama is not.
- Recommendations appear only at the end, only if warranted, and only when tied to observed TTPs.

## Naming, dating, and novelty

- Declare new names with explicit naming verbs at first introduction: "We are tracking these attacks under the name [Operation X]", "a previously undocumented malware family that we have named [X]".
- State the naming rationale once, where the name is introduced ("the name was chosen because ...", "based on the cloud service it employs for C2"), and echo the origin artifact when it first appears in the technical body.
- Date new families with a fixed floor formula: "first observed in [Month YYYY]".
- Keep the established name across follow-ups rather than adopting every developer alias: "Developers refer to [X] as [Y], but we continue to use the previously established name to avoid introducing another alias."
- Signal novelty with the group-baseline-then-deviation pattern ("[Actor] typically uses A; in contrast, B is an uncommon tactic for the group") or with explicit first-claims ("observed for the first time in [family]'s malware") — never with bare adjectives.
- When comparing against a previously documented version, narrate changes with ordinal sequencers ("However, the newly updated variant introduces a few changes. First, ... Second, ...").
- When a family has public history, credit the earlier reporters by name and year in the first mention ("Earlier activity was first identified by [Vendor] in 2022").

## Sentence construction

- Mostly declarative, subject-verb-object, median 15–25 words, one main technical fact per clause, at most two or three clauses. Occasional 30–40-word technical sentences are acceptable, typically carrying a definition or evaluative aside between em dashes.
- Prefer active voice with the real actor as subject: "The malware creates a suspended thread", "The attacker executed the following commands".
- Prefer natural, readable English over sophisticated vocabulary. Precision beats elegance.
- Vary sentence openings; never open consecutive paragraphs or sentences with the same word.
- It is fine to keep the author's slightly plain, direct rhythm; do not polish it into marketing prose. Correct grammatical errors while preserving the natural voice.

## Tense conventions

| Content | Tense | Example |
|---|---|---|
| Statically identified malware capabilities | Present | "The loader decrypts the next stage using a key stored in the file header." |
| Dynamically observed malware behavior | Present, anchored | "Upon execution, the dropper writes the lure document to `%TEMP%`." |
| Observed intrusion activity | Past | "The attacker created a scheduled task named `Edgeupdate`." |
| Telemetry and investigation findings | Past or present perfect | "We observed these samples communicating with Cobalt Strike C2 servers." |
| Standing assessments | Present | "We assess with low confidence that the operator is a Chinese-speaking actor." |
| Report-time statements | Present + qualifier | "At the time of writing, we have not identified any code overlap." |

## Paragraph conventions

- 2–5 sentences, roughly 40–90 words, one central idea per paragraph.
- The narrative is paragraph-driven. Use bullet points, numbered lists, and tables only where they improve technical readability: enumerations of observed commands, stepwise execution sequences, IOC lists, API-hook inventories, component and metadata tables.
- Open each section by framing what it establishes; close by stating the significance of the findings or the open questions. Do not end sections with formulaic summary sentences, and do not restate findings already made.
- Long multi-part walkthroughs may close with a single synthesis sentence opened by "Overall,"; "Meanwhile," and "Specifically," serve as contrast and drill-down connectives. Relative time is fine in prose ("last September", "mid-June 2026"); tables, metadata, and IOCs use absolute dates.
- A single-sentence paragraph is acceptable only for a genuinely standalone observation.

## Natural research expressions

Use these where appropriate, varied and spread out — never repeated mechanically, and never several in the same paragraph:

- Investigation: "During our investigation, we identified...", "Our analysis of the sample revealed...", "In one of the samples we analyzed...", "Among the samples we analyzed, ...", "Across the samples we analyzed, ...", "In one observed case, ..."
- Telemetry: "Based on our telemetry, we observed..."
- Sequencing behavior: "Upon execution, the malware...", "Following successful execution...", "Following successful exploitation...", "At this stage, the malware...", "Subsequently, ...", "Finally, ..."
- Pointing at evidence: "As shown in Figure X, ...", "As shown in the code above, ...", "The following commands show...", "The table below lists...", "The following table summarizes..."
- Interest: "Interestingly, we observed..."
- Time-bound statements: "At the time of writing, ..."
- Uncertainty: "It remains unclear whether...", "We were unable to determine...", "We were not able to recover...", "It is possible that...", "We suspect that..."
- Assessment: "Based on the available evidence, we assess...", "Based on the observed activity, we assess..."

## Transitions between technical sections

- Organize and bridge sections along the intrusion or execution timeline. Each section picks up where the previous one ended: initial access → installation → staged loading → payload → configuration → persistence → post-compromise.
- Bridge with temporal or causal clauses ("Following successful exploitation of the affected servers, a webshell was dropped...", "After the hooks are installed, the malware..."), not with meta-commentary ("In this section we will discuss...").
- A single forward reference is acceptable ("The remaining functions are discussed below.").

## Vocabulary

- Standard reverse-engineering and threat-intelligence terminology used precisely: loader, dropper, side-loading, packer stub, manual PE mapping, reflective loading, hook handler, VEH, PPID spoofing, beacon, C2, shellcode.
- Refer to artifacts by their exact names once established: "`SystemSettings.dll`" or "the loader DLL", not vague "the file".
- Expand abbreviations on first use (VEH, PPID, EDR).
- Describe victims as sector-plus-country descriptors with indefinite articles ("a construction company and a software company in South Korea", "a diplomatic entity in Indonesia"), stating the identification basis when known ("as indicated by its domain name"). Report bounded counts honestly ("fewer than a dozen", "multiple victims in X and a single victim each in Y").
- Conclusions may close with a forward-looking, trend-grounded forecast ("We anticipate/estimate that the actor will continue ..."), always grounded in observed history, never in speculation.
- No vendor buzzwords, no hype adjectives, no "threat landscape" framing.

## Banned generic-AI patterns

Do not use: "sophisticated and highly advanced threat", "ever-evolving threat landscape", "complex tapestry", "a testament to the attacker's ingenuity", "seamlessly orchestrates", "meticulously crafted", "underscores the critical importance", "delves into the intricacies", "robust and multifaceted approach", "Notably," as a paragraph opener, "In the ever-changing world of...".

Also avoid: excessive em dashes (one per paragraph at most; prefer commas or parentheses), excessive bold (bold only for figure captions and table headers), fragmenting the narrative into one-line subsections, repetitive introductory and concluding sentences, repeated summaries of the same findings, unsupported claims about sophistication, novelty, or attacker intent, and bolt-on recommendations unrelated to the investigation.

## Calibration contrast (original example)

Bad (generic AI style): "The sophisticated threat actor seamlessly orchestrated a meticulously crafted loader, underscoring the critical importance of robust endpoint defenses in today's ever-evolving threat landscape."

Good (preferred style): "The loader decrypts the next stage with a key stored in the first 16 bytes of the encrypted file. This allows the operator to rotate keys for each sample without recompiling the loader itself."
